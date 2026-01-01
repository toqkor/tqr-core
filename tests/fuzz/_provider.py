"""Dual-mode FuzzedDataProvider and Python 3.12+ `sys.monitoring` greybox fuzzer.

Provides:
1. `ByteStreamFuzzedDataProvider`: 1:1 pure-stdlib drop-in match for `atheris.FuzzedDataProvider`.
2. `SysMonitoringGreyboxFuzzer`: edge/branch and line coverage-guided evolutionary mutator using
   `sys.monitoring` (PEP 669) scoped strictly to `tqr*` frames (zero stdlib tracing overhead).
3. `run_fuzz_cli`: CLI runner supporting `--engine {greybox,bytestream,atheris}` with all logs,
   corpora, and crash artifacts routed exclusively to `/tmp`.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import math
import random
import struct
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import CodeType
from typing import Any, TypeVar

atheris: Any = None
try:
    atheris = importlib.import_module("atheris")
    HAS_ATHERIS = True
except ImportError:
    HAS_ATHERIS = False

_T = TypeVar("_T")

INTERESTING_BYTES: tuple[bytes, ...] = (
    b"\x00",
    b"\xff",
    b"\x7f",
    b"\x80",
    b"\n",
    b"\r\n",
    b"|",
    b"\\",
    b'"',
    b"'",
    b"../",
    b"./",
    b"//",
    b"~",
    b"null",
    b"@cols:",
    b"@table",
    b"@weave",
    b"---",
    b"$ref",
    b"\xc2\xb2",
    b"\xe2\x80\x94",
    b"\xe2\x80\xae",
)


class ByteStreamFuzzedDataProvider:
    """Pure-stdlib `FuzzedDataProvider` matching `atheris.FuzzedDataProvider` methods 1:1."""

    def __init__(self, data: bytes) -> None:
        self._data: bytes = bytes(data)
        self._offset: int = 0

    @property
    def buffer(self) -> bytes:
        return self._data

    def remaining_bytes(self) -> int:
        return max(0, len(self._data) - self._offset)

    def ConsumeBytes(self, count: int) -> bytes:
        take = min(max(0, int(count)), self.remaining_bytes())
        chunk = self._data[self._offset : self._offset + take]
        self._offset += take
        return chunk

    def ConsumeUnicode(self, count: int) -> str:
        raw = self.ConsumeBytes(count)
        return raw.decode("utf-8", errors="replace")

    def ConsumeUnicodeNoSurrogates(self, count: int) -> str:
        text = self.ConsumeUnicode(count)
        return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)

    def ConsumeString(self, count: int) -> str:
        return self.ConsumeUnicodeNoSurrogates(count)

    def ConsumeUInt(self, byte_count: int) -> int:
        width = max(1, min(int(byte_count), 16))
        raw = self.ConsumeBytes(width)
        if not raw:
            return 0
        return int.from_bytes(raw.ljust(width, b"\x00"), "little", signed=False)

    def ConsumeInt(self, byte_count: int) -> int:
        width = max(1, min(int(byte_count), 16))
        raw = self.ConsumeBytes(width)
        if not raw:
            return 0
        return int.from_bytes(raw.ljust(width, b"\x00"), "little", signed=True)

    def ConsumeIntInRange(self, low: int, high: int) -> int:
        lo = int(low)
        hi = int(high)
        if lo >= hi:
            return lo
        span = hi - lo + 1
        byte_width = max(1, min(8, (span.bit_length() + 7) // 8))
        raw = self.ConsumeBytes(byte_width)
        if not raw:
            return lo
        val = int.from_bytes(raw, "little", signed=False)
        return lo + (val % span)

    def ConsumeIntList(self, count: int, byte_count: int) -> list[int]:
        n = max(0, min(int(count), 256))
        return [self.ConsumeInt(byte_count) for _ in range(n)]

    def ConsumeIntListInRange(self, count: int, low: int, high: int) -> list[int]:
        n = max(0, min(int(count), 256))
        return [self.ConsumeIntInRange(low, high) for _ in range(n)]

    def ConsumeBool(self) -> bool:
        b = self.ConsumeBytes(1)
        return bool(b and (b[0] & 1))

    def ConsumeProbability(self) -> float:
        val = self.ConsumeUInt(4)
        return float(val) / float(0xFFFF_FFFF)

    def ConsumeFloat(self) -> float:
        raw = self.ConsumeBytes(8)
        if len(raw) < 8:
            raw = raw.ljust(8, b"\x00")
        val = float(struct.unpack("<d", raw)[0])
        return val

    def ConsumeRegularFloat(self) -> float:
        val = self.ConsumeFloat()
        if not math.isfinite(val):
            return float(self.ConsumeIntInRange(-10_000, 10_000)) / 100.0
        return max(-1e12, min(1e12, val))

    def ConsumeFloatInRange(self, low: float, high: float) -> float:
        lo = float(low)
        hi = float(high)
        if lo >= hi:
            return lo
        return lo + self.ConsumeProbability() * (hi - lo)

    def ConsumeFloatList(self, count: int) -> list[float]:
        n = max(0, min(int(count), 256))
        return [self.ConsumeFloat() for _ in range(n)]

    def PickValueInList(self, items: Sequence[_T]) -> _T:
        if not items:
            raise ValueError("PickValueInList requires a non-empty sequence.")
        idx = self.ConsumeIntInRange(0, len(items) - 1)
        return items[idx]


def make_provider(data: bytes, *, prefer_atheris: bool = False) -> Any:
    """Create a FuzzedDataProvider (uses `ByteStreamFuzzedDataProvider` unless `prefer_atheris`)."""
    if prefer_atheris and HAS_ATHERIS and atheris is not None:
        return atheris.FuzzedDataProvider(data)
    return ByteStreamFuzzedDataProvider(data)


def load_fuzz_dictionary(dict_path: Path | None) -> list[bytes]:
    """Parse an LLVM LibFuzzer `.dict` file into raw byte tokens."""
    tokens: list[bytes] = list(INTERESTING_BYTES)
    if dict_path is None or not dict_path.is_file():
        return tokens
    for raw_line in dict_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) >= 2 and line[0] == '"' and line[-1] == '"':
            inner = line[1:-1]
            out = bytearray()
            i = 0
            while i < len(inner):
                ch = inner[i]
                if ch == "\\" and i + 1 < len(inner):
                    nxt = inner[i + 1]
                    if nxt == "x" and i + 3 < len(inner):
                        try:
                            out.append(int(inner[i + 2 : i + 4], 16))
                            i += 4
                            continue
                        except ValueError:
                            pass
                    elif nxt in ('"', "\\"):
                        out.append(ord(nxt))
                        i += 2
                        continue
                    elif nxt == "n":
                        out.append(0x0A)
                        i += 2
                        continue
                    elif nxt == "r":
                        out.append(0x0D)
                        i += 2
                        continue
                out.extend(ch.encode("utf-8"))
                i += 1
            if out:
                tokens.append(bytes(out))
    return tokens


def mutate_bytes_havoc(
    seed_data: bytes,
    rng: random.Random,
    dictionary: Sequence[bytes],
    *,
    donor: bytes | None = None,
    max_len: int = 4096,
) -> bytes:
    """Apply deterministic LibFuzzer-style Havoc stacked byte mutations."""
    buf = bytearray(seed_data or b"tqr")
    steps = rng.randint(1, 5)
    for _ in range(steps):
        op = rng.randint(0, 7)
        if op == 0 and buf:
            # Single bit flip
            idx = rng.randrange(len(buf))
            buf[idx] ^= 1 << rng.randint(0, 7)
        elif op == 1 and buf:
            # Byte replacement
            idx = rng.randrange(len(buf))
            buf[idx] = rng.randrange(256)
        elif op == 2 and buf:
            # Small arithmetic delta
            idx = rng.randrange(len(buf))
            buf[idx] = (buf[idx] + rng.choice((-35, -16, -4, -1, 1, 4, 16, 35))) & 0xFF
        elif op == 3 and dictionary:
            # Dictionary token splice/insert
            tok = dictionary[rng.randrange(len(dictionary))]
            pos = rng.randint(0, len(buf))
            buf[pos:pos] = tok
        elif op == 4 and len(buf) > 4:
            # Block deletion
            start = rng.randrange(len(buf) - 1)
            del_len = rng.randint(1, min(16, len(buf) - start))
            del buf[start : start + del_len]
        elif op == 5 and buf:
            # Block duplication
            start = rng.randrange(len(buf))
            dup_len = rng.randint(1, min(16, len(buf) - start))
            pos = rng.randint(0, len(buf))
            buf[pos:pos] = buf[start : start + dup_len]
        elif op == 6 and donor:
            # Crossover splice with another corpus member
            cut_a = rng.randint(0, len(buf))
            cut_b = rng.randint(0, len(donor))
            buf = bytearray(buf[:cut_a] + donor[cut_b:])
        else:
            # Append random noise chunk
            noise = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 24)))
            pos = rng.randint(0, len(buf))
            buf[pos:pos] = noise

        if len(buf) > max_len:
            del buf[max_len:]
    return bytes(buf)


@dataclass(slots=True)
class FuzzCampaignStats:
    """Structured receipt from a greybox or ByteStream fuzzing run."""

    target: str
    engine: str
    executions: int
    corpus_size: int
    unique_lines: int
    unique_branches: int
    new_cov_inputs: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "engine": self.engine,
            "executions": self.executions,
            "corpus_size": self.corpus_size,
            "unique_lines": self.unique_lines,
            "unique_branches": self.unique_branches,
            "new_cov_inputs": self.new_cov_inputs,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


class SysMonitoringGreyboxFuzzer:
    """Coverage-guided greybox fuzzer powered by Python 3.12+ `sys.monitoring`."""

    def __init__(
        self,
        target_fn: Callable[[bytes], None],
        *,
        target_name: str = "fuzz_target",
        package_markers: tuple[str, ...] = ("/tqr/", "/tqr_genesis/", "/tqr_maintenance/", "/tqr_private_"),
        seed: int = 20261227,
        dictionary: Sequence[bytes] = INTERESTING_BYTES,
        max_len: int = 4096,
    ) -> None:
        self.target_fn = target_fn
        self.target_name = target_name
        self.package_markers = package_markers
        self.rng = random.Random(seed)
        self.dictionary = list(dictionary) if dictionary else list(INTERESTING_BYTES)
        self.max_len = max_len

    def _is_instrumented_code(self, code: CodeType) -> bool:
        fname = code.co_filename.replace("\\", "/")
        return any(marker in fname for marker in self.package_markers)

    def run(
        self,
        initial_seeds: Sequence[bytes],
        *,
        iterations: int = 200,
    ) -> FuzzCampaignStats:
        t0 = time.perf_counter()
        queue: list[bytes] = [bytes(s) for s in initial_seeds if s] or [b"tqr_seed_0"]
        seen_hashes: set[str] = {hashlib.sha256(s).hexdigest()[:16] for s in queue}

        global_lines: set[tuple[str, int]] = set()
        global_branches: set[tuple[str, int, int]] = set()
        run_lines: set[tuple[str, int]] = set()
        run_branches: set[tuple[str, int, int]] = set()
        new_cov_inputs = 0

        mon = getattr(sys, "monitoring", None)
        tool_id = 4  # Reserved free monitoring slot (0..5)
        use_monitoring = False

        if mon is not None:
            try:
                if mon.get_tool(tool_id) is None:
                    mon.use_tool_id(tool_id, f"tqr_greybox_{self.target_name}")
                    use_monitoring = True
            except ValueError:
                use_monitoring = False

        if use_monitoring and mon is not None:
            disable_sentinel = mon.DISABLE

            def _on_py_start(code: CodeType, _offset: int) -> Any:
                if not self._is_instrumented_code(code):
                    return disable_sentinel
                return None

            def _on_line(code: CodeType, line_number: int) -> Any:
                if not self._is_instrumented_code(code):
                    return disable_sentinel
                run_lines.add((code.co_filename, line_number))
                return None

            def _on_branch(code: CodeType, instruction_offset: int, destination_offset: int) -> Any:
                if not self._is_instrumented_code(code):
                    return disable_sentinel
                run_branches.add((code.co_filename, instruction_offset, destination_offset))
                return None

            mon.register_callback(tool_id, mon.events.PY_START, _on_py_start)
            mon.register_callback(tool_id, mon.events.LINE, _on_line)
            mon.register_callback(tool_id, mon.events.BRANCH, _on_branch)
            mon.set_events(
                tool_id,
                mon.events.PY_START | mon.events.LINE | mon.events.BRANCH,
            )

        executions = 0
        try:
            # Phase 1: Replay initial seed queue
            for item in list(queue):
                run_lines.clear()
                run_branches.clear()
                self.target_fn(item)
                executions += 1
                if (run_lines - global_lines) or (run_branches - global_branches):
                    global_lines.update(run_lines)
                    global_branches.update(run_branches)

            # Phase 2: Coverage-guided Havoc mutation loop
            target_total = max(executions, int(iterations))
            while executions < target_total:
                parent = queue[self.rng.randrange(len(queue))]
                donor = queue[self.rng.randrange(len(queue))] if len(queue) > 1 else None
                candidate = mutate_bytes_havoc(
                    parent,
                    self.rng,
                    self.dictionary,
                    donor=donor,
                    max_len=self.max_len,
                )
                run_lines.clear()
                run_branches.clear()
                self.target_fn(candidate)
                executions += 1

                gained_line = bool(run_lines - global_lines)
                gained_branch = bool(run_branches - global_branches)
                if gained_line or gained_branch:
                    global_lines.update(run_lines)
                    global_branches.update(run_branches)
                    sig = hashlib.sha256(candidate).hexdigest()[:16]
                    if sig not in seen_hashes and len(queue) < 512:
                        seen_hashes.add(sig)
                        queue.append(candidate)
                        new_cov_inputs += 1
        finally:
            if use_monitoring and mon is not None:
                mon.set_events(tool_id, 0)
                mon.register_callback(tool_id, mon.events.PY_START, None)
                mon.register_callback(tool_id, mon.events.LINE, None)
                mon.register_callback(tool_id, mon.events.BRANCH, None)
                mon.free_tool_id(tool_id)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return FuzzCampaignStats(
            target=self.target_name,
            engine="sys.monitoring-greybox" if use_monitoring else "bytestream-havoc",
            executions=executions,
            corpus_size=len(queue),
            unique_lines=len(global_lines),
            unique_branches=len(global_branches),
            new_cov_inputs=new_cov_inputs,
            elapsed_ms=elapsed_ms,
        )


def load_corpus_seeds(corpus_dirs: Sequence[Path]) -> list[bytes]:
    """Load raw seed bytes from one or more corpus directories."""
    seeds: list[bytes] = []
    for d in corpus_dirs:
        if d.is_dir():
            for p in sorted(d.iterdir()):
                if p.is_file() and not p.name.startswith("."):
                    seeds.append(p.read_bytes())
    return seeds


def run_fuzz_cli(
    target_name: str,
    target_fn: Callable[[bytes], None],
    default_seeds: Sequence[bytes],
    *,
    argv: list[str] | None = None,
) -> int:
    """Standard CLI runner for every `fuzz_*.py` target (greybox + atheris LibFuzzer)."""
    parser = argparse.ArgumentParser(description=f"TQR Dual-Mode Fuzzer: {target_name}")
    parser.add_argument(
        "--engine",
        choices=("greybox", "bytestream", "atheris"),
        default="greybox",
        help="Execution engine (default: sys.monitoring coverage-guided greybox).",
    )
    parser.add_argument("--iterations", type=int, default=250, help="Total fuzz executions.")
    parser.add_argument("--seed", type=int, default=20261227, help="Deterministic PRNG seed.")
    parser.add_argument("-max_total_time", type=int, default=0)
    parser.add_argument("-timeout", type=int, default=5)
    parser.add_argument("-dict", dest="dict_path", type=str, default="")
    parser.add_argument("-artifact_prefix", type=str, default="/tmp/tqr_fuzz_artifacts/")
    parser.add_argument("--json", action="store_true", help="Emit JSON stats receipt.")
    parser.add_argument("corpus_dirs", nargs="*", default=[])
    args, unknown = parser.parse_known_args(argv)

    fuzz_dir = Path(__file__).resolve().parent
    dict_file = Path(args.dict_path) if args.dict_path else (fuzz_dir / "fuzz.dict")
    corpus_paths = [Path(p) for p in args.corpus_dirs]
    default_corpus_dir = fuzz_dir / "corpus" / target_name
    if default_corpus_dir.is_dir():
        corpus_paths.append(default_corpus_dir)

    if args.engine == "atheris" and HAS_ATHERIS and atheris is not None:
        Path(args.artifact_prefix).mkdir(parents=True, exist_ok=True)
        atheris_args = [sys.argv[0]]
        if args.max_total_time > 0:
            atheris_args.append(f"-max_total_time={args.max_total_time}")
        else:
            atheris_args.append(f"-runs={args.iterations}")
        if dict_file.is_file():
            atheris_args.append(f"-dict={dict_file}")
        if args.timeout > 0:
            atheris_args.append(f"-timeout={args.timeout}")
        atheris_args.append("-max_len=4096")
        atheris_args.append("-use_value_profile=1")
        atheris_args.append(f"-artifact_prefix={args.artifact_prefix}")
        atheris_args.extend(str(p) for p in corpus_paths if p.is_dir())
        atheris_args.extend(unknown)
        atheris.Setup(atheris_args, target_fn)
        atheris.Fuzz()
        return 0

    seeds = list(default_seeds) + load_corpus_seeds(corpus_paths)
    dictionary = load_fuzz_dictionary(dict_file)
    fuzzer = SysMonitoringGreyboxFuzzer(
        target_fn,
        target_name=target_name,
        seed=args.seed,
        dictionary=dictionary,
    )
    stats = fuzzer.run(seeds, iterations=args.iterations)
    if args.json:
        import json

        sys.stdout.write(json.dumps(stats.to_dict(), sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"[FUZZ PASS] target={stats.target} engine={stats.engine} "
            f"execs={stats.executions} lines={stats.unique_lines} "
            f"branches={stats.unique_branches} new_cov={stats.new_cov_inputs} "
            f"elapsed_ms={stats.elapsed_ms:.2f}\n"
        )
    return 0


__all__ = [
    "HAS_ATHERIS",
    "INTERESTING_BYTES",
    "ByteStreamFuzzedDataProvider",
    "FuzzCampaignStats",
    "SysMonitoringGreyboxFuzzer",
    "load_corpus_seeds",
    "load_fuzz_dictionary",
    "make_provider",
    "mutate_bytes_havoc",
    "run_fuzz_cli",
]
