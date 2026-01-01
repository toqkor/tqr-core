"""Transparent Rust/Python dual-kernel selector using pure-safe stdio worker or Python hook (AC-9)."""

from __future__ import annotations

import atexit
import contextlib
import importlib
import os
import struct
import subprocess
import sys
import threading
import weakref
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from tqr.identity import load_brand_profile
from tqr.kernel.fallback_py import (
    FallbackPythonKernel,
    KernelBackend,
    fast_search_bytes_py,
    palace_fsrs_py,
    palace_ppr_py,
    palace_subset_py,
    pulse_rollup_py,
    redact_pii_py,
    symbol_extract_py,
)

_REQUIRED_RUST_EXPORTS: tuple[str, ...] = (
    "scan_bytes",
    "sha256_hex",
    "merkle_root",
    "kahn_toposort",
    "rrf_score",
    "fast_search_bytes",
    "palace_ppr",
    "pulse_rollup",
    "palace_subset",
    "palace_fsrs",
    "redact_pii",
    "symbol_extract",
)

_EXPECTED_ABI_VERSION = 2
_EXPECTED_PROTOCOL_VERSION = 1
_MAX_FRAME_BYTES = 64 * 1024 * 1024
_MAX_U64 = (1 << 64) - 1
_MAX_COST_BOUND = sys.maxsize

_OP_HANDSHAKE = 0
_OP_SCAN_BYTES = 1
_OP_SHA256_HEX = 2
_OP_MERKLE_ROOT = 3
_OP_KAHN_TOPOSORT = 4
_OP_RRF_SCORE = 5
_OP_FAST_SEARCH = 6
_OP_PALACE_PPR = 7
_OP_PULSE_ROLLUP = 8
_OP_PALACE_SUBSET = 9
_OP_PALACE_FSRS = 10
_OP_REDACT_PII = 11
_OP_SYMBOL_EXTRACT = 12

_STATUS_OK = 0
_STATUS_DOMAIN_ERR = 1
_STATUS_FRAMING_ERR = 2

_STDIO_CACHE: dict[tuple[str, int, int], _StdioPipeRustBackend] = {}
_ACTIVE_STDIO_BACKENDS: weakref.WeakSet[_StdioPipeRustBackend] = weakref.WeakSet()


def _pack_bytes_slice(raw: bytes) -> bytes:
    data = bytes(raw)
    return struct.pack("<I", len(data)) + data


def _pack_byte_list(items: Sequence[bytes]) -> bytes:
    parts = [struct.pack("<I", len(items))]
    for item in items:
        raw = bytes(item)
        parts.append(struct.pack("<I", len(raw)))
        parts.append(raw)
    return b"".join(parts)


def _pack_str_list(items: Sequence[str]) -> bytes:
    parts = [struct.pack("<I", len(items))]
    for item in items:
        encoded = str(item).encode("utf-8")
        parts.append(struct.pack("<I", len(encoded)))
        parts.append(encoded)
    return b"".join(parts)


def _pack_str_pairs(edges: Sequence[tuple[str, str]]) -> bytes:
    parts = [struct.pack("<I", len(edges))]
    for src, dst in edges:
        src_b = str(src).encode("utf-8")
        dst_b = str(dst).encode("utf-8")
        parts.append(struct.pack("<I", len(src_b)))
        parts.append(src_b)
        parts.append(struct.pack("<I", len(dst_b)))
        parts.append(dst_b)
    return b"".join(parts)


def _pack_rankings(rankings: Sequence[Sequence[str]]) -> bytes:
    parts = [struct.pack("<I", len(rankings))]
    for ranking in rankings:
        parts.append(struct.pack("<I", len(ranking)))
        for doc_id in ranking:
            encoded = str(doc_id).encode("utf-8")
            parts.append(struct.pack("<I", len(encoded)))
            parts.append(encoded)
    return b"".join(parts)


def _unpack_str_list(buf: bytes) -> list[str]:
    if len(buf) < 4:
        raise RuntimeError("Malformed Rust stdio string list buffer")
    (count,) = struct.unpack_from("<I", buf, 0)
    cursor = 4
    out: list[str] = []
    for _ in range(count):
        if cursor + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio string length")
        (length,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        if cursor + length > len(buf):
            raise RuntimeError("Truncated Rust stdio string payload")
        out.append(buf[cursor : cursor + length].decode("utf-8"))
        cursor += length
    return out


def _unpack_hits(buf: bytes) -> list[tuple[int, int, int]]:
    if len(buf) < 8:
        raise RuntimeError("Malformed Rust stdio scan_bytes buffer")
    (count,) = struct.unpack_from("<Q", buf, 0)
    if 8 + count * 24 > len(buf):
        raise RuntimeError("Truncated Rust stdio scan_bytes payload")
    hits: list[tuple[int, int, int]] = []
    offset = 8
    for _ in range(count):
        pat_idx, byte_off, line_no = struct.unpack_from("<QQQ", buf, offset)
        hits.append((int(pat_idx), int(byte_off), int(line_no)))
        offset += 24
    return hits


def _unpack_rrf(buf: bytes) -> list[tuple[str, float]]:
    if len(buf) < 4:
        raise RuntimeError("Malformed Rust stdio rrf_score buffer")
    (count,) = struct.unpack_from("<I", buf, 0)
    cursor = 4
    out: list[tuple[str, float]] = []
    for _ in range(count):
        if cursor + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio rrf_score item length")
        (length,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        if cursor + length + 8 > len(buf):
            raise RuntimeError("Truncated Rust stdio rrf_score item payload")
        doc_id = buf[cursor : cursor + length].decode("utf-8")
        cursor += length
        (score,) = struct.unpack_from("<d", buf, cursor)
        cursor += 8
        out.append((doc_id, float(score)))
    return out


def _pack_weighted_edges(edges: Sequence[tuple[str, str, float, bool]]) -> bytes:
    parts = [struct.pack("<I", len(edges))]
    for src, dst, weight, bidir in edges:
        src_b = str(src).encode("utf-8")
        dst_b = str(dst).encode("utf-8")
        parts.append(struct.pack("<I", len(src_b)))
        parts.append(src_b)
        parts.append(struct.pack("<I", len(dst_b)))
        parts.append(dst_b)
        parts.append(struct.pack("<dB", float(weight), 1 if bidir else 0))
    return b"".join(parts)


def _pack_f64_list(values: Sequence[float]) -> bytes:
    parts = [struct.pack("<I", len(values))]
    for val in values:
        parts.append(struct.pack("<d", float(val)))
    return b"".join(parts)


def _unpack_search_hits(buf: bytes) -> list[tuple[int, int]]:
    if len(buf) < 8:
        raise RuntimeError("Malformed Rust stdio fast_search buffer")
    (count,) = struct.unpack_from("<Q", buf, 0)
    if 8 + count * 16 > len(buf):
        raise RuntimeError("Truncated Rust stdio fast_search payload")
    out: list[tuple[int, int]] = []
    offset = 8
    for _ in range(count):
        byte_off, line_no = struct.unpack_from("<QQ", buf, offset)
        out.append((int(byte_off), int(line_no)))
        offset += 16
    return out


def _unpack_pulse_rollup(buf: bytes) -> tuple[int, float, float, float, float, int]:
    if len(buf) != 48:
        raise RuntimeError("Malformed Rust stdio pulse_rollup buffer")
    total, rps, p50, p95, p99, errs = struct.unpack_from("<QddddQ", buf, 0)
    return (int(total), float(rps), float(p50), float(p95), float(p99), int(errs))


def _pack_subset_items(items: Sequence[tuple[str, float, int]]) -> bytes:
    parts = [struct.pack("<I", len(items))]
    for item_id, score, cost in items:
        id_b = str(item_id).encode("utf-8")
        parts.append(struct.pack("<I", len(id_b)))
        parts.append(id_b)
        parts.append(struct.pack("<dQ", float(score), max(0, int(cost))))
    return b"".join(parts)


def _unpack_fsrs_result(buf: bytes) -> tuple[float, float, float, int]:
    if len(buf) != 32:
        raise RuntimeError("Malformed Rust stdio palace_fsrs buffer")
    ns, nd, ret, days = struct.unpack_from("<dddQ", buf, 0)
    return (float(ns), float(nd), float(ret), int(days))


def _unpack_symbols(buf: bytes) -> list[tuple[str, str, int]]:
    if len(buf) < 4:
        raise RuntimeError("Malformed Rust stdio symbol_extract buffer")
    (count,) = struct.unpack_from("<I", buf, 0)
    cursor = 4
    out: list[tuple[str, str, int]] = []
    for _ in range(count):
        if cursor + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio symbol kind length")
        (klen,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        if cursor + klen + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio symbol kind")
        kind = buf[cursor : cursor + klen].decode("utf-8")
        cursor += klen
        (nlen,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        if cursor + nlen + 8 > len(buf):
            raise RuntimeError("Truncated Rust stdio symbol name")
        name = buf[cursor : cursor + nlen].decode("utf-8")
        cursor += nlen
        (line_no,) = struct.unpack_from("<Q", buf, cursor)
        cursor += 8
        out.append((kind, name, int(line_no)))
    return out


def _read_exact(stream: Any, size: int) -> bytes:
    """Read exactly `size` bytes from an unbuffered binary pipe stream."""
    if size == 0:
        return b""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise BrokenPipeError("tqr-core-rs stdio worker closed stdout unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _StdioPipeRustBackend:
    """Persistent `tqr-core-rs --serve-stdio` subprocess backend with fork-safe respawn."""

    def __init__(self, bin_path: Path) -> None:
        self.bin_path = Path(bin_path)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._owner_pid: int = os.getpid()
        self._closed = False
        with self._lock:
            self._spawn_locked()
        _ACTIVE_STDIO_BACKENDS.add(self)

    def _close_proc_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        is_parent_owner = self._owner_pid == os.getpid()
        stdin_fh = getattr(proc, "stdin", None)
        stdout_fh = getattr(proc, "stdout", None)
        try:
            if stdin_fh is not None:
                with contextlib.suppress(OSError):
                    stdin_fh.close()
            if is_parent_owner:
                with contextlib.suppress(OSError):
                    if proc.poll() is None:
                        try:
                            proc.wait(timeout=1.0)
                        except subprocess.TimeoutExpired:
                            proc.terminate()
                            try:
                                proc.wait(timeout=1.0)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait(timeout=1.0)
        finally:
            if stdout_fh is not None:
                with contextlib.suppress(OSError):
                    stdout_fh.close()

    def _exchange_once_locked(self, proc: subprocess.Popen[bytes], frame: bytes) -> bytes:
        stdin_fh = proc.stdin
        stdout_fh = proc.stdout
        if stdin_fh is None or stdout_fh is None:
            raise BrokenPipeError("tqr-core-rs stdio pipes are unavailable")

        wire = struct.pack("<I", len(frame)) + frame
        view = memoryview(wire)
        sent = 0
        while sent < len(wire):
            written = stdin_fh.write(view[sent:])
            if written is None or written <= 0:
                raise BrokenPipeError("tqr-core-rs stdin short write")
            sent += written
        stdin_fh.flush()

        hdr = _read_exact(stdout_fh, 5)
        status, resp_len = struct.unpack("<BI", hdr)
        if resp_len > _MAX_FRAME_BYTES:
            raise RuntimeError(
                f"tqr-core-rs response length {resp_len} exceeds {_MAX_FRAME_BYTES} byte cap"
            )
        payload = _read_exact(stdout_fh, resp_len)
        if status == _STATUS_OK:
            return payload
        message = (
            payload.decode("utf-8", errors="replace")
            or f"tqr-core-rs error status {status}"
        )
        if status == _STATUS_DOMAIN_ERR:
            raise ValueError(message)
        raise RuntimeError(message)

    def _spawn_locked(self) -> None:
        self._close_proc_locked()
        proc = subprocess.Popen(
            [str(self.bin_path), "--serve-stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            shell=False,
        )
        if proc.stdin is None or proc.stdout is None:
            self._proc = proc
            self._owner_pid = os.getpid()
            self._close_proc_locked()
            raise OSError(f"Failed to open stdio pipes for {self.bin_path}")
        self._proc = proc
        self._owner_pid = os.getpid()
        try:
            hs_payload = self._exchange_once_locked(proc, bytes([_OP_HANDSHAKE]))
            if len(hs_payload) != 8:
                raise OSError(
                    f"Malformed tqr-core-rs handshake payload length {len(hs_payload)}"
                )
            abi_ver, proto_ver = struct.unpack("<II", hs_payload)
            if abi_ver != _EXPECTED_ABI_VERSION or proto_ver != _EXPECTED_PROTOCOL_VERSION:
                raise OSError(
                    f"Incompatible tqr-core-rs handshake (abi={abi_ver}, proto={proto_ver}); "
                    f"expected ({_EXPECTED_ABI_VERSION}, {_EXPECTED_PROTOCOL_VERSION})"
                )
        except OSError:
            self._close_proc_locked()
            raise
        except (EOFError, RuntimeError, ValueError, struct.error) as exc:
            self._close_proc_locked()
            raise OSError(f"Failed tqr-core-rs stdio handshake: {exc}") from exc

    def _request(self, opcode: int, payload: bytes = b"") -> bytes:
        frame = bytes([opcode]) + payload
        if len(frame) > _MAX_FRAME_BYTES:
            raise ValueError(
                f"tqr-core-rs stdio frame size {len(frame)} exceeds {_MAX_FRAME_BYTES} byte cap"
            )
        with self._lock:
            if self._closed:
                raise RuntimeError("tqr-core-rs stdio backend is closed")
            for attempt in range(2):
                if (
                    self._proc is None
                    or self._owner_pid != os.getpid()
                    or self._proc.poll() is not None
                ):
                    self._spawn_locked()
                proc = self._proc
                if proc is None:
                    raise RuntimeError("tqr-core-rs stdio worker unavailable")
                try:
                    return self._exchange_once_locked(proc, frame)
                except (BrokenPipeError, EOFError, OSError) as exc:
                    self._close_proc_locked()
                    if attempt == 1:
                        raise RuntimeError(
                            f"tqr-core-rs stdio pipe failed after retry: {exc}"
                        ) from exc
            raise RuntimeError("tqr-core-rs stdio request failed")

    def close(self) -> None:
        """Close stdin, reap the worker process cleanly, and close stdout."""
        with self._lock:
            self._closed = True
            self._close_proc_locked()

    def sha256_hex(self, data: bytes) -> str:
        buf = self._request(_OP_SHA256_HEX, bytes(data))
        return buf.decode("ascii")

    def merkle_root(self, leaves: Sequence[str]) -> str:
        buf = self._request(_OP_MERKLE_ROOT, _pack_str_list(leaves))
        return buf.decode("ascii")

    def scan_bytes(
        self, data: bytes, patterns: Sequence[bytes]
    ) -> list[tuple[int, int, int]]:
        payload = _pack_bytes_slice(bytes(data)) + _pack_byte_list(patterns)
        return _unpack_hits(self._request(_OP_SCAN_BYTES, payload))

    def kahn_toposort(
        self, nodes: Sequence[str], edges: Sequence[tuple[str, str]]
    ) -> list[str]:
        payload = _pack_str_list(nodes) + _pack_str_pairs(edges)
        return _unpack_str_list(self._request(_OP_KAHN_TOPOSORT, payload))

    def rrf_score(
        self, rankings: Sequence[Sequence[str]], k: int
    ) -> list[tuple[str, float]]:
        if k < 0:
            raise ValueError(f"RRF constant k must be positive, got {k}")
        payload = struct.pack("<Q", int(k)) + _pack_rankings(rankings)
        return _unpack_rrf(self._request(_OP_RRF_SCORE, payload))

    def fast_search_bytes(
        self,
        data: bytes,
        needle: bytes,
        case_insensitive: bool = False,
        max_hits: int = 100,
    ) -> list[tuple[int, int]]:
        payload = (
            struct.pack("<BQ", 1 if case_insensitive else 0, max(0, int(max_hits)))
            + _pack_bytes_slice(bytes(data))
            + _pack_bytes_slice(bytes(needle))
        )
        return _unpack_search_hits(self._request(_OP_FAST_SEARCH, payload))

    def palace_ppr(
        self,
        nodes: Sequence[str],
        edges: Sequence[tuple[str, str, float, bool]],
        seeds: Sequence[str],
        damping: float = 0.85,
        max_iter: int = 50,
        tol: float = 1e-6,
    ) -> list[tuple[str, float]]:
        payload = (
            struct.pack("<dQd", float(damping), max(0, int(max_iter)), float(tol))
            + _pack_str_list(nodes)
            + _pack_weighted_edges(edges)
            + _pack_str_list(seeds)
        )
        return _unpack_rrf(self._request(_OP_PALACE_PPR, payload))

    def pulse_rollup(
        self,
        latencies_ms: Sequence[float],
        error_flags: Sequence[int],
        window_secs: float = 300.0,
    ) -> tuple[int, float, float, float, float, int]:
        err_bytes = bytes(1 if int(f) else 0 for f in error_flags)
        payload = (
            struct.pack("<d", float(window_secs))
            + _pack_f64_list(latencies_ms)
            + _pack_bytes_slice(err_bytes)
        )
        return _unpack_pulse_rollup(self._request(_OP_PULSE_ROLLUP, payload))

    def palace_subset(
        self,
        items: Sequence[tuple[str, float, int]],
        max_items: int = 20,
        max_cost: int | None = 2000,
    ) -> list[str]:
        if max_items <= 0 or not items or (max_cost is not None and int(max_cost) <= 0):
            return []
        eff_cost = _MAX_U64 if max_cost is None else min(int(max_cost), _MAX_U64)
        payload = (
            struct.pack("<QQ", min(max(0, int(max_items)), _MAX_U64), eff_cost)
            + _pack_subset_items(items)
        )
        return _unpack_str_list(self._request(_OP_PALACE_SUBSET, payload))

    def palace_fsrs(
        self,
        stability: float,
        difficulty: float,
        rating: int,
        elapsed_days: float = 0.0,
        desired_retention: float = 0.9,
    ) -> tuple[float, float, float, int]:
        if isinstance(rating, bool) or not (1 <= int(rating) <= 4):
            raise ValueError(
                f"FSRS rating must be 1 (Again), 2 (Hard), 3 (Good), or 4 (Easy); got {rating}"
            )
        payload = struct.pack(
            "<ddBdd",
            float(stability),
            float(difficulty),
            int(rating),
            float(elapsed_days),
            float(desired_retention),
        )
        return _unpack_fsrs_result(self._request(_OP_PALACE_FSRS, payload))

    def redact_pii(self, text: str) -> str:
        buf = self._request(_OP_REDACT_PII, text.encode("utf-8"))
        return buf.decode("utf-8", errors="replace")

    def symbol_extract(self, data: bytes) -> list[tuple[str, str, int]]:
        return _unpack_symbols(self._request(_OP_SYMBOL_EXTRACT, bytes(data)))


def _shutdown_stdio_backends() -> None:
    """Close all cached and active `tqr-core-rs --serve-stdio` workers at exit."""
    for backend in list(_STDIO_CACHE.values()):
        with contextlib.suppress(OSError):
            backend.close()
    _STDIO_CACHE.clear()
    for backend in list(_ACTIVE_STDIO_BACKENDS):
        with contextlib.suppress(OSError):
            backend.close()


atexit.register(_shutdown_stdio_backends)


def _binary_names() -> tuple[str, ...]:
    if sys.platform == "win32":
        return ("tqr-core-rs.exe", "tqr_core_rs.exe", "tqr-core-rs", "tqr_core_rs")
    return ("tqr-core-rs", "tqr_core_rs")


def _match_binary_override(raw_value: str, names: tuple[str, ...]) -> list[Path]:
    if not raw_value:
        return []
    cand = Path(raw_value).expanduser()
    if cand.is_file():
        if cand.name in names:
            return [cand]
        # Legacy TQR_RUST_LIB_PATH pointing at a shared library file falls back to sibling binary.
        for bin_name in names:
            sibling = cand.parent / bin_name
            if sibling.is_file():
                return [sibling]
        return [cand]
    if cand.is_dir():
        found = [cand / bin_name for bin_name in names if (cand / bin_name).is_file()]
        if found:
            return found
    return []


def _iter_rust_binary_candidates() -> list[Path]:
    """Return candidate `tqr-core-rs` executable paths in search priority order."""
    names = _binary_names()

    env_bin = os.environ.get("TQR_RUST_BIN_PATH", "").strip()
    if env_bin:
        direct = Path(env_bin).expanduser()
        if direct.is_file():
            return [direct]
        if direct.is_dir():
            found = [direct / bin_name for bin_name in names if (direct / bin_name).is_file()]
            if found:
                return found

    env_lib = os.environ.get("TQR_RUST_LIB_PATH", "").strip()
    if env_lib:
        legacy_hits = _match_binary_override(env_lib, names)
        if legacy_hits:
            return legacy_hits

    try:
        profile = load_brand_profile()
        slug = profile.slug
        env_prefix = profile.env_prefix
    except (OSError, ValueError):
        slug = "tqr"
        env_prefix = "TQR"

    search_dirs: list[Path] = []
    for cache_key in (f"{env_prefix}_CACHE_DIR", "TQR_CACHE_DIR"):
        cache_override = os.environ.get(cache_key, "").strip()
        if cache_override:
            cache_base = Path(cache_override).expanduser()
            search_dirs.append(cache_base / "native")
            search_dirs.append(cache_base)

    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache:
        xdg_base = Path(xdg_cache).expanduser()
        search_dirs.append(xdg_base / slug / "native")
        if slug != "tqr":
            search_dirs.append(xdg_base / "tqr" / "native")

    home = Path.home()
    if slug != "tqr":
        search_dirs.append(home / ".cache" / slug / "native")
    search_dirs.append(home / ".cache" / "tqr" / "native")
    search_dirs.append(home / ".local" / "bin")
    search_dirs.append(Path("/usr/local/bin"))

    # Source checkout relative to <repo_root>/src/tqr/kernel/rust_bridge.py
    repo_root = Path(__file__).resolve().parents[3]
    search_dirs.append(repo_root / "rust" / "tqr_core_rs" / "target" / "release")
    search_dirs.append(repo_root / "rust" / "tqr_core_rs" / "target" / "debug")

    candidates: list[Path] = []
    seen_dirs: set[Path] = set()
    for directory in search_dirs:
        if directory in seen_dirs:
            continue
        seen_dirs.add(directory)
        if not directory.is_dir():
            continue
        for bin_name in names:
            candidate = directory / bin_name
            if candidate.is_file():
                candidates.append(candidate)
    return candidates


def find_rust_binary_path() -> Path | None:
    """Locate a compiled `tqr-core-rs` worker binary on disk."""
    candidates = _iter_rust_binary_candidates()
    return candidates[0] if candidates else None


def find_rust_library_path() -> Path | None:
    """Backward-compatible alias for `find_rust_binary_path()`."""
    return find_rust_binary_path()


class RustKernelAdapter:
    """Thin adapter exposing compiled tqr_core_rs (hook module or stdio worker) via KernelBackend."""

    backend_name: str = "rust"

    def __init__(self, native_module: Any) -> None:
        self._mod = native_module

    def scan_bytes(
        self, data: bytes, patterns: Sequence[bytes]
    ) -> list[tuple[int, int, int]]:
        raw = self._mod.scan_bytes(data, list(patterns))
        return [(int(a), int(b), int(c)) for a, b, c in raw]

    def sha256_hex(self, data: bytes) -> str:
        return str(self._mod.sha256_hex(data))

    def merkle_root(self, leaves: Sequence[str]) -> str:
        return str(self._mod.merkle_root(list(leaves)))

    def kahn_toposort(
        self, nodes: Sequence[str], edges: Sequence[tuple[str, str]]
    ) -> list[str]:
        return [str(node) for node in self._mod.kahn_toposort(list(nodes), list(edges))]

    def rrf_score(
        self, rankings: Sequence[Sequence[str]], *, k: int = 60
    ) -> list[tuple[str, float]]:
        raw = self._mod.rrf_score([list(r) for r in rankings], int(k))
        return [(str(doc_id), float(score)) for doc_id, score in raw]

    def fast_search_bytes(
        self,
        data: bytes,
        needle: bytes,
        *,
        case_insensitive: bool = False,
        max_hits: int = 100,
    ) -> list[tuple[int, int]]:
        fn = getattr(self._mod, "fast_search_bytes", None)
        if callable(fn):
            raw = fn(data, needle, bool(case_insensitive), int(max_hits))
            return [(int(off), int(line)) for off, line in raw]
        return fast_search_bytes_py(
            data, needle, case_insensitive=case_insensitive, max_hits=max_hits
        )

    def palace_ppr(
        self,
        nodes: Sequence[str],
        edges: Sequence[tuple[str, str, float, bool]],
        seeds: Sequence[str],
        *,
        damping: float = 0.85,
        max_iter: int = 50,
        tol: float = 1e-6,
    ) -> list[tuple[str, float]]:
        fn = getattr(self._mod, "palace_ppr", None)
        if callable(fn):
            raw = fn(
                list(nodes),
                list(edges),
                list(seeds),
                float(damping),
                int(max_iter),
                float(tol),
            )
            return [(str(node), float(score)) for node, score in raw]
        return palace_ppr_py(
            nodes, edges, seeds, damping=damping, max_iter=max_iter, tol=tol
        )

    def pulse_rollup(
        self,
        latencies_ms: Sequence[float],
        error_flags: Sequence[int],
        *,
        window_secs: float = 300.0,
    ) -> tuple[int, float, float, float, float, int]:
        fn = getattr(self._mod, "pulse_rollup", None)
        if callable(fn):
            total, rps, p50, p95, p99, errs = fn(
                list(latencies_ms), list(error_flags), float(window_secs)
            )
            return (int(total), float(rps), float(p50), float(p95), float(p99), int(errs))
        return pulse_rollup_py(latencies_ms, error_flags, window_secs=window_secs)

    def palace_subset(
        self,
        items: Sequence[tuple[str, float, int]],
        *,
        max_items: int = 20,
        max_cost: int | None = 2000,
    ) -> list[str]:
        if max_items <= 0 or not items or (max_cost is not None and int(max_cost) <= 0):
            return []
        fn = getattr(self._mod, "palace_subset", None)
        if callable(fn):
            eff_cost = _MAX_COST_BOUND if max_cost is None else int(max_cost)
            return [str(x) for x in fn(list(items), int(max_items), eff_cost)]
        return palace_subset_py(items, max_items=max_items, max_cost=max_cost)

    def palace_fsrs(
        self,
        stability: float,
        difficulty: float,
        rating: int,
        *,
        elapsed_days: float = 0.0,
        desired_retention: float = 0.9,
    ) -> tuple[float, float, float, int]:
        if isinstance(rating, bool) or not (1 <= int(rating) <= 4):
            raise ValueError(
                f"FSRS rating must be 1 (Again), 2 (Hard), 3 (Good), or 4 (Easy); got {rating}"
            )
        fn = getattr(self._mod, "palace_fsrs", None)
        if callable(fn):
            ns, nd, ret, days = fn(
                float(stability),
                float(difficulty),
                int(rating),
                float(elapsed_days),
                float(desired_retention),
            )
            return (float(ns), float(nd), float(ret), int(days))
        return palace_fsrs_py(
            stability,
            difficulty,
            rating,
            elapsed_days=elapsed_days,
            desired_retention=desired_retention,
        )

    def redact_pii(self, text: str) -> str:
        fn = getattr(self._mod, "redact_pii", None)
        if callable(fn):
            return str(fn(str(text)))
        return redact_pii_py(text)

    def symbol_extract(self, data: bytes) -> list[tuple[str, str, int]]:
        fn = getattr(self._mod, "symbol_extract", None)
        if callable(fn):
            raw = fn(bytes(data))
            return [(str(k), str(n), int(ln)) for k, n, ln in raw]
        return symbol_extract_py(data)


_ORIGINAL_FIND_RUST_BINARY_PATH = find_rust_binary_path
_ORIGINAL_FIND_RUST_LIBRARY_PATH = find_rust_library_path


def _try_load_stdio_backend() -> _StdioPipeRustBackend | None:
    if find_rust_library_path is not _ORIGINAL_FIND_RUST_LIBRARY_PATH:
        first_path = find_rust_library_path()
    else:
        first_path = find_rust_binary_path()
    if first_path is None:
        return None
    if (
        find_rust_binary_path is _ORIGINAL_FIND_RUST_BINARY_PATH
        and find_rust_library_path is _ORIGINAL_FIND_RUST_LIBRARY_PATH
    ):
        candidates = [
            first_path,
            *(p for p in _iter_rust_binary_candidates() if p != first_path),
        ]
    else:
        candidates = [first_path]

    pid = os.getpid()
    for bin_path in candidates:
        try:
            resolved = bin_path.resolve()
            mtime_ns = resolved.stat().st_mtime_ns
        except OSError:
            continue

        cache_key = (str(resolved), mtime_ns, pid)
        cached = _STDIO_CACHE.get(cache_key)
        if cached is not None and not cached._closed:
            return cached

        try:
            backend = _StdioPipeRustBackend(resolved)
        except OSError:
            continue
        _STDIO_CACHE[cache_key] = backend
        return backend
    return None


def _try_import_rust_module() -> Any | None:
    # 1. Check test-injected or in-process `tqr_core_rs` module hook.
    try:
        mod = importlib.import_module("tqr_core_rs")
        if all(callable(getattr(mod, name, None)) for name in _REQUIRED_RUST_EXPORTS):
            return mod
    except ImportError:
        pass

    # 2. Launch or reuse persistent pure-safe `tqr-core-rs --serve-stdio` worker.
    return _try_load_stdio_backend()


def is_rust_available() -> bool:
    """Return True when `tqr_core_rs` hook module or `tqr-core-rs` stdio worker is active."""
    return _try_import_rust_module() is not None


def get_kernel(*, prefer_rust: bool = True) -> KernelBackend:
    """Return compiled Rust kernel when available, else 100% pure-Python fallback."""
    force_py = os.environ.get("TQR_FORCE_PY_KERNEL", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if prefer_rust and not force_py:
        native = _try_import_rust_module()
        if native is not None:
            return RustKernelAdapter(native)
    return FallbackPythonKernel()


def get_kernel_backend_name(kernel: KernelBackend | None = None) -> str:
    """Return canonical active kernel backend label (`rust` or `python`)."""
    active = kernel if kernel is not None else get_kernel()
    for attr in ("backend_name", "backend", "name", "engine"):
        val = getattr(active, attr, None)
        if isinstance(val, str) and val:
            return val
    return type(active).__name__.lower()
