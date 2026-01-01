"""Transactional OS lifecycle engine: granular plans, hash-chained WAL, and atomic generations.

Implements universal --dry-run parity, file-level ExecutionPlan actions, binary SHA-256 Merkle
roots, atomic POSIX os.replace() generation flips, deterministic install-receipt.json rollback,
and a permanent zero-deletion guard for preserved legacy workspaces.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import threading
import tomllib
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from tqr.config import is_secret_config_relpath, iter_declarative_config_files
from tqr.kernel.rust_bridge import try_rust_verify_wal_chain

_fcntl: Any
try:
    import fcntl as _fcntl_mod

    _fcntl = _fcntl_mod
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

GENESIS_HASH = "0" * 64

ActionKind = Literal[
    "mkdir",
    "write_file",
    "copy_file",
    "symlink",
    "chmod",
    "merge_json",
    "merge_block",
    "remove_file",
    "move_path",
    "sqlite_exec",
]


class LegacyImmutabilityError(PermissionError):
    """Raised when any transaction attempts to mutate or delete a preserved legacy directory."""


class TransactionFailureError(RuntimeError):
    """Raised when a staged transaction step fails and triggers atomic rollback."""


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with Z suffix."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: Any) -> str:
    """Serialize obj into deterministic canonical JSON for cryptographic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[str, int]:
    """Stream binary chunks from path to compute (sha256_hex, size_bytes) without decoding."""
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def format_mode(mode: int) -> str:
    """Format POSIX permission bits as an octal string (e.g., '0600')."""
    return f"0{stat.S_IMODE(mode):03o}"


def compute_merkle_root(entries: Sequence[tuple[str, str]]) -> str:
    """Compute a deterministic binary SHA-256 Merkle root over sorted (relpath, file_sha256)."""
    if not entries:
        return sha256_bytes(b"")
    ordered = sorted(entries, key=lambda pair: pair[0])
    level = [sha256_bytes(f"{rel}:{digest}".encode()) for rel, digest in ordered]
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(sha256_bytes(f"{left}{right}".encode("ascii")))
        level = next_level
    return level[0]


def _verify_wal_chain_stream(
    wal_path: Path,
    *,
    start_offset: int = 0,
    start_line: int = 1,
    prev_hash: str = GENESIS_HASH,
    prior_errors: Sequence[str] = (),
) -> tuple[bool, list[str]]:
    """Stream-verify JSONL WAL lines in O(1) memory from an optional byte offset."""
    errors: list[str] = list(prior_errors)
    try:
        file_size = wal_path.stat().st_size
    except OSError as err:
        return False, [f"Unable to read WAL {wal_path}: {err}"]

    if file_size == 0 and start_offset == 0:
        return False, [f"WAL file is empty: {wal_path}"]

    cur_prev = prev_hash
    line_num = start_line if start_line >= 1 else 1
    try:
        with wal_path.open("rb") as handle:
            if start_offset > 0:
                handle.seek(start_offset, os.SEEK_SET)
            for raw_bytes in handle:
                try:
                    raw = raw_bytes.decode("utf-8")
                except UnicodeDecodeError as err:
                    errors.append(f"Invalid JSON at WAL line {line_num}: {err}")
                    break
                stripped = raw.strip()
                if not stripped:
                    line_num += 1
                    continue
                try:
                    entry = json.loads(stripped)
                except json.JSONDecodeError as err:
                    errors.append(f"Invalid JSON at WAL line {line_num}: {err}")
                    break
                if not isinstance(entry, dict):
                    errors.append(f"Non-object WAL record at line {line_num}")
                    break
                recorded_prev = str(entry.get("prev_hash", ""))
                if not hmac.compare_digest(recorded_prev, cur_prev):
                    errors.append(f"WAL prev_hash break at line {line_num}")
                recorded_hash = str(entry.pop("entry_hash", ""))
                expected_hash = sha256_bytes(canonical_json(entry).encode("utf-8"))
                if not hmac.compare_digest(recorded_hash, expected_hash):
                    errors.append(f"WAL entry_hash mismatch at line {line_num}")
                cur_prev = recorded_hash
                line_num += 1
    except OSError as err:
        return False, [f"Unable to read WAL {wal_path}: {err}"]

    return len(errors) == 0, errors


def verify_wal_chain(wal_path: Path) -> tuple[bool, list[str]]:
    """Verify hash-chained JSONL WAL integrity using Opcode 16 Rust verifier or streaming Python."""
    if not wal_path.exists():
        return False, [f"WAL file not found: {wal_path}"]

    rust_res = try_rust_verify_wal_chain(wal_path, genesis_hash=GENESIS_HASH)
    if rust_res is not None:
        if rust_res.get("mode") == 0:
            return bool(rust_res.get("valid", False)), list(rust_res.get("errors", []))
        if rust_res.get("mode") == 1:
            return _verify_wal_chain_stream(
                wal_path,
                start_offset=int(rust_res.get("resume_byte_offset", 0)),
                start_line=int(rust_res.get("resume_line_num", 1)),
                prev_hash=str(rust_res.get("resume_prev_hash", GENESIS_HASH)),
                prior_errors=rust_res.get("prior_errors", ()),
            )

    return _verify_wal_chain_stream(wal_path)


def _read_wal_tail(wal_path: Path) -> tuple[int, str]:
    """Return (last_seq, last_entry_hash) in O(1) by seeking backward from EOF."""
    if not wal_path.exists():
        return 0, GENESIS_HASH
    with wal_path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        file_len = fh.tell()
        if file_len == 0:
            return 0, GENESIS_HASH
        chunk_size = 8192
        read_end = file_len
        buf = b""
        while read_end > 0:
            chunk_start = max(0, read_end - chunk_size)
            fh.seek(chunk_start, os.SEEK_SET)
            chunk = fh.read(read_end - chunk_start)
            buf = chunk + buf
            read_end = chunk_start
            stripped = buf.rstrip()
            if not stripped:
                buf = b""
                continue
            nl_idx = stripped.rfind(b"\n")
            if nl_idx != -1:
                last = json.loads(stripped[nl_idx + 1 :].decode("utf-8"))
                return int(last.get("seq", 1)), str(last.get("entry_hash", GENESIS_HASH))
            if read_end == 0:
                last = json.loads(stripped.decode("utf-8"))
                return int(last.get("seq", 1)), str(last.get("entry_hash", GENESIS_HASH))
    return 0, GENESIS_HASH


_WAL_THREAD_LOCK = threading.Lock()
_BATCH_FAST_KINDS: frozenset[str] = frozenset(
    {"mkdir", "write_file", "merge_json", "merge_block", "copy_file", "symlink", "remove_file"}
)


@contextlib.contextmanager
def _wal_file_lock(wal_path: Path) -> Iterator[None]:
    """Acquire exclusive thread + POSIX flock on wal_path's sibling lock file."""
    wal_path = Path(wal_path)
    wal_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = wal_path.parent / f".{wal_path.name}.lock"
    with _WAL_THREAD_LOCK:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            with contextlib.suppress(OSError):
                os.chmod(lock_path, 0o600)
            if _fcntl is not None:
                _fcntl.flock(lock_fd, _fcntl.LOCK_EX)
            try:
                yield
            finally:
                if _fcntl is not None:
                    with contextlib.suppress(OSError):
                        _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _write_wal_bytes_locked(wal_path: Path, data: bytes) -> None:
    """Append pre-encoded WAL JSONL bytes and fsync once under caller's WAL lock."""
    if not data:
        return
    wal_fd = os.open(str(wal_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        with contextlib.suppress(OSError):
            os.chmod(wal_path, 0o600)
        with os.fdopen(wal_fd, "ab") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(wal_fd)
        raise


def _encode_wal_record(
    *,
    seq: int,
    prev_hash: str,
    tx_id: str,
    action: str,
    target: Path | str,
    details: dict[str, Any] | None = None,
    timestamp: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Build one canonical hash-chained WAL entry and its UTF-8 JSONL line bytes."""
    payload: dict[str, Any] = {
        "action": action,
        "details": details or {},
        "prev_hash": prev_hash,
        "seq": seq + 1,
        "target": str(target),
        "timestamp": timestamp if timestamp is not None else utc_now_iso(),
        "tx_id": tx_id,
    }
    entry_hash = sha256_bytes(canonical_json(payload).encode("utf-8"))
    entry = dict(payload)
    entry["entry_hash"] = entry_hash
    return entry, (canonical_json(entry) + "\n").encode("utf-8")


def append_wal_entry(
    wal_path: Path,
    *,
    tx_id: str,
    action: str,
    target: Path | str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one hash-chained entry to wal.jsonl under flock + 0600 + fsync."""
    wal_path = Path(wal_path)
    with _wal_file_lock(wal_path):
        seq, prev_hash = _read_wal_tail(wal_path)
        entry, line_bytes = _encode_wal_record(
            seq=seq,
            prev_hash=prev_hash,
            tx_id=tx_id,
            action=action,
            target=target,
            details=details,
        )
        _write_wal_bytes_locked(wal_path, line_bytes)
        return entry


def atomic_write_bytes(target: Path, data: bytes, *, mode: int | None = None) -> None:
    """Write bytes atomically via sibling temp file and POSIX os.replace()."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp_path, stat.S_IMODE(mode))
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(target: Path, content: str, *, mode: int | None = None) -> None:
    """Write UTF-8 text atomically via sibling temp file and POSIX os.replace()."""
    atomic_write_bytes(target, content.encode("utf-8"), mode=mode)


def atomic_symlink(link_path: Path, target_str: str) -> None:
    """Create or update a symlink atomically using a staging symlink and os.replace()."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.tmp.{uuid.uuid4().hex[:10]}"
    try:
        os.symlink(target_str, tmp_link)
        os.replace(tmp_link, link_path)
    except BaseException:
        if tmp_link.is_symlink() or tmp_link.exists():
            tmp_link.unlink(missing_ok=True)
        raise


class _ThreadLockState(threading.local):
    """Per-thread re-entrant lock depth map keyed by (pid, tid, resolved_lock_path)."""

    def __init__(self) -> None:
        super().__init__()
        self.depths: dict[tuple[int, int, str], int] = {}


_LOCK_STATE = _ThreadLockState()


@contextlib.contextmanager
def transaction_lock(state_dir: Path) -> Iterator[None]:
    """Acquire a re-entrant exclusive POSIX advisory flock on state_dir/.tx.lock."""
    state_root = Path(state_dir)
    state_root.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(state_root, 0o700)
    lock_path = state_root / ".tx.lock"
    lock_key = (os.getpid(), threading.get_ident(), str(lock_path.resolve()))
    depths = _LOCK_STATE.depths
    current_depth = depths.get(lock_key, 0)
    if current_depth > 0:
        depths[lock_key] = current_depth + 1
        try:
            yield
        finally:
            remaining = depths.get(lock_key, 1) - 1
            if remaining <= 0:
                depths.pop(lock_key, None)
            else:
                depths[lock_key] = remaining
        return

    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
        depths[lock_key] = 1
        try:
            yield
        finally:
            depths.pop(lock_key, None)
            if _fcntl is not None:
                with contextlib.suppress(OSError):
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _path_is_equal_or_descendant(cand_str: str, root_str: str) -> bool:
    if cand_str == root_str:
        return True
    prefix = root_str if root_str.endswith(os.sep) else f"{root_str}{os.sep}"
    return cand_str.startswith(prefix)


def _resolve_with_parent_cache(path_abs: str, parent_cache: dict[str, str]) -> str:
    parent_str, name = os.path.split(path_abs)
    if not name:
        cached_root = parent_cache.get(path_abs)
        if cached_root is None:
            cached_root = os.path.realpath(path_abs)
            parent_cache[path_abs] = cached_root
        return cached_root
    if os.path.islink(path_abs):
        return os.path.realpath(path_abs)
    parent_real = parent_cache.get(parent_str)
    if parent_real is None:
        parent_real = os.path.realpath(parent_str)
        parent_cache[parent_str] = parent_real
    return os.path.join(parent_real, name)


def _is_within_path(
    candidate: Path,
    protected_root: Path,
    *,
    parent_cache: dict[str, str] | None = None,
    resolved_root: tuple[str, str] | None = None,
) -> bool:
    """Return True if candidate resolves to protected_root or any descendant inside it."""
    try:
        cand_abs = os.path.abspath(str(candidate))
        if resolved_root is not None:
            root_abs, root_real = resolved_root
        else:
            root_abs = os.path.abspath(str(protected_root))
            root_real = os.path.realpath(root_abs)
        if _path_is_equal_or_descendant(cand_abs, root_abs):
            return True
        cand_real = (
            _resolve_with_parent_cache(cand_abs, parent_cache)
            if parent_cache is not None
            else os.path.realpath(cand_abs)
        )
        return _path_is_equal_or_descendant(cand_real, root_real)
    except OSError:
        return False


def _next_generation_number(state_dir: Path) -> int:
    """Inspect generations/ under state_dir and return the next integer generation index."""
    gens_dir = state_dir / "generations"
    if not gens_dir.exists():
        return 1
    max_num = 0
    for child in gens_dir.iterdir():
        if child.is_dir() and child.name.startswith("gen-"):
            suffix = child.name[4:]
            if suffix.isdigit():
                max_num = max(max_num, int(suffix))
    return max_num + 1


def _collect_config_merkle_entries(config_dir: Path) -> tuple[list[dict[str, Any]], str]:
    """Collect sorted file metadata under config_dir and compute their binary Merkle root."""
    file_records: list[dict[str, Any]] = []
    pairs: list[tuple[str, str]] = []
    if not config_dir.exists():
        return file_records, compute_merkle_root(pairs)

    for path in sorted(config_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(config_dir).as_posix()
        digest, size = sha256_file(path)
        mode_str = format_mode(path.stat().st_mode)
        is_secret = is_secret_config_relpath(rel)
        file_records.append(
            {
                "relpath": rel,
                "abs_path": str(path),
                "sha256": digest,
                "size_bytes": size,
                "mode": mode_str,
                "is_secret": is_secret,
            }
        )
        pairs.append((rel, digest))
    return file_records, compute_merkle_root(pairs)


@dataclass(frozen=True)
class PlanAction:
    """One granular, inspectable filesystem or state action inside an ExecutionPlan."""

    kind: ActionKind
    target: Path
    description: str
    content: str | None = None
    source: Path | None = None
    mode: int | None = None
    link_target: str | None = None
    is_secret: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize action safely (never exposing secret payloads)."""
        data: dict[str, Any] = {
            "kind": self.kind,
            "target": str(self.target),
            "description": self.description,
            "is_secret": self.is_secret,
        }
        if self.mode is not None:
            data["mode"] = format_mode(self.mode)
        if self.source is not None:
            data["source"] = str(self.source)
        if self.link_target is not None:
            data["link_target"] = self.link_target
        if self.content is not None:
            data["content_bytes"] = len(self.content.encode("utf-8"))
            data["content_sha256"] = sha256_bytes(self.content.encode("utf-8"))
        if self.metadata:
            data["metadata"] = dict(self.metadata)
        return data


@dataclass
class ExecutionPlan:
    """Declarative file-level execution plan compiled before any disk mutation."""

    operation: str
    slug: str
    display_name: str
    config_dir: Path
    state_dir: Path
    actions: list[PlanAction] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add(self, action: PlanAction) -> None:
        """Append a PlanAction to this plan."""
        self.actions.append(action)

    def preview_text(self) -> str:
        """Render a human-readable granular diff preview of all planned actions."""
        lines = [
            f"ExecutionPlan: operation={self.operation} slug={self.slug} "
            f"actions={len(self.actions)}",
            f"  config_dir: {self.config_dir}",
            f"  state_dir:  {self.state_dir}",
        ]
        for idx, action in enumerate(self.actions, start=1):
            mode_note = f" mode={format_mode(action.mode)}" if action.mode is not None else ""
            if action.kind == "symlink" and action.link_target is not None:
                detail = f" -> {action.link_target}"
            elif action.kind in ("copy_file", "move_path") and action.source is not None:
                detail = f" <- {action.source}"
            elif action.content is not None:
                detail = f" ({len(action.content.encode('utf-8'))} bytes)"
            else:
                detail = ""
            lines.append(
                f"  [{idx:02d}] {action.kind.upper():<11} {action.target}{detail}{mode_note} "
                f"# {action.description}"
            )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the plan."""
        return {
            "operation": self.operation,
            "slug": self.slug,
            "display_name": self.display_name,
            "config_dir": str(self.config_dir),
            "state_dir": str(self.state_dir),
            "action_count": len(self.actions),
            "actions": [action.to_dict() for action in self.actions],
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class TransactionResult:
    """Outcome summary returned by TransactionEngine.execute and rollback_from_receipt."""

    tx_id: str
    operation: str
    dry_run: bool
    committed: bool
    rolled_back: bool
    generation: str | None
    merkle_root: str | None
    wal_head_hash: str | None
    receipt_path: Path | None
    actions_planned: int
    actions_executed: int
    preview: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize result into JSON-safe dict."""
        return {
            "tx_id": self.tx_id,
            "operation": self.operation,
            "dry_run": self.dry_run,
            "committed": self.committed,
            "rolled_back": self.rolled_back,
            "generation": self.generation,
            "merkle_root": self.merkle_root,
            "wal_head_hash": self.wal_head_hash,
            "receipt_path": str(self.receipt_path) if self.receipt_path else None,
            "actions_planned": self.actions_planned,
            "actions_executed": self.actions_executed,
            "error": self.error,
        }


@dataclass
class _PreTxEntry:
    """Snapshot of one filesystem entry before mutation so rollback restores exact pre-tx state."""

    path: Path
    existed: bool
    is_dir: bool = False
    is_symlink: bool = False
    symlink_target: str | None = None
    file_bytes: bytes | None = None
    mode: int | None = None


class TransactionEngine:
    """Staged transactional filesystem engine with WAL, Merkle generations, and atomic rollback."""

    def __init__(
        self,
        state_dir: Path,
        config_dir: Path,
        *,
        slug: str = "tqr",
        display_name: str = "TQR",
        legacy_guard_paths: Iterable[Path] = (),
    ) -> None:
        self.state_dir = Path(state_dir)
        self.config_dir = Path(config_dir)
        self.slug = slug
        self.display_name = display_name
        self.legacy_guard_paths: tuple[Path, ...] = tuple(Path(p) for p in legacy_guard_paths)
        self._resolved_legacy_guards: tuple[tuple[str, str], ...] = tuple(
            (os.path.abspath(str(p)), os.path.realpath(os.path.abspath(str(p))))
            for p in self.legacy_guard_paths
        )
        self._executed_moves: list[tuple[Path, Path]] = []

    def _assert_not_legacy(
        self,
        path: Path,
        operation: str,
        *,
        parent_cache: dict[str, str] | None = None,
    ) -> None:
        """Fail closed if path lies inside any permanently preserved legacy workspace."""
        for guarded, resolved_guard in zip(
            self.legacy_guard_paths, self._resolved_legacy_guards, strict=True
        ):
            if _is_within_path(
                path,
                guarded,
                parent_cache=parent_cache,
                resolved_root=resolved_guard,
            ):
                raise LegacyImmutabilityError(
                    f"Blocked {operation} on permanently preserved legacy path: {path}"
                )

    def _validate_plan_guards(self, plan: ExecutionPlan) -> None:
        """Check every action in plan against legacy immutability guards prior to execution."""
        if not self.legacy_guard_paths:
            return
        parent_cache: dict[str, str] = {}
        for action in plan.actions:
            self._assert_not_legacy(action.target, action.kind, parent_cache=parent_cache)
            if action.kind == "move_path" and action.source is not None:
                self._assert_not_legacy(
                    action.source, "move_path(source)", parent_cache=parent_cache
                )

    @staticmethod
    def _snapshot_path(path: Path) -> _PreTxEntry:
        """Capture exact pre-transaction state for path (file bytes, mode, symlink, or dir)."""
        if path.is_symlink():
            return _PreTxEntry(
                path=path,
                existed=True,
                is_symlink=True,
                symlink_target=os.readlink(path),
            )
        if not path.exists():
            return _PreTxEntry(path=path, existed=False)
        st = path.stat()
        if path.is_dir():
            return _PreTxEntry(
                path=path,
                existed=True,
                is_dir=True,
                mode=stat.S_IMODE(st.st_mode),
            )
        return _PreTxEntry(
            path=path,
            existed=True,
            is_dir=False,
            file_bytes=path.read_bytes(),
            mode=stat.S_IMODE(st.st_mode),
        )

    @staticmethod
    def _restore_snapshots(
        snapshots: dict[Path, _PreTxEntry],
        created_dirs: list[Path],
        tmp_stage_dir: Path | None,
        executed_moves: Sequence[tuple[Path, Path]] = (),
    ) -> None:
        """Restore exact pre-transaction filesystem state and remove staging dirs."""
        if tmp_stage_dir is not None and tmp_stage_dir.exists():
            shutil.rmtree(tmp_stage_dir, ignore_errors=True)

        # FIRST replay executed move_path operations in reverse BEFORE deleting
        # newly created paths so directory relocation rollbacks NEVER destroy user data.
        for src, dst in reversed(list(executed_moves)):
            if (dst.exists() or dst.is_symlink()) and not src.exists() and not src.is_symlink():
                src.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dst), str(src))

        # Restore or delete non-directory entries in reverse registration order.
        for path, snap in reversed(list(snapshots.items())):
            if snap.is_dir:
                continue
            if not snap.existed:
                if path.is_symlink() or path.is_file():
                    path.unlink(missing_ok=True)
                elif path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
            elif snap.is_symlink and snap.symlink_target is not None:
                atomic_symlink(path, snap.symlink_target)
            elif snap.file_bytes is not None:
                atomic_write_bytes(path, snap.file_bytes, mode=snap.mode)

        # Restore pre-existing directory modes if modified.
        for path, snap in reversed(list(snapshots.items())):
            if snap.existed and snap.is_dir and snap.mode is not None and path.is_dir():
                with contextlib.suppress(OSError):
                    os.chmod(path, snap.mode)

        # Remove newly created directories deepest-first when empty.
        for directory in sorted(set(created_dirs), key=lambda p: len(p.parts), reverse=True):
            if directory.exists() and directory.is_dir():
                with contextlib.suppress(OSError):
                    directory.rmdir()

    def _track_parent_dirs(
        self,
        target: Path,
        created_dirs: list[Path],
    ) -> None:
        """Record any ancestor directories that do not yet exist before mkdir(parents=True)."""
        missing: list[Path] = []
        cursor = target
        while not cursor.exists() and cursor != cursor.parent:
            missing.append(cursor)
            cursor = cursor.parent
        created_dirs.extend(reversed(missing))

    @staticmethod
    def _ensure_snapshot(snapshots: dict[Path, _PreTxEntry] | None, path: Path) -> None:
        if snapshots is not None and path not in snapshots:
            snapshots[path] = TransactionEngine._snapshot_path(path)

    def _apply_action(
        self,
        action: PlanAction,
        created_dirs: list[Path],
        created_files_meta: list[dict[str, Any]],
        created_symlinks_meta: list[dict[str, str]],
        shell_blocks_meta: list[dict[str, str]],
        snapshots: dict[Path, _PreTxEntry] | None = None,
    ) -> dict[str, Any]:
        """Execute one PlanAction atomically (skipping unchanged files) and return WAL metadata."""
        target = action.target
        if action.kind == "mkdir":
            existed = target.exists()
            if not existed:
                self._ensure_snapshot(snapshots, target)
                self._track_parent_dirs(target, created_dirs)
                target.mkdir(parents=True, exist_ok=True)
            if action.mode is not None:
                desired_mode = stat.S_IMODE(action.mode)
                cur_mode = stat.S_IMODE(target.stat().st_mode) if existed else None
                if not existed or cur_mode != desired_mode:
                    self._ensure_snapshot(snapshots, target)
                    os.chmod(target, desired_mode)
            return {
                "created_by_tx": not existed,
                "mode": format_mode(action.mode) if action.mode is not None else "0755",
            }

        if action.kind in ("write_file", "merge_json", "merge_block"):
            content = action.content if action.content is not None else ""
            raw_bytes = content.encode("utf-8")
            file_mode = stat.S_IMODE(
                action.mode if action.mode is not None else (0o600 if action.is_secret else 0o644)
            )
            digest = sha256_bytes(raw_bytes)
            size = len(raw_bytes)
            unchanged = False
            if not target.is_symlink() and target.is_file():
                try:
                    st = target.stat()
                    if (
                        stat.S_IMODE(st.st_mode) == file_mode
                        and st.st_size == size
                        and target.read_bytes() == raw_bytes
                    ):
                        unchanged = True
                except OSError:
                    unchanged = False
            if not unchanged:
                self._ensure_snapshot(snapshots, target)
                self._track_parent_dirs(target.parent, created_dirs)
                atomic_write_bytes(target, raw_bytes, mode=file_mode)
            created_files_meta.append(
                {
                    "path": str(target),
                    "mode": format_mode(file_mode),
                    "sha256": digest,
                    "size_bytes": size,
                    "is_secret": action.is_secret,
                }
            )
            if action.kind == "merge_block":
                shell_blocks_meta.append(
                    {
                        "path": str(target),
                        "slug": str(action.metadata.get("slug", self.slug)),
                    }
                )
            return {
                "mode": format_mode(file_mode),
                "sha256": digest,
                "size_bytes": size,
                "is_secret": action.is_secret,
            }

        if action.kind == "copy_file":
            if action.source is None or not action.source.exists():
                raise FileNotFoundError(f"Copy source missing: {action.source}")
            raw_bytes = action.source.read_bytes()
            file_mode = stat.S_IMODE(
                action.mode if action.mode is not None else (0o600 if action.is_secret else 0o644)
            )
            digest = sha256_bytes(raw_bytes)
            size = len(raw_bytes)
            unchanged = False
            if not target.is_symlink() and target.is_file():
                try:
                    st = target.stat()
                    if (
                        stat.S_IMODE(st.st_mode) == file_mode
                        and st.st_size == size
                        and target.read_bytes() == raw_bytes
                    ):
                        unchanged = True
                except OSError:
                    unchanged = False
            if not unchanged:
                self._ensure_snapshot(snapshots, target)
                self._track_parent_dirs(target.parent, created_dirs)
                atomic_write_bytes(target, raw_bytes, mode=file_mode)
            created_files_meta.append(
                {
                    "path": str(target),
                    "mode": format_mode(file_mode),
                    "sha256": digest,
                    "size_bytes": size,
                    "is_secret": action.is_secret,
                }
            )
            return {
                "mode": format_mode(file_mode),
                "sha256": digest,
                "size_bytes": size,
                "is_secret": action.is_secret,
            }

        if action.kind == "symlink":
            if action.link_target is None:
                raise ValueError(f"Symlink action missing link_target for {target}")
            unchanged = target.is_symlink() and os.readlink(target) == action.link_target
            if not unchanged:
                self._ensure_snapshot(snapshots, target)
                self._track_parent_dirs(target.parent, created_dirs)
                atomic_symlink(target, action.link_target)
            created_symlinks_meta.append({"path": str(target), "target": action.link_target})
            return {"target": action.link_target}

        if action.kind == "chmod":
            if action.mode is None:
                raise ValueError(f"chmod action missing mode for {target}")
            self._ensure_snapshot(snapshots, target)
            os.chmod(target, stat.S_IMODE(action.mode))
            return {"mode": format_mode(action.mode)}

        if action.kind == "remove_file":
            if target.is_symlink() or target.is_file():
                self._ensure_snapshot(snapshots, target)
                target.unlink()
            return {"removed": True}

        if action.kind == "move_path":
            if action.source is None or not action.source.exists():
                raise FileNotFoundError(f"Move source missing: {action.source}")
            self._ensure_snapshot(snapshots, action.source)
            self._ensure_snapshot(snapshots, target)
            self._track_parent_dirs(target.parent, created_dirs)
            target.parent.mkdir(parents=True, exist_ok=True)
            moved_to = Path(shutil.move(str(action.source), str(target)))
            self._executed_moves.append((action.source, moved_to))
            return {"source": str(action.source), "moved": True}

        if action.kind == "sqlite_exec":
            self._ensure_snapshot(snapshots, target)
            self._track_parent_dirs(target.parent, created_dirs)
            sql = action.content or ""
            with contextlib.closing(sqlite3.connect(str(target))) as conn, conn:
                conn.executescript(sql)
            return {"sql_bytes": len(sql.encode("utf-8"))}

        raise ValueError(f"Unsupported PlanAction kind: {action.kind}")

    def execute(
        self,
        plan: ExecutionPlan,
        *,
        dry_run: bool = False,
        fail_at_step: int | None = None,
        create_generation: bool = True,
        doctor_check: Callable[[], list[str]] | None = None,
    ) -> TransactionResult:
        """Execute plan transactionally, or return a zero-mutation preview under dry_run=True."""
        self._validate_plan_guards(plan)
        tx_id = f"tx-{plan.operation}-{uuid.uuid4().hex[:12]}"

        if dry_run:
            preview = plan.preview_text()
            return TransactionResult(
                tx_id=tx_id,
                operation=plan.operation,
                dry_run=True,
                committed=False,
                rolled_back=False,
                generation=None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=None,
                actions_planned=len(plan.actions),
                actions_executed=0,
                preview=preview,
                error=None,
            )

        preview = (
            f"ExecutionPlan: operation={plan.operation} slug={plan.slug} "
            f"actions={len(plan.actions)}"
        )

        created_dirs: list[Path] = []
        # Record missing state_dir ancestors prior to acquiring state_dir/.tx.lock.
        self._track_parent_dirs(self.state_dir, created_dirs)

        with transaction_lock(self.state_dir):
            return self._execute_locked(
                plan=plan,
                tx_id=tx_id,
                preview=preview,
                created_dirs=created_dirs,
                fail_at_step=fail_at_step,
                create_generation=create_generation,
                doctor_check=doctor_check,
            )

    def _execute_locked(
        self,
        *,
        plan: ExecutionPlan,
        tx_id: str,
        preview: str,
        created_dirs: list[Path],
        fail_at_step: int | None,
        create_generation: bool,
        doctor_check: Callable[[], list[str]] | None,
    ) -> TransactionResult:
        """Execute a validated non-dry-run plan while holding state_dir/.tx.lock."""
        wal_path = self.state_dir / "wal.jsonl"
        install_receipt_path = self.state_dir / "install-receipt.json"
        current_link = self.state_dir / "current"
        generations_dir = self.state_dir / "generations"

        write_install_receipt = (
            plan.operation == "install" or not install_receipt_path.exists()
        )
        preserved_legacy_snapshot: Any = plan.metadata.get("legacy_snapshot")
        if preserved_legacy_snapshot is None and write_install_receipt and install_receipt_path.is_file():
            with contextlib.suppress(OSError, json.JSONDecodeError):
                existing_receipt = json.loads(install_receipt_path.read_text(encoding="utf-8"))
                if isinstance(existing_receipt, dict) and "legacy_snapshot" in existing_receipt:
                    preserved_legacy_snapshot = existing_receipt["legacy_snapshot"]

        self._executed_moves = []
        snapshots: dict[Path, _PreTxEntry] = {}
        created_files_meta: list[dict[str, Any]] = []
        created_symlinks_meta: list[dict[str, str]] = []
        shell_blocks_meta: list[dict[str, str]] = []
        tmp_stage_dir: Path | None = None
        committed_gen_dir: Path | None = None
        actions_executed = 0

        # O(1) WAL rollback anchor (truncate back to pre-tx size instead of copying multi-MB WAL).
        wal_existed = wal_path.exists()
        wal_pre_size = wal_path.stat().st_size if wal_existed else 0
        # Snapshot small state control files before any write; action targets use lazy snapshotting.
        state_files_to_snapshot: list[Path] = [current_link]
        if write_install_receipt:
            state_files_to_snapshot.append(install_receipt_path)
        for state_file in state_files_to_snapshot:
            snapshots[state_file] = self._snapshot_path(state_file)

        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.state_dir, 0o700)

            gen_id: str | None = None
            if create_generation:
                self._track_parent_dirs(generations_dir, created_dirs)
                generations_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(generations_dir, 0o700)
                gen_num = _next_generation_number(self.state_dir)
                gen_id = f"gen-{gen_num:04d}"
                tmp_stage_dir = generations_dir / f"tmp-{gen_id}-{tx_id[-8:]}"
                tmp_stage_dir.mkdir(parents=True, exist_ok=False)
                os.chmod(tmp_stage_dir, 0o700)

            tx_begin_details: dict[str, Any] = {
                "operation": plan.operation,
                "generation": gen_id,
                "slug": plan.slug,
                "planned_actions": len(plan.actions),
            }

            rust_batch_res: dict[str, Any] | None = None
            can_use_rust_batch = (
                fail_at_step is None
                and doctor_check is None
                and all(act.kind in _BATCH_FAST_KINDS for act in plan.actions)
            )
            if can_use_rust_batch:
                from tqr.kernel.rust_bridge import try_rust_apply_tx_batch

                batch_items: list[dict[str, Any]] = []
                for act in plan.actions:
                    if act.kind == "mkdir":
                        batch_items.append(
                            {"kind": "mkdir", "target": str(act.target), "mode": act.mode}
                        )
                    elif act.kind in ("write_file", "merge_json", "merge_block"):
                        fmode = stat.S_IMODE(
                            act.mode if act.mode is not None else (0o600 if act.is_secret else 0o644)
                        )
                        batch_items.append(
                            {
                                "kind": act.kind,
                                "target": str(act.target),
                                "mode": fmode,
                                "is_secret": act.is_secret,
                                "slug": str(act.metadata.get("slug", self.slug)),
                                "content_bytes": (act.content or "").encode("utf-8"),
                            }
                        )
                    elif act.kind == "copy_file":
                        if act.source is None:
                            raise FileNotFoundError("Copy source missing: None")
                        fmode = stat.S_IMODE(
                            act.mode if act.mode is not None else (0o600 if act.is_secret else 0o644)
                        )
                        batch_items.append(
                            {
                                "kind": "copy_file",
                                "target": str(act.target),
                                "source": str(act.source),
                                "mode": fmode,
                                "is_secret": act.is_secret,
                            }
                        )
                    elif act.kind == "symlink":
                        if act.link_target is None:
                            raise ValueError(f"Symlink action missing link_target for {act.target}")
                        batch_items.append(
                            {
                                "kind": "symlink",
                                "target": str(act.target),
                                "link_target": act.link_target,
                            }
                        )
                    elif act.kind == "remove_file":
                        batch_items.append({"kind": "remove_file", "target": str(act.target)})

                with _wal_file_lock(wal_path):
                    rust_batch_res = try_rust_apply_tx_batch(
                        wal_path=wal_path,
                        tx_id=tx_id,
                        timestamp=utc_now_iso(),
                        tx_begin_target=self.state_dir,
                        tx_begin_details_json=canonical_json(tx_begin_details),
                        actions=batch_items,
                    )

            if rust_batch_res is not None:
                created_dirs.extend(Path(d) for d in rust_batch_res["created_dirs"])
                created_files_meta.extend(rust_batch_res["created_files_meta"])
                created_symlinks_meta.extend(rust_batch_res["created_symlinks_meta"])
                shell_blocks_meta.extend(rust_batch_res["shell_blocks_meta"])
                actions_executed = len(plan.actions)
            else:
                with _wal_file_lock(wal_path):
                    cur_seq, cur_prev_hash = _read_wal_tail(wal_path)
                    wal_chunks: list[bytes] = []
                    batch_ts = utc_now_iso()
                    begin_entry, begin_bytes = _encode_wal_record(
                        seq=cur_seq,
                        prev_hash=cur_prev_hash,
                        tx_id=tx_id,
                        action="TX_BEGIN",
                        target=self.state_dir,
                        details=tx_begin_details,
                        timestamp=batch_ts,
                    )
                    cur_seq = int(begin_entry["seq"])
                    cur_prev_hash = str(begin_entry["entry_hash"])
                    wal_chunks.append(begin_bytes)

                    for step_index, action in enumerate(plan.actions, start=1):
                        if fail_at_step is not None and step_index == fail_at_step:
                            raise TransactionFailureError(
                                f"Injected failure at step {step_index}: {action.description}"
                            )
                        details = self._apply_action(
                            action,
                            created_dirs,
                            created_files_meta,
                            created_symlinks_meta,
                            shell_blocks_meta,
                            snapshots=snapshots,
                        )
                        actions_executed += 1
                        act_entry, act_bytes = _encode_wal_record(
                            seq=cur_seq,
                            prev_hash=cur_prev_hash,
                            tx_id=tx_id,
                            action=action.kind.upper(),
                            target=action.target,
                            details=details,
                            timestamp=batch_ts,
                        )
                        cur_seq = int(act_entry["seq"])
                        cur_prev_hash = str(act_entry["entry_hash"])
                        wal_chunks.append(act_bytes)

                    _write_wal_bytes_locked(wal_path, b"".join(wal_chunks))

            if fail_at_step is not None and fail_at_step > len(plan.actions):
                raise TransactionFailureError(
                    f"Injected post-action staging failure at step {fail_at_step}"
                )

            if doctor_check is not None:
                doctor_errors = doctor_check()
                if doctor_errors:
                    raise TransactionFailureError(
                        "Post-stage doctor check failed: " + "; ".join(doctor_errors)
                    )

            config_records, merkle_root = _collect_config_merkle_entries(self.config_dir)
            final_gen_id = gen_id

            staged_symlink_target: str | None = None
            if create_generation and tmp_stage_dir is not None and gen_id is not None:
                snapshot_relpaths: list[str] = []
                config_snap_root = tmp_stage_dir / "config"
                for src_cfg_file in iter_declarative_config_files(self.config_dir):
                    rel_cfg = src_cfg_file.relative_to(self.config_dir).as_posix()
                    atomic_write_bytes(
                        config_snap_root / rel_cfg,
                        src_cfg_file.read_bytes(),
                        mode=0o644,
                    )
                    snapshot_relpaths.append(rel_cfg)

                # Keep effective-config.toml for backward compatibility with pre-Wave-9 readers.
                src_config_toml = self.config_dir / "config.toml"
                active_profile: str | None = None
                if src_config_toml.is_file():
                    cfg_bytes = src_config_toml.read_bytes()
                    atomic_write_bytes(
                        tmp_stage_dir / "effective-config.toml",
                        cfg_bytes,
                        mode=0o644,
                    )
                    with contextlib.suppress(UnicodeDecodeError, tomllib.TOMLDecodeError):
                        parsed_cfg = tomllib.loads(cfg_bytes.decode("utf-8"))
                        prof_val = parsed_cfg.get("profile", {}).get("active")
                        if isinstance(prof_val, str) and prof_val.strip():
                            active_profile = prof_val.strip()

                manifest: dict[str, Any] = {
                    "schema_version": "1.0",
                    "generation": gen_id,
                    "tx_id": tx_id,
                    "operation": plan.operation,
                    "slug": plan.slug,
                    "display_name": plan.display_name,
                    "created_at": utc_now_iso(),
                    "config_dir": str(self.config_dir),
                    "active_profile": active_profile,
                    "merkle_algorithm": "sha256-binary-tree",
                    "merkle_leaf_format": "sha256(relpath + ':' + file_sha256)",
                    "merkle_root": merkle_root,
                    "config_file_count": len(config_records),
                    "config_files": config_records,
                    "snapshot_files": snapshot_relpaths,
                }
                manifest_path = tmp_stage_dir / "manifest.json"
                atomic_write_text(
                    manifest_path,
                    json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                    mode=0o644,
                )

                final_gen_dir = generations_dir / gen_id
                os.replace(tmp_stage_dir, final_gen_dir)
                committed_gen_dir = final_gen_dir
                tmp_stage_dir = None

                staged_symlink_target = f"generations/{gen_id}"
                atomic_symlink(current_link, staged_symlink_target)
                created_symlinks_meta.append(
                    {"path": str(current_link), "target": staged_symlink_target}
                )

            with _wal_file_lock(wal_path):
                tail_seq, tail_prev = _read_wal_tail(wal_path)
                tail_ts = utc_now_iso()
                tail_chunks: list[bytes] = []
                if committed_gen_dir is not None and final_gen_id is not None:
                    stage_entry, stage_bytes = _encode_wal_record(
                        seq=tail_seq,
                        prev_hash=tail_prev,
                        tx_id=tx_id,
                        action="STAGE_GENERATION",
                        target=committed_gen_dir / "manifest.json",
                        details={"generation": final_gen_id, "merkle_root": merkle_root},
                        timestamp=tail_ts,
                    )
                    tail_seq = int(stage_entry["seq"])
                    tail_prev = str(stage_entry["entry_hash"])
                    tail_chunks.append(stage_bytes)

                    sym_entry, sym_bytes = _encode_wal_record(
                        seq=tail_seq,
                        prev_hash=tail_prev,
                        tx_id=tx_id,
                        action="ATOMIC_SYMLINK",
                        target=current_link,
                        details={"target": staged_symlink_target or f"generations/{final_gen_id}"},
                        timestamp=tail_ts,
                    )
                    tail_seq = int(sym_entry["seq"])
                    tail_prev = str(sym_entry["entry_hash"])
                    tail_chunks.append(sym_bytes)

                commit_entry, commit_bytes = _encode_wal_record(
                    seq=tail_seq,
                    prev_hash=tail_prev,
                    tx_id=tx_id,
                    action="TX_COMMIT",
                    target=committed_gen_dir if committed_gen_dir is not None else self.state_dir,
                    details={
                        "operation": plan.operation,
                        "generation": final_gen_id,
                        "merkle_root": merkle_root,
                        "actions_executed": actions_executed,
                    },
                    timestamp=tail_ts,
                )
                tail_chunks.append(commit_bytes)
                _write_wal_bytes_locked(wal_path, b"".join(tail_chunks))
            wal_head_hash = str(commit_entry["entry_hash"])

            receipt: dict[str, Any] = {
                "schema_version": "1.0",
                "tx_id": tx_id,
                "operation": plan.operation,
                "generation": final_gen_id,
                "slug": plan.slug,
                "display_name": plan.display_name,
                "created_at": utc_now_iso(),
                "merkle_root": merkle_root,
                "wal_path": str(wal_path),
                "wal_entries": int(commit_entry["seq"]),
                "wal_head_hash": wal_head_hash,
                "rollback_command": f"{plan.slug} os rollback",
                "created_dirs": [
                    {"path": str(d), "created_by_tx": True}
                    for d in sorted(set(created_dirs), key=lambda p: str(p))
                ],
                "created_files": created_files_meta,
                "created_symlinks": created_symlinks_meta,
                "modified_shell_blocks": shell_blocks_meta,
            }
            if preserved_legacy_snapshot is not None:
                receipt["legacy_snapshot"] = preserved_legacy_snapshot

            receipt_json = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
            gen_tx_receipt_path: Path | None = None
            if committed_gen_dir is not None:
                gen_tx_receipt_path = committed_gen_dir / "tx-receipt.json"
                atomic_write_text(gen_tx_receipt_path, receipt_json, mode=0o644)

            result_receipt_path: Path
            if write_install_receipt:
                atomic_write_text(install_receipt_path, receipt_json, mode=0o644)
                result_receipt_path = install_receipt_path
            elif gen_tx_receipt_path is not None:
                result_receipt_path = gen_tx_receipt_path
            else:
                fallback_tx_receipt = self.state_dir / "tx-receipts" / f"{tx_id}.json"
                atomic_write_text(fallback_tx_receipt, receipt_json, mode=0o644)
                result_receipt_path = fallback_tx_receipt

            self._executed_moves = []
            with contextlib.suppress(Exception):
                from tqr.observability.store import emit_runtime_log

                emit_runtime_log(
                    self.state_dir,
                    f"Transaction committed: {plan.operation} (gen={final_gen_id})",
                    level="INFO",
                    service="transactions",
                    component=plan.operation,
                    event_code="TX_COMMIT",
                    context={
                        "tx_id": tx_id,
                        "generation": final_gen_id,
                        "actions_executed": actions_executed,
                    },
                    only_if_initialized=True,
                )
            return TransactionResult(
                tx_id=tx_id,
                operation=plan.operation,
                dry_run=False,
                committed=True,
                rolled_back=False,
                generation=final_gen_id,
                merkle_root=merkle_root,
                wal_head_hash=wal_head_hash,
                receipt_path=result_receipt_path,
                actions_planned=len(plan.actions),
                actions_executed=actions_executed,
                preview=preview,
                error=None,
            )

        except Exception as err:
            if committed_gen_dir is not None and committed_gen_dir.exists():
                shutil.rmtree(committed_gen_dir, ignore_errors=True)
            self._restore_snapshots(
                snapshots,
                created_dirs,
                tmp_stage_dir,
                executed_moves=self._executed_moves,
            )
            if wal_existed:
                if wal_path.exists():
                    with contextlib.suppress(OSError):
                        os.truncate(wal_path, wal_pre_size)
            else:
                with contextlib.suppress(OSError):
                    wal_path.unlink(missing_ok=True)
            self._executed_moves = []
            with contextlib.suppress(Exception):
                from tqr.observability.store import emit_runtime_log

                emit_runtime_log(
                    self.state_dir,
                    f"Transaction rolled back: {plan.operation} ({err})",
                    level="WARN",
                    service="transactions",
                    component=plan.operation,
                    event_code="TX_ROLLBACK",
                    context={"tx_id": tx_id, "actions_executed": actions_executed},
                    only_if_initialized=True,
                )
            return TransactionResult(
                tx_id=tx_id,
                operation=plan.operation,
                dry_run=False,
                committed=False,
                rolled_back=True,
                generation=None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=None,
                actions_planned=len(plan.actions),
                actions_executed=actions_executed,
                preview=preview,
                error=str(err),
            )

    def rollback_from_receipt(
        self,
        receipt_path: Path | None = None,
        *,
        dry_run: bool = False,
    ) -> TransactionResult:
        """Deterministically reverse artifacts recorded in install-receipt.json."""
        target_receipt = receipt_path or (self.state_dir / "install-receipt.json")
        tx_id = f"tx-receipt-rollback-{uuid.uuid4().hex[:12]}"
        if not target_receipt.exists():
            raise FileNotFoundError(f"Install receipt not found: {target_receipt}")

        receipt = json.loads(target_receipt.read_text(encoding="utf-8"))
        symlinks = [Path(item["path"]) for item in receipt.get("created_symlinks", [])]
        files = [Path(item["path"]) for item in receipt.get("created_files", [])]
        dirs = [Path(item["path"]) for item in receipt.get("created_dirs", [])]
        shell_blocks = receipt.get("modified_shell_blocks", [])
        gen_id = receipt.get("generation")

        for path in [*symlinks, *files, *dirs]:
            self._assert_not_legacy(path, "rollback_from_receipt")

        plan_lines = [f"ReceiptRollbackPlan: receipt={target_receipt}"]
        for p in symlinks:
            plan_lines.append(f"  UNLINK_SYMLINK {p}")
        for blk in shell_blocks:
            plan_lines.append(f"  STRIP_SHELL_BLOCK {blk.get('path')} (slug={blk.get('slug')})")
        for p in files:
            plan_lines.append(f"  REMOVE_FILE {p}")
        for p in sorted(dirs, key=lambda d: len(d.parts), reverse=True):
            plan_lines.append(f"  RMDIR_IF_EMPTY {p}")
        preview = "\n".join(plan_lines)

        planned_count = len(symlinks) + len(files) + len(dirs) + len(shell_blocks)
        if dry_run:
            return TransactionResult(
                tx_id=tx_id,
                operation="receipt-rollback",
                dry_run=True,
                committed=False,
                rolled_back=False,
                generation=str(gen_id) if gen_id else None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=target_receipt,
                actions_planned=planned_count,
                actions_executed=0,
                preview=preview,
                error=None,
            )

        executed = 0
        for link in symlinks:
            if link.is_symlink():
                link.unlink(missing_ok=True)
                executed += 1

        # Remove managed shell blocks without deleting unrelated shell config lines.
        for blk in shell_blocks:
            rc_path = Path(blk["path"])
            blk_slug = str(blk.get("slug", self.slug))
            if rc_path.exists() and rc_path.is_file():
                start_marker = f"# >>> {blk_slug} harness managed block >>>"
                end_marker = f"# <<< {blk_slug} harness managed block <<<"
                raw = rc_path.read_text(encoding="utf-8")
                if start_marker in raw and end_marker in raw:
                    before = raw.split(start_marker, 1)[0]
                    after = raw.split(end_marker, 1)[1].lstrip("\n")
                    cleaned = (before.rstrip("\n") + "\n" + after).lstrip("\n")
                    atomic_write_text(rc_path, cleaned)
                    executed += 1

        shell_paths = {Path(blk["path"]) for blk in shell_blocks}
        for fpath in files:
            if fpath in shell_paths:
                continue
            if fpath.is_file() or fpath.is_symlink():
                fpath.unlink(missing_ok=True)
                executed += 1

        # Also remove the generation directory and state receipt/wal recorded by the receipt.
        if isinstance(gen_id, str):
            gen_dir = self.state_dir / "generations" / gen_id
            if gen_dir.exists() and gen_dir.is_dir():
                shutil.rmtree(gen_dir, ignore_errors=True)

        wal_file = Path(receipt.get("wal_path", str(self.state_dir / "wal.jsonl")))
        tx_lock_file = self.state_dir / ".tx.lock"
        for extra_state in (target_receipt, wal_file, tx_lock_file):
            if extra_state.is_file():
                extra_state.unlink(missing_ok=True)

        for directory in sorted(dirs, key=lambda d: len(d.parts), reverse=True):
            if directory.exists() and directory.is_dir():
                try:
                    directory.rmdir()
                    executed += 1
                except OSError:
                    pass

        return TransactionResult(
            tx_id=tx_id,
            operation="receipt-rollback",
            dry_run=False,
            committed=True,
            rolled_back=True,
            generation=str(gen_id) if gen_id else None,
            merkle_root=None,
            wal_head_hash=None,
            receipt_path=target_receipt,
            actions_planned=planned_count,
            actions_executed=executed,
            preview=preview,
            error=None,
        )
