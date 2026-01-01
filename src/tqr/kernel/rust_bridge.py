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
_OP_APPLY_TX_BATCH = 13
_OP_PUBLISH_AUDIT_SCAN = 14
_OP_GATE0_SCAN_BATCH = 15
_OP_VERIFY_WAL_CHAIN = 16
_OP_ASSET_SCAN = 17

_TX_KIND_CODES: dict[str, int] = {
    "mkdir": 1,
    "write_file": 2,
    "merge_json": 3,
    "merge_block": 4,
    "copy_file": 5,
    "symlink": 6,
    "remove_file": 7,
}

_STATUS_OK = 0
_STATUS_DOMAIN_ERR = 1
_STATUS_FRAMING_ERR = 2

_STDIO_CACHE: dict[tuple[str, int, int], _StdioPipeRustBackend] = {}
_RESOLVED_STDIO_KEY_CACHE: dict[
    tuple[int, str, str, str, str], tuple[str, int, int]
] = {}
_ORIGINAL_IMPORT_MODULE = importlib.import_module
_NEGATIVE_RUST_IMPORT_SYS_PATH: tuple[str, ...] | None = None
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
    count = len(values)
    if count == 0:
        return struct.pack("<I", 0)
    return struct.pack(f"<I{count}d", count, *values)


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


def _pack_str(val: str) -> bytes:
    raw = val.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def _unpack_str(buf: bytes, cursor: int) -> tuple[str, int]:
    if cursor + 4 > len(buf):
        raise RuntimeError("Truncated Rust stdio string length")
    (length,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    if cursor + length > len(buf):
        raise RuntimeError("Truncated Rust stdio string payload")
    return buf[cursor : cursor + length].decode("utf-8"), cursor + length


def _pack_tx_batch_request(
    *,
    wal_path: str,
    tx_id: str,
    timestamp: str,
    tx_begin_target: str,
    tx_begin_details_json: str,
    actions: Sequence[dict[str, Any]],
) -> bytes:
    parts: list[bytes] = [
        _pack_str(wal_path),
        _pack_str(tx_id),
        _pack_str(timestamp),
        _pack_str(tx_begin_target),
        _pack_str(tx_begin_details_json),
        struct.pack("<I", len(actions)),
    ]
    for item in actions:
        kind = str(item["kind"])
        code = _TX_KIND_CODES[kind]
        parts.append(struct.pack("<B", code))
        parts.append(_pack_str(str(item["target"])))
        if code == 1:
            mode_val = item.get("mode")
            has_mode = 1 if mode_val is not None else 0
            parts.append(struct.pack("<BI", has_mode, int(mode_val) if mode_val is not None else 0o755))
        elif code in (2, 3, 4):
            mode_val = int(item.get("mode", 0o644))
            is_sec = 1 if item.get("is_secret") else 0
            slug_val = str(item.get("slug", ""))
            raw_content = bytes(item.get("content_bytes", b""))
            parts.append(struct.pack("<IB", mode_val, is_sec))
            parts.append(_pack_str(slug_val))
            parts.append(_pack_bytes_slice(raw_content))
        elif code == 5:
            mode_val = int(item.get("mode", 0o644))
            is_sec = 1 if item.get("is_secret") else 0
            parts.append(_pack_str(str(item["source"])))
            parts.append(struct.pack("<IB", mode_val, is_sec))
        elif code == 6:
            parts.append(_pack_str(str(item["link_target"])))
    return b"".join(parts)


def _unpack_tx_batch_response(buf: bytes) -> dict[str, Any]:
    cursor = 0
    if len(buf) < 8:
        raise RuntimeError("Malformed Rust stdio tx_batch response")
    (final_seq,) = struct.unpack_from("<Q", buf, cursor)
    cursor += 8
    final_hash, cursor = _unpack_str(buf, cursor)
    if cursor + 17 > len(buf):
        raise RuntimeError("Truncated Rust stdio tx_batch summary fields")
    pre_wal_size, wal_existed_b, written_count, skipped_count = struct.unpack_from(
        "<QBII", buf, cursor
    )
    cursor += 17

    (dirs_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    created_dirs: list[str] = []
    for _ in range(dirs_count):
        d_str, cursor = _unpack_str(buf, cursor)
        created_dirs.append(d_str)

    (files_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    created_files_meta: list[dict[str, Any]] = []
    for _ in range(files_count):
        f_path, cursor = _unpack_str(buf, cursor)
        f_mode, cursor = _unpack_str(buf, cursor)
        f_sha, cursor = _unpack_str(buf, cursor)
        f_size, f_sec = struct.unpack_from("<QB", buf, cursor)
        cursor += 9
        created_files_meta.append(
            {
                "path": f_path,
                "mode": f_mode,
                "sha256": f_sha,
                "size_bytes": int(f_size),
                "is_secret": bool(f_sec),
            }
        )

    (links_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    created_symlinks_meta: list[dict[str, str]] = []
    for _ in range(links_count):
        l_path, cursor = _unpack_str(buf, cursor)
        l_tgt, cursor = _unpack_str(buf, cursor)
        created_symlinks_meta.append({"path": l_path, "target": l_tgt})

    (blocks_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    shell_blocks_meta: list[dict[str, str]] = []
    for _ in range(blocks_count):
        b_path, cursor = _unpack_str(buf, cursor)
        b_slug, cursor = _unpack_str(buf, cursor)
        shell_blocks_meta.append({"path": b_path, "slug": b_slug})

    return {
        "seq": int(final_seq),
        "wal_head_hash": final_hash,
        "pre_wal_size": int(pre_wal_size),
        "wal_existed": bool(wal_existed_b),
        "written_count": int(written_count),
        "skipped_count": int(skipped_count),
        "created_dirs": created_dirs,
        "created_files_meta": created_files_meta,
        "created_symlinks_meta": created_symlinks_meta,
        "shell_blocks_meta": shell_blocks_meta,
    }


def _pack_publish_audit_scan_request(
    *,
    root_dir: str,
    rel_paths: Sequence[str],
    token_digests: Sequence[tuple[str, str]],
    path_digests: Sequence[tuple[str, str]],
    check_markdown: bool,
) -> bytes:
    return (
        _pack_str(root_dir)
        + _pack_str_list(rel_paths)
        + _pack_str_pairs(token_digests)
        + _pack_str_pairs(path_digests)
        + struct.pack("<B", 1 if check_markdown else 0)
    )


def _unpack_publish_audit_scan_response(buf: bytes) -> dict[str, Any]:
    if len(buf) < 8:
        raise RuntimeError("Malformed Rust stdio publish_audit_scan buffer")
    scanned_count, secret_count = struct.unpack_from("<II", buf, 0)
    cursor = 8

    secret_findings: list[tuple[str, str, int | None, str]] = []
    for _ in range(secret_count):
        rule_id, cursor = _unpack_str(buf, cursor)
        path, cursor = _unpack_str(buf, cursor)
        if cursor + 5 > len(buf):
            raise RuntimeError("Truncated Rust stdio publish_audit_scan secret finding")
        has_line, line_no = struct.unpack_from("<BI", buf, cursor)
        cursor += 5
        message, cursor = _unpack_str(buf, cursor)
        secret_findings.append((rule_id, path, int(line_no) if has_line else None, message))

    if cursor + 4 > len(buf):
        raise RuntimeError("Truncated Rust stdio publish_audit_scan privacy count")
    (privacy_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    privacy_findings: list[tuple[str, str, str, int | None, str]] = []
    for _ in range(privacy_count):
        layer, cursor = _unpack_str(buf, cursor)
        rule_id, cursor = _unpack_str(buf, cursor)
        path, cursor = _unpack_str(buf, cursor)
        if cursor + 5 > len(buf):
            raise RuntimeError("Truncated Rust stdio publish_audit_scan privacy finding")
        has_line, line_no = struct.unpack_from("<BI", buf, cursor)
        cursor += 5
        message, cursor = _unpack_str(buf, cursor)
        privacy_findings.append(
            (layer, rule_id, path, int(line_no) if has_line else None, message)
        )

    if cursor + 4 > len(buf):
        raise RuntimeError("Truncated Rust stdio publish_audit_scan docs count")
    (docs_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    docs_findings: list[tuple[str, str, int, str]] = []
    for _ in range(docs_count):
        rule_id, cursor = _unpack_str(buf, cursor)
        path, cursor = _unpack_str(buf, cursor)
        if cursor + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio publish_audit_scan docs line")
        (line_no,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        message, cursor = _unpack_str(buf, cursor)
        docs_findings.append((rule_id, path, int(line_no), message))

    if cursor + 4 > len(buf):
        raise RuntimeError("Truncated Rust stdio publish_audit_scan suspect_py count")
    (suspect_count,) = struct.unpack_from("<I", buf, cursor)
    cursor += 4
    suspect_py_files: list[str] = []
    for _ in range(suspect_count):
        rel_p, cursor = _unpack_str(buf, cursor)
        suspect_py_files.append(rel_p)

    return {
        "scanned_count": int(scanned_count),
        "secret_findings": secret_findings,
        "privacy_findings": privacy_findings,
        "docs_findings": docs_findings,
        "suspect_py_files": suspect_py_files,
    }


def _pack_gate0_scan_batch_request(
    items: Sequence[tuple[bool, bool, str]],
) -> bytes:
    parts = [struct.pack("<I", len(items))]
    for is_file_path, allow_loopback, source in items:
        parts.append(struct.pack("<BB", 1 if is_file_path else 0, 1 if allow_loopback else 0))
        parts.append(_pack_str(source))
    return b"".join(parts)


def _unpack_gate0_scan_batch_response(
    buf: bytes,
) -> list[tuple[bool, list[tuple[str, str, int, str]]]]:
    if len(buf) < 4:
        raise RuntimeError("Malformed Rust stdio gate0_scan_batch buffer")
    (results_count,) = struct.unpack_from("<I", buf, 0)
    cursor = 4
    out: list[tuple[bool, list[tuple[str, str, int, str]]]] = []
    for _ in range(results_count):
        if cursor + 5 > len(buf):
            raise RuntimeError("Truncated Rust stdio gate0_scan_batch item header")
        read_ok, v_count = struct.unpack_from("<BI", buf, cursor)
        cursor += 5
        violations: list[tuple[str, str, int, str]] = []
        for _ in range(v_count):
            rule_id, cursor = _unpack_str(buf, cursor)
            message, cursor = _unpack_str(buf, cursor)
            if cursor + 4 > len(buf):
                raise RuntimeError("Truncated Rust stdio gate0_scan_batch violation line")
            (line_no,) = struct.unpack_from("<I", buf, cursor)
            cursor += 4
            severity, cursor = _unpack_str(buf, cursor)
            violations.append((rule_id, message, int(line_no), severity))
        out.append((bool(read_ok), violations))
    return out


def _unpack_verify_wal_chain_response(buf: bytes) -> dict[str, Any]:
    if len(buf) < 1:
        raise RuntimeError("Malformed Rust stdio verify_wal_chain buffer")
    mode = buf[0]
    cursor = 1
    if mode == 0:
        if cursor + 5 > len(buf):
            raise RuntimeError("Truncated Rust stdio verify_wal_chain mode 0 header")
        valid_b, err_count = struct.unpack_from("<BI", buf, cursor)
        cursor += 5
        errors: list[str] = []
        for _ in range(err_count):
            err_msg, cursor = _unpack_str(buf, cursor)
            errors.append(err_msg)
        return {"mode": 0, "valid": bool(valid_b), "errors": errors}
    if mode == 1:
        if cursor + 16 > len(buf):
            raise RuntimeError("Truncated Rust stdio verify_wal_chain mode 1 header")
        resume_offset, resume_line = struct.unpack_from("<QQ", buf, cursor)
        cursor += 16
        resume_prev_hash, cursor = _unpack_str(buf, cursor)
        if cursor + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio verify_wal_chain mode 1 error count")
        (prior_count,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        prior_errors: list[str] = []
        for _ in range(prior_count):
            err_msg, cursor = _unpack_str(buf, cursor)
            prior_errors.append(err_msg)
        return {
            "mode": 1,
            "resume_byte_offset": int(resume_offset),
            "resume_line_num": int(resume_line),
            "resume_prev_hash": resume_prev_hash,
            "prior_errors": prior_errors,
        }
    raise RuntimeError(f"Unknown Rust stdio verify_wal_chain mode: {mode}")


def _pack_asset_scan_verify_request(
    allowed_roots: Sequence[str],
    entries: Sequence[tuple[str, str, str]],
) -> bytes:
    parts = [
        struct.pack("<B", 1),
        _pack_str_list(allowed_roots),
        struct.pack("<I", len(entries)),
    ]
    for key, path, expected_sha256 in entries:
        parts.append(_pack_str(key))
        parts.append(_pack_str(path))
        parts.append(_pack_str(expected_sha256))
    return b"".join(parts)


def _unpack_asset_scan_verify_response(buf: bytes) -> list[tuple[int, str, int]]:
    if len(buf) < 4:
        raise RuntimeError("Malformed Rust stdio asset_scan verify buffer")
    (count,) = struct.unpack_from("<I", buf, 0)
    cursor = 4
    out: list[tuple[int, str, int]] = []
    for _ in range(count):
        if cursor + 1 > len(buf):
            raise RuntimeError("Truncated Rust stdio asset_scan verify status")
        status = buf[cursor]
        cursor += 1
        actual_sha, cursor = _unpack_str(buf, cursor)
        if cursor + 8 > len(buf):
            raise RuntimeError("Truncated Rust stdio asset_scan verify size")
        (size_bytes,) = struct.unpack_from("<Q", buf, cursor)
        cursor += 8
        out.append((int(status), actual_sha, int(size_bytes)))
    return out


def _pack_asset_scan_collect_request(dirs: Sequence[str]) -> bytes:
    return struct.pack("<B", 2) + _pack_str_list(dirs)


def _unpack_asset_scan_collect_response(buf: bytes) -> list[list[tuple[str, str]]]:
    if len(buf) < 4:
        raise RuntimeError("Malformed Rust stdio asset_scan collect buffer")
    (dirs_count,) = struct.unpack_from("<I", buf, 0)
    cursor = 4
    out: list[list[tuple[str, str]]] = []
    for _ in range(dirs_count):
        if cursor + 4 > len(buf):
            raise RuntimeError("Truncated Rust stdio asset_scan collect dir count")
        (files_count,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        entries: list[tuple[str, str]] = []
        for _ in range(files_count):
            abs_p, cursor = _unpack_str(buf, cursor)
            rel_p, cursor = _unpack_str(buf, cursor)
            entries.append((abs_p, rel_p))
        out.append(entries)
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

    def apply_tx_batch(
        self,
        *,
        wal_path: str,
        tx_id: str,
        timestamp: str,
        tx_begin_target: str,
        tx_begin_details_json: str,
        actions: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        payload = _pack_tx_batch_request(
            wal_path=wal_path,
            tx_id=tx_id,
            timestamp=timestamp,
            tx_begin_target=tx_begin_target,
            tx_begin_details_json=tx_begin_details_json,
            actions=actions,
        )
        return _unpack_tx_batch_response(self._request(_OP_APPLY_TX_BATCH, payload))

    def publish_audit_scan(
        self,
        *,
        root_dir: str,
        rel_paths: Sequence[str],
        token_digests: Sequence[tuple[str, str]],
        path_digests: Sequence[tuple[str, str]],
        check_markdown: bool = True,
    ) -> dict[str, Any]:
        payload = _pack_publish_audit_scan_request(
            root_dir=root_dir,
            rel_paths=rel_paths,
            token_digests=token_digests,
            path_digests=path_digests,
            check_markdown=check_markdown,
        )
        return _unpack_publish_audit_scan_response(
            self._request(_OP_PUBLISH_AUDIT_SCAN, payload)
        )

    def gate0_scan_batch(
        self,
        items: Sequence[tuple[bool, bool, str]],
    ) -> list[tuple[bool, list[tuple[str, str, int, str]]]]:
        payload = _pack_gate0_scan_batch_request(items)
        return _unpack_gate0_scan_batch_response(
            self._request(_OP_GATE0_SCAN_BATCH, payload)
        )

    def verify_wal_chain(
        self,
        wal_path: str,
        *,
        genesis_hash: str,
    ) -> dict[str, Any]:
        payload = _pack_str(wal_path) + _pack_str(genesis_hash)
        return _unpack_verify_wal_chain_response(
            self._request(_OP_VERIFY_WAL_CHAIN, payload)
        )

    def batch_hash_and_collect(
        self,
        *,
        submode: int,
        allowed_roots: Sequence[str] = (),
        entries: Sequence[tuple[str, str, str]] = (),
        dirs: Sequence[str] = (),
    ) -> Any:
        if submode == 1:
            payload = _pack_asset_scan_verify_request(allowed_roots, entries)
            return _unpack_asset_scan_verify_response(
                self._request(_OP_ASSET_SCAN, payload)
            )
        if submode == 2:
            payload = _pack_asset_scan_collect_request(dirs)
            return _unpack_asset_scan_collect_response(
                self._request(_OP_ASSET_SCAN, payload)
            )
        raise ValueError(f"Unsupported asset_scan submode: {submode}")


def _shutdown_stdio_backends() -> None:
    """Close all cached and active `tqr-core-rs --serve-stdio` workers at exit."""
    for backend in list(_STDIO_CACHE.values()):
        with contextlib.suppress(OSError):
            backend.close()
    _STDIO_CACHE.clear()
    _RESOLVED_STDIO_KEY_CACHE.clear()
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
    pid = os.getpid()
    use_default_finders = (
        find_rust_binary_path is _ORIGINAL_FIND_RUST_BINARY_PATH
        and find_rust_library_path is _ORIGINAL_FIND_RUST_LIBRARY_PATH
    )
    env_key: tuple[int, str, str, str, str] | None = None
    if use_default_finders:
        env_key = (
            pid,
            os.environ.get("TQR_RUST_BIN_PATH", ""),
            os.environ.get("TQR_RUST_LIB_PATH", ""),
            os.environ.get("TQR_CACHE_DIR", ""),
            os.environ.get("XDG_CACHE_HOME", ""),
        )
        fast_cache_key = _RESOLVED_STDIO_KEY_CACHE.get(env_key)
        if fast_cache_key is not None:
            cached_fast = _STDIO_CACHE.get(fast_cache_key)
            if cached_fast is not None and not cached_fast._closed:
                return cached_fast
            _RESOLVED_STDIO_KEY_CACHE.pop(env_key, None)

    if use_default_finders:
        candidates = _iter_rust_binary_candidates()
    elif find_rust_library_path is not _ORIGINAL_FIND_RUST_LIBRARY_PATH:
        first_path = find_rust_library_path()
        candidates = [first_path] if first_path is not None else []
    else:
        first_path = find_rust_binary_path()
        candidates = [first_path] if first_path is not None else []

    if not candidates:
        return None

    for bin_path in candidates:
        try:
            resolved = bin_path.resolve()
            mtime_ns = resolved.stat().st_mtime_ns
        except OSError:
            continue

        cache_key = (str(resolved), mtime_ns, pid)
        cached = _STDIO_CACHE.get(cache_key)
        if cached is not None and not cached._closed:
            if env_key is not None:
                _RESOLVED_STDIO_KEY_CACHE[env_key] = cache_key
            return cached

        try:
            backend = _StdioPipeRustBackend(resolved)
        except OSError:
            continue
        _STDIO_CACHE[cache_key] = backend
        if env_key is not None:
            _RESOLVED_STDIO_KEY_CACHE[env_key] = cache_key
        return backend
    return None


def _try_import_rust_module() -> Any | None:
    global _NEGATIVE_RUST_IMPORT_SYS_PATH

    # 1. Check test-injected or in-process `tqr_core_rs` module hook via O(1) sys.modules lookup.
    existing_mod = sys.modules.get("tqr_core_rs")
    if existing_mod is not None:
        if all(callable(getattr(existing_mod, name, None)) for name in _REQUIRED_RUST_EXPORTS):
            return existing_mod
    else:
        path_snapshot = tuple(sys.path)
        import_patched = importlib.import_module is not _ORIGINAL_IMPORT_MODULE
        if import_patched or path_snapshot != _NEGATIVE_RUST_IMPORT_SYS_PATH:
            try:
                mod = importlib.import_module("tqr_core_rs")
                if all(callable(getattr(mod, name, None)) for name in _REQUIRED_RUST_EXPORTS):
                    return mod
            except ImportError:
                if not import_patched:
                    _NEGATIVE_RUST_IMPORT_SYS_PATH = path_snapshot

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


def try_rust_apply_tx_batch(
    *,
    wal_path: Path | str,
    tx_id: str,
    timestamp: str,
    tx_begin_target: Path | str,
    tx_begin_details_json: str,
    actions: Sequence[dict[str, Any]],
) -> dict[str, Any] | None:
    """Execute a filesystem + WAL batch via the Rust stdio worker when available, else return None."""
    force_py = os.environ.get("TQR_FORCE_PY_KERNEL", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if force_py:
        return None
    native = _try_import_rust_module()
    fn = getattr(native, "apply_tx_batch", None)
    if not callable(fn):
        return None
    raw = fn(
        wal_path=str(wal_path),
        tx_id=tx_id,
        timestamp=timestamp,
        tx_begin_target=str(tx_begin_target),
        tx_begin_details_json=tx_begin_details_json,
        actions=actions,
    )
    return dict(raw) if isinstance(raw, dict) else None


def _is_py_kernel_forced() -> bool:
    return os.environ.get("TQR_FORCE_PY_KERNEL", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def try_rust_publish_audit_scan(
    *,
    root_dir: Path | str,
    rel_paths: Sequence[str],
    token_digests: Sequence[tuple[str, str]],
    path_digests: Sequence[tuple[str, str]],
    check_markdown: bool = True,
) -> dict[str, Any] | None:
    """Run Opcode 14 batch publish-audit scan via Rust worker when available, else return None."""
    if _is_py_kernel_forced():
        return None
    native = _try_import_rust_module()
    fn = getattr(native, "publish_audit_scan", None)
    if not callable(fn):
        return None
    try:
        raw = fn(
            root_dir=str(root_dir),
            rel_paths=rel_paths,
            token_digests=token_digests,
            path_digests=path_digests,
            check_markdown=bool(check_markdown),
        )
    except (RuntimeError, OSError):
        return None
    return dict(raw) if isinstance(raw, dict) else None


def try_rust_gate0_scan_batch(
    items: Sequence[tuple[bool, bool, str]],
) -> list[tuple[bool, list[tuple[str, str, int, str]]]] | None:
    """Run Opcode 15 batch Gate-0 scan via Rust worker when available, else return None."""
    if _is_py_kernel_forced():
        return None
    native = _try_import_rust_module()
    fn = getattr(native, "gate0_scan_batch", None)
    if not callable(fn):
        return None
    try:
        raw = fn(items)
    except (RuntimeError, OSError):
        return None
    return list(raw) if isinstance(raw, list) else None


def try_rust_verify_wal_chain(
    wal_path: Path | str,
    *,
    genesis_hash: str,
) -> dict[str, Any] | None:
    """Run Opcode 16 streaming WAL chain verifier via Rust worker when available, else return None."""
    if _is_py_kernel_forced():
        return None
    native = _try_import_rust_module()
    fn = getattr(native, "verify_wal_chain", None)
    if not callable(fn):
        return None
    try:
        raw = fn(str(wal_path), genesis_hash=genesis_hash)
    except (RuntimeError, OSError):
        return None
    return dict(raw) if isinstance(raw, dict) else None


def try_rust_batch_hash_and_collect(
    *,
    submode: int,
    allowed_roots: Sequence[str] = (),
    entries: Sequence[tuple[str, str, str]] = (),
    dirs: Sequence[str] = (),
) -> Any | None:
    """Run Opcode 17 batch file SHA-256 verification or pack subdir collection via Rust worker."""
    if _is_py_kernel_forced():
        return None
    native = _try_import_rust_module()
    fn = getattr(native, "batch_hash_and_collect", None)
    if not callable(fn):
        return None
    try:
        return fn(
            submode=submode,
            allowed_roots=allowed_roots,
            entries=entries,
            dirs=dirs,
        )
    except (RuntimeError, OSError):
        return None
