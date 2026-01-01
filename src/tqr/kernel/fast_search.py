"""Path-jailed bounded fast text search backed by `rg` or Rust `fast_search_bytes`.

Enforces strict directory containment (no `..` escape, no symlink escape, no
sensitive secret files), explicit timeouts (`shell=False`), and output bounds.
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

from tqr.kernel import get_kernel

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "dist",
        "build",
    }
)
_TEXT_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".rs",
        ".md",
        ".txt",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".html",
        ".css",
        ".sh",
    }
)
_BLOCKED_FILENAMES: frozenset[str] = frozenset(
    {"credentials.env", "antigravity-oauth-token", "id_rsa", "id_ed25519"}
)


class PathJailError(ValueError):
    """Raised when a search path escapes allowed roots or targets forbidden secrets."""


def validate_search_root(target: Path, allowed_roots: Sequence[Path]) -> Path:
    """Resolve `target` and verify it lies inside at least one approved root directory."""
    resolved = Path(target).expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Search path does not exist: {resolved}")
    if resolved.name in _BLOCKED_FILENAMES or resolved.suffix == ".env":
        raise PathJailError(f"Refusing to search protected credential file: {resolved.name}")
    for root in allowed_roots:
        root_res = Path(root).expanduser().resolve()
        if resolved == root_res or root_res in resolved.parents:
            return resolved
    raise PathJailError(f"Search path {resolved} escapes allowed workspace roots.")


def _is_protected_file(path: Path) -> bool:
    if path.name in _BLOCKED_FILENAMES:
        return True
    if path.suffix == ".env" and not path.name.endswith(".env.example"):
        return True
    return "secrets" in {part.lower() for part in path.parts}


def bounded_fast_search(
    query: str,
    root: Path,
    *,
    allowed_roots: Sequence[Path] | None = None,
    limit: int = 25,
    max_hits: int | None = None,
    case_insensitive: bool = True,
    use_rg: bool = True,
) -> dict[str, Any]:
    """Run bounded path-jailed search via `rg --json` or dual-kernel `fast_search_bytes`."""
    needle = query.strip()
    effective_limit = int(max_hits) if max_hits is not None else int(limit)
    bounded_limit = max(1, min(effective_limit, 100))
    roots = list(allowed_roots) if allowed_roots is not None else [root]
    safe_root = validate_search_root(root, roots)

    if not needle:
        return {
            "query": query,
            "root": str(safe_root),
            "engine": "none",
            "count": 0,
            "hits": [],
        }

    rg_bin = shutil.which("rg") if use_rg else None
    if rg_bin and safe_root.is_dir() and "\x00" not in needle:
        argv = [
            rg_bin,
            "--json",
            "--fixed-strings",
            "--max-count",
            "5",
            "--glob",
            "!*.env",
            "--glob",
            "!**/secrets/**",
            "--glob",
            "!**/.git/**",
            "--glob",
            "!**/target/**",
        ]
        if case_insensitive:
            argv.append("--ignore-case")
        argv.extend(["--", needle, str(safe_root)])
        try:
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                shell=False,
                check=False,
            )
            if proc.returncode in (0, 1):
                hits: list[dict[str, Any]] = []
                for line in proc.stdout.splitlines():
                    if len(hits) >= bounded_limit:
                        break
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("type") != "match":
                        continue
                    data = ev.get("data", {})
                    fpath_str = str(data.get("path", {}).get("text", ""))
                    if not fpath_str:
                        continue
                    fpath = Path(fpath_str)
                    if _is_protected_file(fpath):
                        continue
                    line_no = int(data.get("line_number") or 0)
                    snippet = str(data.get("lines", {}).get("text", "")).strip()[:200]
                    hits.append({"path": fpath_str, "line": line_no, "snippet": snippet})
                return {
                    "query": query,
                    "root": str(safe_root),
                    "engine": "rg",
                    "count": len(hits),
                    "hits": hits,
                }
        except (OSError, ValueError, subprocess.SubprocessError):
            pass

    kernel = get_kernel()
    needle_bytes = needle.encode("utf-8")
    hits = []
    targets = [safe_root] if safe_root.is_file() else sorted(safe_root.rglob("*"))
    for cand in targets:
        if len(hits) >= bounded_limit:
            break
        if cand.is_symlink() or not cand.is_file():
            continue
        if any(part in _SKIP_DIRS for part in cand.parts) or _is_protected_file(cand):
            continue
        if cand.suffix.lower() not in _TEXT_EXTS:
            continue
        try:
            raw = cand.read_bytes()
        except OSError:
            continue
        if len(raw) > 2 * 1024 * 1024:
            continue
        matches = kernel.fast_search_bytes(
            raw,
            needle_bytes,
            case_insensitive=case_insensitive,
            max_hits=min(5, bounded_limit - len(hits)),
        )
        if not matches:
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        seen_lines: set[int] = set()
        for _off, line_no in matches:
            if line_no in seen_lines:
                continue
            seen_lines.add(line_no)
            snippet = lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else ""
            hits.append({"path": str(cand), "line": line_no, "snippet": snippet})
            if len(hits) >= bounded_limit:
                break

    return {
        "query": query,
        "root": str(safe_root),
        "engine": f"kernel:{kernel.backend_name}",
        "count": len(hits),
        "hits": hits,
    }


def _discover_rga_bin() -> str | None:
    """Discover `rga` via PATH or `~/.local/bin/rga`."""
    found = shutil.which("rga")
    if found:
        return found
    local_rga = Path.home() / ".local" / "bin" / "rga"
    if local_rga.is_file():
        return str(local_rga)
    return None


def _iter_safe_candidates(safe_root: Path) -> list[Path]:
    targets = [safe_root] if safe_root.is_file() else sorted(safe_root.rglob("*"))
    out: list[Path] = []
    for cand in targets:
        if cand.is_symlink() or not cand.is_file():
            continue
        if any(part in _SKIP_DIRS for part in cand.parts) or _is_protected_file(cand):
            continue
        out.append(cand)
    return out


_MAX_ZIP_MEMBER_BYTES: int = 2 * 1024 * 1024
_MAX_ZIP_TOTAL_BYTES: int = 8 * 1024 * 1024
_XML_TAG_RE = re.compile(r"<[^>]+>")


def _search_zip_archive(
    cand: Path,
    needle: str,
    *,
    case_insensitive: bool,
    remaining: int,
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if remaining <= 0:
        return hits
    cmp_needle = needle.lower() if case_insensitive else needle
    cumulative_bytes = 0
    try:
        with zipfile.ZipFile(cand, "r") as zf:
            for info in zf.infolist():
                if len(hits) >= remaining or cumulative_bytes >= _MAX_ZIP_TOTAL_BYTES:
                    break
                if info.is_dir() or info.file_size > _MAX_ZIP_MEMBER_BYTES:
                    continue
                try:
                    with zf.open(info, "r") as member_fh:
                        raw = member_fh.read(_MAX_ZIP_MEMBER_BYTES + 1)
                except (OSError, zipfile.BadZipFile, RuntimeError):
                    continue
                if len(raw) > _MAX_ZIP_MEMBER_BYTES:
                    continue
                cumulative_bytes += len(raw)
                if cumulative_bytes > _MAX_ZIP_TOTAL_BYTES:
                    break
                text = raw.decode("utf-8", errors="replace")
                if info.filename.lower().endswith((".xml", ".html", ".xhtml")):
                    text = _XML_TAG_RE.sub(" ", text)
                for line_no, line in enumerate(text.splitlines(), start=1):
                    hay = line.lower() if case_insensitive else line
                    if cmp_needle in hay:
                        hits.append(
                            {
                                "path": f"{cand}::{info.filename}",
                                "line": line_no,
                                "snippet": " ".join(line.split())[:200],
                            }
                        )
                        if len(hits) >= remaining:
                            break
    except (OSError, zipfile.BadZipFile):
        return []
    return hits


def _search_sqlite_ro(
    cand: Path,
    needle: str,
    *,
    case_insensitive: bool,
    remaining: int,
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if remaining <= 0:
        return hits
    cmp_needle = needle.lower() if case_insensitive else needle
    encoded_path = quote(str(cand.resolve()), safe="/:")
    uri = f"file:{encoded_path}?mode=ro&immutable=1"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.execute("PRAGMA query_only = ON")
        tables = [
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for table in tables[:25]:
            if len(hits) >= remaining:
                break
            quoted = '"' + table.replace('"', '""') + '"'
            try:
                rows = conn.execute(f"SELECT * FROM {quoted} LIMIT 250").fetchall()
            except sqlite3.Error:
                continue
            for row_idx, row in enumerate(rows, start=1):
                joined = " | ".join(str(cell) for cell in row if cell is not None)
                hay = joined.lower() if case_insensitive else joined
                if cmp_needle in hay:
                    hits.append(
                        {
                            "path": f"{cand}::{table}",
                            "line": row_idx,
                            "snippet": " ".join(joined.split())[:200],
                        }
                    )
                    if len(hits) >= remaining:
                        break
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()
    return hits


def four_stage_search(
    query: str,
    root: Path,
    *,
    allowed_roots: Sequence[Path] | None = None,
    max_files: int = 50,
    limit: int = 25,
    case_insensitive: bool = True,
) -> dict[str, Any]:
    """Run 4-stage bounded search (`exist -> count -> files -> search`) with short-circuiting."""
    needle = query.strip()
    bounded_max_files = max(1, min(int(max_files), 200))
    bounded_limit = max(1, min(int(limit), 100))
    roots = list(allowed_roots) if allowed_roots is not None else [root]
    safe_root = validate_search_root(root, roots)

    if not needle:
        return {
            "query": query,
            "root": str(safe_root),
            "engine": "none",
            "stage": "empty",
            "exists": False,
            "match_file_count": 0,
            "files": [],
            "count": 0,
            "hits": [],
            "short_circuited": True,
        }

    kernel = get_kernel()
    needle_bytes = needle.encode("utf-8")
    candidates = [
        cand
        for cand in _iter_safe_candidates(safe_root)
        if cand.suffix.lower() in _TEXT_EXTS
    ]

    # Stage 1 (exist) & Stage 2 (count) & Stage 3 (files)
    matched_files: list[Path] = []
    file_raw_cache: dict[Path, bytes] = {}
    for cand in candidates:
        try:
            raw = cand.read_bytes()
        except OSError:
            continue
        if len(raw) > 2 * 1024 * 1024:
            continue
        if kernel.fast_search_bytes(
            raw,
            needle_bytes,
            case_insensitive=case_insensitive,
            max_hits=1,
        ):
            matched_files.append(cand)
            file_raw_cache[cand] = raw

    if not matched_files:
        return {
            "query": query,
            "root": str(safe_root),
            "engine": f"kernel:{kernel.backend_name}",
            "stage": "exist",
            "exists": False,
            "match_file_count": 0,
            "files": [],
            "count": 0,
            "hits": [],
            "short_circuited": True,
        }

    total_match_files = len(matched_files)
    selected_files = matched_files[:bounded_max_files]

    # Stage 4 (search): extract bounded line hits from selected files
    hits: list[dict[str, Any]] = []
    for cand in selected_files:
        if len(hits) >= bounded_limit:
            break
        raw = file_raw_cache[cand]
        matches = kernel.fast_search_bytes(
            raw,
            needle_bytes,
            case_insensitive=case_insensitive,
            max_hits=min(5, bounded_limit - len(hits)),
        )
        lines = raw.decode("utf-8", errors="replace").splitlines()
        seen_lines: set[int] = set()
        for _off, line_no in matches:
            if line_no in seen_lines:
                continue
            seen_lines.add(line_no)
            snippet = lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else ""
            hits.append({"path": str(cand), "line": line_no, "snippet": snippet})
            if len(hits) >= bounded_limit:
                break

    return {
        "query": query,
        "root": str(safe_root),
        "engine": f"kernel:{kernel.backend_name}",
        "stage": "search",
        "exists": True,
        "match_file_count": total_match_files,
        "files": [str(p) for p in selected_files],
        "count": len(hits),
        "hits": hits,
        "short_circuited": False,
    }


def bounded_rga_search(
    query: str,
    root: Path,
    *,
    allowed_roots: Sequence[Path] | None = None,
    limit: int = 25,
    max_hits: int | None = None,
    case_insensitive: bool = True,
    use_rga: bool = True,
) -> dict[str, Any]:
    """Run bounded path-jailed document/archive search via `rga` with stdlib fallback."""
    needle = query.strip()
    effective_limit = int(max_hits) if max_hits is not None else int(limit)
    bounded_limit = max(1, min(effective_limit, 100))
    roots = list(allowed_roots) if allowed_roots is not None else [root]
    safe_root = validate_search_root(root, roots)
    if not needle:
        return {
            "query": query,
            "root": str(safe_root),
            "engine": "none",
            "count": 0,
            "hits": [],
        }

    rga_bin = _discover_rga_bin() if use_rga else None
    if rga_bin and safe_root.is_dir() and "\x00" not in needle:
        argv = [
            rga_bin,
            "--json",
            "--fixed-strings",
            "--max-count",
            "5",
            "--glob",
            "!*.env",
            "--glob",
            "!**/secrets/**",
            "--glob",
            "!**/.git/**",
        ]
        if case_insensitive:
            argv.append("--ignore-case")
        argv.extend(["--", needle, str(safe_root)])
        try:
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                shell=False,
                check=False,
            )
            if proc.returncode in (0, 1):
                hits: list[dict[str, Any]] = []
                for line in proc.stdout.splitlines():
                    if len(hits) >= bounded_limit:
                        break
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("type") != "match":
                        continue
                    data = ev.get("data", {})
                    fpath_str = str(data.get("path", {}).get("text", ""))
                    if not fpath_str or _is_protected_file(Path(fpath_str)):
                        continue
                    line_no = int(data.get("line_number") or 0)
                    snippet = str(data.get("lines", {}).get("text", "")).strip()[:200]
                    hits.append({"path": fpath_str, "line": line_no, "snippet": snippet})
                return {
                    "query": query,
                    "root": str(safe_root),
                    "engine": "rga",
                    "count": len(hits),
                    "hits": hits,
                }
        except (OSError, ValueError, subprocess.SubprocessError):
            pass

    fallback = bounded_fast_search(
        query,
        safe_root,
        allowed_roots=roots,
        limit=bounded_limit,
        case_insensitive=case_insensitive,
        use_rg=use_rga,
    )
    hits_out: list[dict[str, Any]] = list(fallback.get("hits", []))
    for cand in _iter_safe_candidates(safe_root):
        if len(hits_out) >= bounded_limit:
            break
        suffix = cand.suffix.lower()
        remaining = bounded_limit - len(hits_out)
        if suffix in {".zip", ".docx", ".epub"}:
            hits_out.extend(
                _search_zip_archive(
                    cand, needle, case_insensitive=case_insensitive, remaining=remaining
                )
            )
        elif suffix in {".sqlite", ".db"}:
            hits_out.extend(
                _search_sqlite_ro(
                    cand, needle, case_insensitive=case_insensitive, remaining=remaining
                )
            )

    fallback["hits"] = hits_out[:bounded_limit]
    fallback["count"] = len(fallback["hits"])
    fallback["rga_available"] = rga_bin is not None
    return fallback


__all__ = [
    "PathJailError",
    "bounded_fast_search",
    "bounded_rga_search",
    "four_stage_search",
    "validate_search_root",
]
