"""Pure-stdlib modular Core Plugin Manager for TQR microkernel.

Provides transactional, pre-flight verified install, activate, deactivate, update,
rollback, and uninstall lifecycle operations across catalog slugs, local directories,
archives (.tar.gz/.tgz/.whl/.zip), and Git repositories with zero external dependencies.
"""

from __future__ import annotations

import ast
import contextlib
import hmac
import inspect
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from tqr import __version__ as CORE_VERSION
from tqr.config import TqrConfig, load_config, validate_config_dir
from tqr.config import dump_toml_stdlib as _dump_toml
from tqr.config import sha256_file as _sha256_file
from tqr.config import utc_now_z as _utc_now_z
from tqr.hooks.runner import invalidate_hook_manifest_cache
from tqr.installer.planner import adapt_workspace
from tqr.lifecycle.generations import get_current_generation, rollback_generation
from tqr.lifecycle.transactions import (
    ExecutionPlan,
    PlanAction,
    TransactionEngine,
    atomic_symlink,
    atomic_write_bytes,
)
from tqr.sdk.bridges import collect_plugin_lifecycle
from tqr.sdk.pack_manifest import (
    MAX_HOOK_CHARS_CEILING,
    PACK_NAME_PATTERN,
    VALID_PACK_STATES,
    PackInfo,
    load_pack_manifest,
)
from tqr.sdk.pack_manifest import (
    parse_semver as _parse_semver,
)
from tqr.sdk.pack_manifest import (
    read_packs_lock as _read_packs_lock,
)
from tqr.sdk.pack_manifest import (
    satisfies_semver_range as _satisfies_semver_range,
)
from tqr.sdk.registry import PackRegistry, _load_local_entry_module

_SKIP_COPY_NAMES: frozenset[str] = frozenset(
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
    }
)
_ARCHIVE_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tgz", ".whl", ".zip")
_GIT_URL_PREFIXES: tuple[str, ...] = ("git+", "https://", "http://", "ssh://", "file://")
_BIDI_CHARS: frozenset[str] = frozenset(
    "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_LIFECYCLE_HOOK_NAMES: frozenset[str] = frozenset(
    {"on_install", "on_activate", "on_update", "on_deactivate", "on_uninstall"}
)


def _installed_packs_root(config: TqrConfig) -> Path:
    return config.data_dir / "installed-packs"


def _accepted_protocols(config: TqrConfig) -> tuple[str, ...]:
    expanded: list[str] = []
    for proto in config.identity.accepted_protocols:
        if proto not in expanded:
            expanded.append(proto)
        if proto.endswith("/v1"):
            compat = f"{proto}.1"
            if compat not in expanded:
                expanded.append(compat)
    return tuple(expanded)


def _is_newer_version(candidate: str, current: str) -> bool:
    cand_t = _parse_semver(candidate)
    curr_t = _parse_semver(current)
    if cand_t is not None and curr_t is not None:
        return cand_t > curr_t
    return bool(candidate and current and candidate != current)


def _read_config_toml(config: TqrConfig) -> dict[str, Any]:
    config_file = config.config_dir / "config.toml"
    if config_file.is_file():
        return tomllib.loads(config_file.read_text(encoding="utf-8"))
    return {k: v for k, v in config.raw.items() if k != "framework"}


def _catalog_files_for_config(
    config: TqrConfig,
    catalog_path: Path | str | None = None,
) -> list[Path]:
    """Locate catalog.toml files from explicit path, config, and sibling packs dir."""
    candidates: list[Path] = []
    explicit_control = False

    if catalog_path is not None:
        explicit_control = True
        cand = Path(catalog_path).expanduser()
        if cand.is_dir():
            cand = cand / "catalog.toml"
        if cand.is_file():
            candidates.append(cand)

    packs_cat = config.packs_dir / "catalog.toml"
    if packs_cat.is_file() and packs_cat not in candidates:
        candidates.append(packs_cat)

    plugins_tbl = config.raw.get("plugins")
    if isinstance(plugins_tbl, Mapping) and "catalogs" in plugins_tbl:
        explicit_control = True
        raw_cats = plugins_tbl.get("catalogs")
        if isinstance(raw_cats, list):
            for entry in raw_cats:
                if not isinstance(entry, str) or not entry.strip():
                    continue
                p = Path(entry).expanduser()
                if not p.is_absolute():
                    p = config.config_dir / p
                if p.is_dir():
                    p = p / "catalog.toml"
                if p.is_file() and p not in candidates:
                    candidates.append(p)

    if not explicit_control and not candidates:
        for base_dir in (
            config.core_dir.parent,
            Path(__file__).resolve().parents[4] if len(Path(__file__).resolve().parents) > 4 else None,
        ):
            if base_dir is None or not base_dir.is_dir():
                continue
            preferred = base_dir / f"{config.identity.slug}-packs" / "catalog.toml"
            if preferred.is_file() and preferred not in candidates:
                candidates.append(preferred)
            fallback_tqr = base_dir / "tqr-packs" / "catalog.toml"
            if fallback_tqr.is_file() and fallback_tqr not in candidates:
                candidates.append(fallback_tqr)
            with contextlib.suppress(OSError):
                for child in sorted(base_dir.iterdir(), key=lambda p: p.name):
                    if child.is_dir() and child.name.endswith("-packs"):
                        sib = child / "catalog.toml"
                        if sib.is_file() and sib not in candidates:
                            candidates.append(sib)
            if candidates:
                break

    deduped: list[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved not in seen:
            seen.add(resolved)
            deduped.append(path)
    return deduped


def discover_catalog(
    config: TqrConfig,
    *,
    catalog_path: Path | str | None = None,
) -> dict[str, Any]:
    """Load external plugin catalog entries and presets from catalog.toml files."""
    files = _catalog_files_for_config(config, catalog_path=catalog_path)
    plugins_by_name: dict[str, dict[str, Any]] = {}
    presets: dict[str, list[str]] = {
        "minimal": [],
        "recommended": [],
        "full-generic": [],
    }

    for cat_file in files:
        try:
            parsed = tomllib.loads(cat_file.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        cat_root = cat_file.parent.resolve()
        raw_plugins = parsed.get("plugins")
        if isinstance(raw_plugins, list):
            for entry in raw_plugins:
                if not isinstance(entry, Mapping):
                    continue
                name = str(entry.get("name", "")).strip()
                if not name or not PACK_NAME_PATTERN.fullmatch(name):
                    continue
                rel_path = str(entry.get("relative_path", "")).strip()
                local_path: Path | None = None
                if rel_path:
                    cand = (cat_root / rel_path).resolve()
                    if cand.is_relative_to(cat_root) and (cand / "pack.toml").is_file():
                        local_path = cand
                record = {
                    "name": name,
                    "tier": str(entry.get("tier", "public")).strip().lower(),
                    "version": str(entry.get("version", "0.0.0")).strip(),
                    "relative_path": rel_path,
                    "local_path": str(local_path) if local_path is not None else None,
                    "source_uri": str(
                        entry.get("source_uri")
                        or entry.get("git_url")
                        or entry.get("url")
                        or (str(local_path) if local_path is not None else rel_path)
                    ),
                    "description": str(entry.get("description", "")).strip(),
                    "presets": [str(p) for p in entry.get("presets", []) if isinstance(p, str)],
                    "allow_public_release": bool(entry.get("allow_public_release", True)),
                    "private_quarantined": bool(entry.get("private_quarantined", False)),
                    "catalog_file": str(cat_file),
                }
                plugins_by_name.setdefault(name, record)

        raw_presets = parsed.get("presets")
        if isinstance(raw_presets, Mapping):
            for key in ("minimal", "recommended", "full-generic"):
                val = raw_presets.get(key) or raw_presets.get(key.replace("-", "_"))
                if isinstance(val, list) and not presets[key]:
                    presets[key] = [str(item) for item in val if isinstance(item, str)]

    tier_order = {"battery": 0, "public": 1, "private": 2}
    ordered = sorted(
        plugins_by_name.values(),
        key=lambda item: (tier_order.get(str(item.get("tier", "")), 99), str(item.get("name", ""))),
    )
    return {
        "catalog_files": [str(p) for p in files],
        "plugins": ordered,
        "presets": presets,
        "total": len(ordered),
    }


def search_catalog(
    config: TqrConfig,
    query: str = "",
    tier: str | None = None,
    *,
    catalog_path: Path | str | None = None,
) -> dict[str, Any]:
    """Search discovered catalog entries by keyword and optional tier filter."""
    catalog = discover_catalog(config, catalog_path=catalog_path)
    needle = str(query or "").strip().lower()
    tier_filter = str(tier).strip().lower() if tier else None

    results: list[dict[str, Any]] = []
    for entry in catalog["plugins"]:
        if tier_filter and str(entry.get("tier", "")).lower() != tier_filter:
            continue
        if needle:
            haystack = " ".join(
                [
                    str(entry.get("name", "")),
                    str(entry.get("description", "")),
                    str(entry.get("tier", "")),
                    str(entry.get("relative_path", "")),
                    " ".join(entry.get("presets", [])),
                ]
            ).lower()
            if needle not in haystack:
                continue
        results.append(entry)

    return {
        "query": query,
        "tier": tier_filter,
        "results": results,
        "total": len(results),
    }


def _check_source_update_available(
    installed_version: str,
    installed_sha: str | None,
    source_uri: str | None,
    catalog_entry: Mapping[str, Any] | None,
    install_mode: str,
) -> tuple[bool, str | None]:
    """Determine if a newer version or changed source manifest is available."""
    available_version: str | None = None
    if catalog_entry is not None:
        cat_ver = str(catalog_entry.get("version") or "").strip()
        if cat_ver:
            available_version = cat_ver
            if _is_newer_version(cat_ver, installed_version):
                return True, available_version

    if source_uri and not source_uri.startswith(_GIT_URL_PREFIXES):
        src_path = Path(source_uri).expanduser()
        manifest = src_path / "pack.toml" if src_path.is_dir() else None
        if manifest is not None and manifest.is_file():
            with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
                raw = tomllib.loads(manifest.read_text(encoding="utf-8"))
                raw_pack_data = raw.get("pack")
                data: Mapping[str, Any] = (
                    raw_pack_data if isinstance(raw_pack_data, Mapping) else raw
                )
                src_ver = str(data.get("version", "")).strip()
                if src_ver:
                    available_version = src_ver
                    if _is_newer_version(src_ver, installed_version):
                        return True, available_version
                if install_mode == "managed" and installed_sha:
                    src_sha = _sha256_file(manifest)
                    if not hmac.compare_digest(src_sha, installed_sha.lower()):
                        return True, available_version or installed_version

    return False, available_version


def _build_plugin_record(
    name: str,
    *,
    config: TqrConfig,
    lock_rec: dict[str, Any] | None,
    pack_info: PackInfo | None,
    cat_rec: dict[str, Any] | None,
    enabled_bats: set[str],
    installed_root: Path,
) -> dict[str, Any]:
    managed_current = installed_root / name / "current"
    is_managed = (
        (lock_rec is not None and lock_rec.get("install_mode") == "managed")
        or (managed_current / "pack.toml").is_file()
    )
    is_installed = lock_rec is not None or pack_info is not None

    tier = (
        pack_info.tier
        if pack_info is not None
        else str((lock_rec or cat_rec or {}).get("tier", "public"))
    )
    if not is_installed:
        status = "not_installed"
        install_mode = "catalog"
    else:
        raw_state = (
            str(lock_rec.get("state", "active")).strip().lower()
            if lock_rec is not None
            else "active"
        )
        if raw_state not in VALID_PACK_STATES:
            raw_state = "active"
        if raw_state in {"suspended", "ignored"}:
            status = raw_state
        elif (tier == "battery" and name not in enabled_bats) or (
            tier == "private" and config.active_profile in {"minimal", "work-clean"}
        ):
            status = "suspended"
        else:
            status = "active"
        install_mode = (
            "managed"
            if is_managed
            else (
                str(lock_rec["install_mode"])
                if lock_rec is not None and lock_rec.get("install_mode")
                else "workspace"
            )
        )

    version = (
        pack_info.version
        if pack_info is not None
        else str((lock_rec or cat_rec or {}).get("version", "0.0.0"))
    )
    protocol = (
        pack_info.protocol
        if pack_info is not None
        else str((lock_rec or {}).get("protocol", config.identity.pack_protocol))
    )
    description = (
        (pack_info.description if pack_info is not None and pack_info.description else "")
        or str((cat_rec or {}).get("description", ""))
    )
    path_str = (
        str(pack_info.path)
        if pack_info is not None and pack_info.path is not None
        else (str(lock_rec["path"]) if lock_rec and lock_rec.get("path") else None)
    )
    source_uri = (
        str(lock_rec.get("source_uri") or lock_rec.get("source") or "")
        if lock_rec is not None
        else (str(cat_rec.get("source_uri") or "") if cat_rec is not None else "")
    ) or None
    manifest_sha = (
        str(lock_rec.get("manifest_sha256") or "") if lock_rec is not None else ""
    ) or None
    if not manifest_sha and path_str:
        m_file = Path(path_str) / "pack.toml"
        if m_file.is_file():
            manifest_sha = _sha256_file(m_file)

    private_q = (
        pack_info.private_quarantined
        if pack_info is not None
        else bool((lock_rec or cat_rec or {}).get("private_quarantined", tier == "private"))
    )
    allow_pub = (
        pack_info.allow_public_release
        if pack_info is not None
        else bool((lock_rec or cat_rec or {}).get("allow_public_release", not private_q))
    )

    update_available = False
    available_version: str | None = (
        str(cat_rec["version"]) if cat_rec and cat_rec.get("version") else None
    )
    if is_installed:
        update_available, avail = _check_source_update_available(
            installed_version=version,
            installed_sha=manifest_sha,
            source_uri=source_uri,
            catalog_entry=cat_rec,
            install_mode=install_mode,
        )
        if avail:
            available_version = avail

    return {
        "name": name,
        "version": version,
        "available_version": available_version,
        "tier": tier,
        "protocol": protocol,
        "description": description,
        "path": path_str,
        "source_uri": source_uri,
        "install_mode": install_mode,
        "installed": is_installed,
        "status": status,
        "update_available": update_available,
        "manifest_sha256": manifest_sha,
        "private_quarantined": private_q,
        "allow_public_release": allow_pub,
    }


def list_plugins(
    config: TqrConfig,
    registry: PackRegistry | None = None,
    *,
    catalog_path: Path | str | None = None,
) -> dict[str, Any]:
    """Merge packs.lock, discovered packs, installed-packs, and catalog.toml into unified status."""
    lock_doc = _read_packs_lock(config)
    lock_by_name: dict[str, dict[str, Any]] = {
        str(entry["name"]): dict(entry)
        for entry in lock_doc.get("packs", [])
        if isinstance(entry, dict) and entry.get("name")
    }

    discovered_reg = PackRegistry.discover(config, verify_lock=False, include_disabled=True)
    discovered_by_name: dict[str, PackInfo] = {p.name: p for p in discovered_reg.list_packs()}
    if registry is not None:
        for pack in registry.list_packs():
            if pack.path is not None and not (pack.path / "pack.toml").is_file():
                continue
            discovered_by_name.setdefault(pack.name, pack)

    catalog = discover_catalog(config, catalog_path=catalog_path)
    catalog_by_name: dict[str, dict[str, Any]] = {
        str(item["name"]): item for item in catalog["plugins"]
    }

    enabled_bats = set(config.enabled_batteries)
    installed_root = _installed_packs_root(config)
    all_names = sorted(
        set(lock_by_name.keys()) | set(discovered_by_name.keys()) | set(catalog_by_name.keys())
    )

    plugins_out = [
        _build_plugin_record(
            name,
            config=config,
            lock_rec=lock_by_name.get(name),
            pack_info=discovered_by_name.get(name),
            cat_rec=catalog_by_name.get(name),
            enabled_bats=enabled_bats,
            installed_root=installed_root,
        )
        for name in all_names
    ]
    tier_order = {"battery": 0, "public": 1, "private": 2}
    plugins_out.sort(key=lambda item: (tier_order.get(str(item["tier"]), 99), str(item["name"])))

    return {
        "plugins": plugins_out,
        "total": len(plugins_out),
        "active_count": sum(1 for p in plugins_out if p["status"] == "active"),
        "installed_count": sum(1 for p in plugins_out if p["installed"]),
        "not_installed_count": sum(1 for p in plugins_out if p["status"] == "not_installed"),
        "updates_available": sum(1 for p in plugins_out if p["update_available"]),
    }


def _copy_pack_tree(src_dir: Path, dst_dir: Path) -> None:
    """Copy a plugin directory cleanly excluding VCS and cache directories."""
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.parent.mkdir(parents=True, exist_ok=True)

    def _ignore(_cur: str, names: list[str]) -> set[str]:
        return {name for name in names if name in _SKIP_COPY_NAMES}

    shutil.copytree(src_dir, dst_dir, symlinks=False, ignore=_ignore)


def _safe_extract_tar(archive_path: Path, extract_dir: Path) -> None:
    root_resolved = extract_dir.resolve()
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ValueError(f"Archive contains forbidden link or device entry: {member.name!r}")
            raw_name = member.name.replace("\\", "/")
            if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                raise ValueError(f"Archive path traversal rejected: {member.name!r}")
            dest = (root_resolved / raw_name).resolve()
            if dest != root_resolved and not dest.is_relative_to(root_resolved):
                raise ValueError(f"Archive entry escapes extraction root: {member.name!r}")
        for member in tf.getmembers():
            raw_name = member.name.replace("\\", "/")
            dest = (root_resolved / raw_name).resolve()
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                dest.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    with extracted, dest.open("wb") as out_f:
                        shutil.copyfileobj(extracted, out_f)


def _safe_extract_zip(archive_path: Path, extract_dir: Path) -> None:
    root_resolved = extract_dir.resolve()
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise ValueError(f"Archive contains forbidden symlink entry: {info.filename!r}")
            raw_name = info.filename.replace("\\", "/")
            if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                raise ValueError(f"Archive path traversal rejected: {info.filename!r}")
            dest = (root_resolved / raw_name).resolve()
            if dest != root_resolved and not dest.is_relative_to(root_resolved):
                raise ValueError(f"Archive entry escapes extraction root: {info.filename!r}")
        for info in zf.infolist():
            raw_name = info.filename.replace("\\", "/")
            dest = (root_resolved / raw_name).resolve()
            if info.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src_f, dest.open("wb") as out_f:
                    shutil.copyfileobj(src_f, out_f)


def _locate_extracted_pack_dir(extract_dir: Path) -> Path:
    if (extract_dir / "pack.toml").is_file():
        return extract_dir
    dirs = [p for p in sorted(extract_dir.iterdir()) if p.is_dir() and p.name not in _SKIP_COPY_NAMES]
    if len(dirs) == 1 and (dirs[0] / "pack.toml").is_file():
        return dirs[0]
    for child in dirs:
        if (child / "pack.toml").is_file():
            return child
    raise FileNotFoundError("Extracted plugin archive does not contain a top-level pack.toml manifest.")


def _parse_git_source(raw_source: str) -> tuple[str, str | None]:
    """Split optional #subdirectory=<rel> fragment and strip leading git+ prefix."""
    cleaned = raw_source.strip()
    subdir: str | None = None
    if "#" in cleaned:
        base_part, fragment = cleaned.split("#", 1)
        cleaned = base_part.strip()
        for part in fragment.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == "subdirectory":
                    candidate = v.strip().replace("\\", "/")
                    if not candidate or candidate.startswith("/") or ".." in Path(candidate).parts:
                        raise ValueError(f"Invalid git #subdirectory fragment: {v!r}")
                    subdir = candidate
    if cleaned.startswith("git+"):
        cleaned = cleaned[4:].strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError(f"Rejected unsafe Git repository URL: {raw_source!r}")
    return cleaned, subdir


def _clone_git_source(
    raw_source: str,
    *,
    ref: str | None,
    stage_parent: Path,
) -> Path:
    """Safely clone a Git repository (with optional ref and #subdirectory) via list[str] argv."""
    clone_url, subdir = _parse_git_source(raw_source)
    if ref is not None:
        cleaned_ref = ref.strip()
        if not cleaned_ref or cleaned_ref.startswith("-") or any(ch.isspace() for ch in cleaned_ref):
            raise ValueError(f"Rejected unsafe Git ref: {ref!r}")
    else:
        cleaned_ref = None

    clone_dir = stage_parent / "git_clone"
    if clone_dir.exists():
        shutil.rmtree(clone_dir)

    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git executable not found on PATH.")

    def _run_git(argv: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    if subdir:
        sparse_cmd = [git_bin, "clone", "--depth", "1", "--sparse"]
        if cleaned_ref:
            sparse_cmd.extend(["--branch", cleaned_ref])
        sparse_cmd.extend(["--", clone_url, str(clone_dir)])
        res = _run_git(sparse_cmd)
        if res.returncode == 0:
            sp_res = _run_git([git_bin, "-C", str(clone_dir), "sparse-checkout", "set", "--", subdir])
            if sp_res.returncode != 0:
                shutil.rmtree(clone_dir, ignore_errors=True)
                res = _run_git([git_bin, "clone", "--depth", "1", "--", clone_url, str(clone_dir)])
        else:
            shutil.rmtree(clone_dir, ignore_errors=True)
            res = _run_git([git_bin, "clone", "--no-checkout", "--", clone_url, str(clone_dir)])
            if res.returncode == 0 and cleaned_ref:
                res = _run_git([git_bin, "-C", str(clone_dir), "checkout", "--detach", cleaned_ref])
            elif res.returncode == 0:
                res = _run_git([git_bin, "-C", str(clone_dir), "checkout"])
    elif cleaned_ref:
        res = _run_git(
            [git_bin, "clone", "--depth", "1", "--branch", cleaned_ref, "--", clone_url, str(clone_dir)]
        )
        if res.returncode != 0:
            shutil.rmtree(clone_dir, ignore_errors=True)
            res = _run_git([git_bin, "clone", "--no-checkout", "--", clone_url, str(clone_dir)])
            if res.returncode == 0:
                res = _run_git(
                    [git_bin, "-C", str(clone_dir), "checkout", "--detach", cleaned_ref]
                )
    else:
        res = _run_git([git_bin, "clone", "--depth", "1", "--", clone_url, str(clone_dir)])

    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "git clone failed").strip()
        raise RuntimeError(f"Git clone failed for {raw_source!r}: {err_msg}")

    if subdir:
        resolved_root = clone_dir.resolve()
        sub_path = (resolved_root / subdir).resolve()
        if not sub_path.is_relative_to(resolved_root) or not sub_path.is_dir():
            raise FileNotFoundError(f"Git subdirectory {subdir!r} not found in {raw_source!r}")
        return sub_path
    return clone_dir


def _is_git_source(source: str, *, ref: str | None) -> bool:
    cleaned = source.strip()
    if cleaned.startswith(_GIT_URL_PREFIXES):
        return True
    base = cleaned.split("#", 1)[0]
    if base.endswith(".git"):
        return True
    if "#" in cleaned and "subdirectory=" in cleaned:
        return True
    cand = Path(base).expanduser()
    return bool(
        cand.is_dir()
        and (cand / ".git").exists()
        and (ref is not None or not (cand / "pack.toml").is_file())
    )


def _resolve_and_stage_source(
    config: TqrConfig,
    source: str,
    *,
    ref: str | None,
    expected_sha256: str | None,
    link: bool,
    stage_parent: Path,
    catalog_path: Path | str | None = None,
) -> tuple[Path, str, str]:
    """Resolve source into (staged_pack_dir, canonical_source_uri, install_mode)."""
    raw_source = str(source or "").strip()
    if not raw_source or raw_source.startswith("-") or "\x00" in raw_source:
        raise ValueError(f"Invalid plugin source: {source!r}")

    norm_expected_sha = expected_sha256.strip().lower() if expected_sha256 else None
    if norm_expected_sha and not re.fullmatch(r"[0-9a-f]{64}", norm_expected_sha):
        raise ValueError("expected_sha256 must be a 64-character lowercase hex SHA-256 digest.")

    # (a) Catalog slug or relative path (`batteries/<slug>` or `public/<slug>`)
    catalog = discover_catalog(config, catalog_path=catalog_path)
    cat_match: dict[str, Any] | None = None
    for entry in catalog["plugins"]:
        if entry["name"] == raw_source or entry.get("relative_path") == raw_source:
            cat_match = entry
            break
    if cat_match is not None:
        local_p_str = cat_match.get("local_path")
        if local_p_str and Path(local_p_str).is_dir():
            local_dir = Path(local_p_str).resolve()
            if norm_expected_sha:
                actual = _sha256_file(local_dir / "pack.toml")
                if not hmac.compare_digest(actual, norm_expected_sha):
                    raise ValueError(f"SHA-256 mismatch for catalog plugin {raw_source!r}.")
            if link:
                return local_dir, str(local_dir), "linked"
            staged = stage_parent / "staged_pack"
            _copy_pack_tree(local_dir, staged)
            return staged, str(local_dir), "managed"
        cat_uri = str(cat_match.get("source_uri") or "").strip()
        if cat_uri and cat_uri != raw_source:
            raw_source = cat_uri
        else:
            raise FileNotFoundError(
                f"Catalog plugin {raw_source!r} has no local path or reachable source URI."
            )

    # (b) Archive file (.tar.gz, .tgz, .whl, .zip)
    cand_path = Path(raw_source).expanduser()
    lower_source = raw_source.lower()
    if cand_path.is_file() and lower_source.endswith(_ARCHIVE_SUFFIXES):
        if link:
            raise ValueError("Cannot use --link with an archive source; install in managed mode.")
        if norm_expected_sha:
            actual_sha = _sha256_file(cand_path)
            if not hmac.compare_digest(actual_sha, norm_expected_sha):
                raise ValueError(
                    f"Archive SHA-256 mismatch: expected {norm_expected_sha[:12]}..., "
                    f"actual {actual_sha[:12]}..."
                )
        extract_dir = stage_parent / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        if lower_source.endswith((".tar.gz", ".tgz")):
            _safe_extract_tar(cand_path, extract_dir)
        else:
            _safe_extract_zip(cand_path, extract_dir)
        pack_dir = _locate_extracted_pack_dir(extract_dir)
        return pack_dir, str(cand_path.resolve()), "managed"

    # (c) Git repo URL / local git repo
    if _is_git_source(raw_source, ref=ref):
        if link:
            raise ValueError("Cannot use --link with a Git source; install in managed mode.")
        cloned_pack_dir = _clone_git_source(raw_source, ref=ref, stage_parent=stage_parent)
        manifest_path = cloned_pack_dir / "pack.toml"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Cloned Git source {raw_source!r} lacks pack.toml.")
        if norm_expected_sha:
            actual = _sha256_file(manifest_path)
            if not hmac.compare_digest(actual, norm_expected_sha):
                raise ValueError(f"Git manifest SHA-256 mismatch for {raw_source!r}.")
        staged = stage_parent / "staged_pack"
        _copy_pack_tree(cloned_pack_dir, staged)
        return staged, raw_source, "managed"

    # (d) Local directory (or path to pack.toml)
    if cand_path.is_file() and cand_path.name == "pack.toml":
        cand_path = cand_path.parent
    if cand_path.is_dir():
        resolved_dir = cand_path.resolve()
        manifest_path = resolved_dir / "pack.toml"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Local directory {resolved_dir} does not contain pack.toml.")
        if norm_expected_sha:
            actual = _sha256_file(manifest_path)
            if not hmac.compare_digest(actual, norm_expected_sha):
                raise ValueError(f"Local manifest SHA-256 mismatch for {resolved_dir}.")
        if link:
            return resolved_dir, str(resolved_dir), "linked"
        staged = stage_parent / "staged_pack"
        _copy_pack_tree(resolved_dir, staged)
        return staged, str(resolved_dir), "managed"

    parsed_url = urlparse(raw_source)
    if parsed_url.scheme in {"http", "https"}:
        raise ValueError(f"Unsupported non-Git remote URL: {raw_source!r}")
    raise FileNotFoundError(f"Plugin source not found in catalog or filesystem: {source!r}")


def _ast_screen_plugin_dir(stage_dir: Path) -> list[str]:
    """Run AST syntax/injection check and <=8000-char hook screen across staged plugin files."""
    errors: list[str] = []
    for root, dirnames, filenames in os.walk(stage_dir, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SKIP_COPY_NAMES and d != "tests"]
        root_path = Path(root)
        for fname in sorted(filenames):
            fpath = root_path / fname
            rel = fpath.relative_to(stage_dir).as_posix()
            if fname.endswith(".py"):
                try:
                    source_text = fpath.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(f"Unreadable Python file {rel}: {exc}")
                    continue
                if any(ch in _BIDI_CHARS for ch in source_text):
                    errors.append(f"Trojan BiDi control character detected in {rel}")
                try:
                    tree = ast.parse(source_text, filename=rel)
                except SyntaxError as exc:
                    errors.append(f"Python syntax error in {rel}:{exc.lineno}: {exc.msg}")
                    continue
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    # Flag os system and popen shell execution calls
                    if (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr in {"system", "popen"}
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "os"
                    ):
                        errors.append(
                            f"CWE-78 shell execution os.{node.func.attr}() forbidden in {rel}:{node.lineno}"
                        )
                    # Flag subprocess calls enabling shell mode
                    for kw in node.keywords:
                        if (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            errors.append(
                                f"CWE-78 {kw.arg}={kw.value.value} forbidden in {rel}:{node.lineno}"
                            )
            elif fname == "hooks.json" or (rel.startswith("hooks/") and fname.endswith(".json")):
                try:
                    hook_text = fpath.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(f"Unreadable hook manifest {rel}: {exc}")
                    continue
                if len(hook_text) > MAX_HOOK_CHARS_CEILING:
                    errors.append(
                        f"Hook payload {rel} ({len(hook_text)} chars) exceeds {MAX_HOOK_CHARS_CEILING}-char ceiling."
                    )
    return errors


def preflight_verify_plugin(
    config: TqrConfig,
    stage_dir: Path,
    *,
    registry: PackRegistry | None = None,
    lock_entries: Mapping[str, Mapping[str, Any]] | None = None,
    expected_version: str | None = None,
) -> tuple[PackInfo | None, list[str]]:
    """Execute 5-step pre-flight verification before committing any plugin mutation."""
    errors: list[str] = []
    manifest_path = stage_dir / "pack.toml"

    # Step 1: Manifest schema & protocol validation
    try:
        pack_info = load_pack_manifest(
            manifest_path,
            accepted_protocols=_accepted_protocols(config),
            source="installed",
        )
    except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
        return None, [f"step 1 (manifest): {exc}"]

    if expected_version and pack_info.version != expected_version:
        errors.append(
            f"step 1 (version): expected version {expected_version!r}, found {pack_info.version!r}"
        )

    raw_toml = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    raw_pack_tbl = raw_toml.get("pack")
    pack_tbl: Mapping[str, Any] = (
        raw_pack_tbl if isinstance(raw_pack_tbl, Mapping) else raw_toml
    )

    # Step 2: requires_core / core_api_range SemVer compatibility check
    requires_core = str(pack_tbl.get("requires_core") or "").strip()
    if requires_core and not _satisfies_semver_range(CORE_VERSION, requires_core):
        errors.append(
            f"step 2 (requires_core): core version {CORE_VERSION} does not satisfy {requires_core!r}"
        )
    if pack_info.core_api_range and not _satisfies_semver_range(CORE_VERSION, pack_info.core_api_range):
        errors.append(
            f"step 2 (core_api_range): core version {CORE_VERSION} does not satisfy {pack_info.core_api_range!r}"
        )

    # Step 3: depends_on verification
    raw_deps = pack_tbl.get("depends_on")
    if isinstance(raw_deps, list) and raw_deps:
        available_names: set[str] = set()
        if lock_entries:
            available_names.update(str(k) for k in lock_entries)
        else:
            lock_doc = _read_packs_lock(config)
            for item in lock_doc.get("packs", []):
                if isinstance(item, dict) and item.get("name"):
                    available_names.add(str(item["name"]))
        disc = registry if registry is not None else PackRegistry.discover(config, verify_lock=False)
        available_names.update(p.name for p in disc.list_packs())
        for dep in raw_deps:
            dep_name = str(dep).strip()
            if dep_name and dep_name != pack_info.name and dep_name not in available_names:
                errors.append(f"step 3 (depends_on): missing required dependency {dep_name!r}")

    # Step 4: AST/injection + <=8000-char hook screen
    if pack_info.max_hook_chars > MAX_HOOK_CHARS_CEILING:
        errors.append(
            f"step 4 (hook_budget): max_hook_chars={pack_info.max_hook_chars} exceeds {MAX_HOOK_CHARS_CEILING}"
        )
    ast_errors = _ast_screen_plugin_dir(stage_dir)
    for err in ast_errors:
        errors.append(f"step 4 (ast_hook_screen): {err}")

    # Step 5: work-clean private quarantine guard
    if config.active_profile == "work-clean" and (
        pack_info.tier == "private" or pack_info.private_quarantined
    ):
        errors.append(
            f"step 5 (work-clean quarantine): private pack {pack_info.name!r} is forbidden under profile 'work-clean'."
        )

    return pack_info, errors


def _purge_stale_pack_modules(pack_info: PackInfo) -> None:
    """Evict stale sys.modules entries for pack_info.entry_module so updates run fresh code."""
    if not pack_info.entry_module:
        return
    mod_part = pack_info.entry_module.split(":", 1)[0].strip()
    if not mod_part:
        return
    top_pkg = mod_part.split(".", 1)[0]
    if top_pkg == "tqr":
        return
    safe_pack = pack_info.name.replace("-", "_")
    prefixes = (mod_part, top_pkg, f"tqr_dynamic_pack_{safe_pack}")
    to_remove = [
        key
        for key in list(sys.modules.keys())
        if any(key == pref or key.startswith(f"{pref}.") for pref in prefixes)
    ]
    for key in to_remove:
        sys.modules.pop(key, None)


def _call_lifecycle_callback(
    fn: Any,
    config: TqrConfig,
    pack_info: PackInfo,
) -> Any:
    """Invoke a plugin lifecycle callback accepting (), (config), or (config, pack_info)."""
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    if has_var_kw:
        return fn(config=config, pack_info=pack_info)
    param_names = {p.name for p in params}
    if "config" in param_names and "pack_info" in param_names:
        return fn(config=config, pack_info=pack_info)
    if "config" in param_names:
        return fn(config=config)
    if "pack_info" in param_names:
        return fn(pack_info=pack_info)
    positional = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if len(positional) >= 2:
        return fn(config, pack_info)
    if len(positional) == 1:
        return fn(config)
    return fn()


def _invoke_plugin_lifecycle_hook(
    config: TqrConfig,
    pack_info: PackInfo,
    hook_name: str,
) -> dict[str, Any]:
    """Load pack_info into an isolated single-plugin registry and invoke one lifecycle hook."""
    if hook_name not in _LIFECYCLE_HOOK_NAMES or not pack_info.entry_module:
        return {"invoked": False, "hook": hook_name}
    _purge_stale_pack_modules(pack_info)
    plugin = _load_local_entry_module(pack_info)
    if plugin is None:
        return {"invoked": False, "hook": hook_name}
    temp_reg = PackRegistry(config=config, verify_lock=False, include_disabled=True)
    temp_reg.register_plugin(plugin, pack_info=pack_info)
    lifecycle_tables = collect_plugin_lifecycle(temp_reg)
    for table_obj in lifecycle_tables:
        table: Any = table_obj
        if not isinstance(table, Mapping):
            continue
        cb = table.get(hook_name)
        if callable(cb):
            result = _call_lifecycle_callback(cb, config, pack_info)
            return {"invoked": True, "hook": hook_name, "result": result}
    return {"invoked": False, "hook": hook_name}


def _restore_post_commit_rollback(
    config: TqrConfig,
    *,
    prev_generation: str | None,
    prev_lock_bytes: bytes | None,
    prev_cfg_bytes: bytes | None,
    current_link: Path | None = None,
    prev_current_target: str | None = None,
    created_version_dir: Path | None = None,
) -> None:
    """Restore pre-transaction state cleanly when a post-commit hook or adapt_workspace fails."""
    if current_link is not None:
        if prev_current_target is not None:
            atomic_symlink(current_link, prev_current_target)
        elif current_link.is_symlink() or current_link.is_file():
            current_link.unlink(missing_ok=True)
    if created_version_dir is not None and created_version_dir.exists():
        installed_root = _installed_packs_root(config).resolve()
        with contextlib.suppress(OSError):
            if created_version_dir.resolve().is_relative_to(installed_root):
                shutil.rmtree(created_version_dir, ignore_errors=True)

    if prev_generation:
        with contextlib.suppress(Exception):
            rollback_generation(
                config.state_dir,
                config_dir=config.config_dir,
                target=prev_generation,
                dry_run=False,
            )
            return

    lock_file = config.config_dir / "packs.lock"
    cfg_file = config.config_dir / "config.toml"
    if prev_lock_bytes is not None:
        atomic_write_bytes(lock_file, prev_lock_bytes, mode=0o644)
    elif lock_file.exists():
        lock_file.unlink(missing_ok=True)
    if prev_cfg_bytes is not None:
        atomic_write_bytes(cfg_file, prev_cfg_bytes, mode=0o644)
    elif cfg_file.exists():
        cfg_file.unlink(missing_ok=True)
    invalidate_hook_manifest_cache(config)


def _upsert_lock_record(
    lock_doc: dict[str, Any],
    record: dict[str, Any],
) -> dict[str, Any]:
    entries = [
        dict(item)
        for item in lock_doc.get("packs", [])
        if isinstance(item, dict) and item.get("name") != record["name"]
    ]
    entries.append(record)
    entries.sort(key=lambda item: str(item.get("name", "")))
    lock_doc["packs"] = entries
    lock_doc["generated_at"] = _utc_now_z()
    return lock_doc


def _update_battery_config_doc(
    config: TqrConfig,
    battery_name: str,
    *,
    enable: bool,
) -> tuple[Path, str] | None:
    cfg_file = config.config_dir / "config.toml"
    doc = _read_config_toml(config)
    bats = doc.setdefault("batteries", {})
    enabled = [str(item) for item in bats.get("enabled", config.enabled_batteries)]
    if enable:
        if battery_name not in enabled:
            enabled.append(battery_name)
        catalog = [str(item) for item in bats.get("catalog", [])]
        if catalog and battery_name not in catalog:
            catalog.append(battery_name)
            bats["catalog"] = catalog
    else:
        enabled = [item for item in enabled if item != battery_name]
    bats["enabled"] = enabled
    return cfg_file, _dump_toml(doc)


def _reconstruct_lineage_snapshot(config: TqrConfig, component_id: str) -> Any | None:
    """Reconstruct the latest persisted GenotypeSnapshot for component_id if available."""
    with contextlib.suppress(Exception):
        from tqr.evolution.genetics import GenotypeSnapshot
        from tqr.evolution.homeostasis import EvolutionStore

        evo_db = config.state_dir / "observability" / "evolution.sqlite3"
        if not evo_db.is_file():
            return None
        store = EvolutionStore(config.state_dir, eager_init=False)
        rows = store.list_lineage(component_id=component_id, limit=1)
        if not rows:
            return None
        traits = rows[0].get("traits")
        if not isinstance(traits, Mapping) or "component_id" not in traits:
            return None
        return GenotypeSnapshot(
            component_id=str(traits.get("component_id", component_id)),
            version=str(traits.get("version", rows[0].get("version", "0.0.0"))),
            tier=str(traits.get("tier", "public")),
            private_quarantined=bool(traits.get("private_quarantined", False)),
            pack_protocol=str(traits.get("pack_protocol", "harness-pack/v1")),
            core_api_range=str(traits.get("core_api_range", ">=2.0.0,<3.0.0")),
            max_hook_chars=int(traits.get("max_hook_chars", MAX_HOOK_CHARS_CEILING)),
            dependencies=list(traits.get("dependencies", [])),
            public_functions=dict(traits.get("public_functions", {})),
            hookimpls=list(traits.get("hookimpls", [])),
            cli_commands=list(traits.get("cli_commands", [])),
            mcp_tools=list(traits.get("mcp_tools", [])),
            mcp_resources=list(traits.get("mcp_resources", [])),
            fastapi_routes=list(traits.get("fastapi_routes", [])),
            workbench_views=[
                (str(v[0]), int(v[1]))
                for v in traits.get("workbench_views", [])
                if isinstance(v, (list, tuple)) and len(v) >= 2
            ],
            workbench_assets=list(traits.get("workbench_assets", [])),
            gate0_rules_count=int(traits.get("gate0_rules_count", 0)),
            monitored_services=list(traits.get("monitored_services", [])),
            evolution_policies_count=int(traits.get("evolution_policies_count", 0)),
            canalization_markers=list(traits.get("canalization_markers", [])),
            genotype_sha256=str(rows[0].get("genotype_sha256") or ""),
        )
    return None


def _resolve_ancestral_snapshot(
    config: TqrConfig,
    pack_name: str,
    existing_pack: PackInfo | None,
    staged_dir: Path,
) -> Any | None:
    """Resolve the currently installed ancestral GenotypeSnapshot prior to overwrite."""
    from tqr.evolution.genetics import extract_pack_genotype

    if existing_pack is not None and existing_pack.path is not None and existing_pack.path.is_dir():
        try:
            same_dir = existing_pack.path.resolve() == staged_dir.resolve()
        except OSError:
            same_dir = False
        if not same_dir:
            return extract_pack_genotype(existing_pack.path, pack_info=existing_pack)
    return _reconstruct_lineage_snapshot(config, pack_name)


def _record_evolution_block(
    config: TqrConfig,
    *,
    action: str,
    candidate_id: str,
    error_code: str,
    assessment: Mapping[str, Any],
) -> None:
    """Fail-open record damped epistasis/saltation block in EvolutionStore and audit ledger."""
    with contextlib.suppress(Exception):
        from tqr.evolution.homeostasis import EvolutionStore

        store = EvolutionStore(config.state_dir, eager_init=False)
        ep = assessment.get("epistasis", {})
        recorded = False
        if isinstance(ep, Mapping):
            for viol in ep.get("policing_violations", []):
                if isinstance(viol, Mapping) and viol.get("severity") == "synthetic_lethal":
                    store.record_epistasis_event(
                        action=action,
                        candidate_id=candidate_id,
                        conflict_kind=str(viol.get("kind") or error_code),
                        partner_id=str(viol.get("partner") or "core"),
                        severity="synthetic_lethal",
                        damped=True,
                        recipe=str(viol.get("recipe") or ""),
                    )
                    recorded = True
            for conf in ep.get("epistatic_conflicts", []):
                if isinstance(conf, Mapping) and conf.get("severity") == "synthetic_lethal":
                    partner = (
                        str(conf.get("component_b") or "")
                        if conf.get("component_a") == candidate_id
                        else str(conf.get("component_a") or "")
                    )
                    store.record_epistasis_event(
                        action=action,
                        candidate_id=candidate_id,
                        conflict_kind=str(conf.get("kind") or error_code),
                        partner_id=partner,
                        severity="synthetic_lethal",
                        damped=True,
                        recipe=str(conf.get("recipe") or ""),
                    )
                    recorded = True
        if not recorded:
            recipes = assessment.get("canalization_recipes", [])
            first_recipe = str(recipes[0]) if isinstance(recipes, list) and recipes else ""
            store.record_epistasis_event(
                action=action,
                candidate_id=candidate_id,
                conflict_kind=error_code,
                partner_id="ecosystem",
                severity="saltation",
                damped=True,
                recipe=first_recipe,
            )

    with contextlib.suppress(Exception):
        from tqr.observability.store import emit_runtime_audit

        mut = assessment.get("mutation", {})
        ep = assessment.get("epistasis", {})
        emit_runtime_audit(
            config,
            actor="evolution-governor",
            action=f"plugin.{action}.blocked",
            target=candidate_id,
            category="evolution",
            outcome="blocked",
            severity="WARN",
            details={
                "error_code": error_code,
                "mutation_class": mut.get("mutation_class") if isinstance(mut, Mapping) else None,
                "shock_index": mut.get("shock_index") if isinstance(mut, Mapping) else None,
                "synthetic_lethal_count": ep.get("synthetic_lethal_count") if isinstance(ep, Mapping) else 0,
            },
        )


def _record_evolution_lineage(
    config: TqrConfig,
    *,
    assessment: Mapping[str, Any],
    ancestral_sha256: str | None = None,
) -> None:
    """Fail-open persist committed candidate genotype into EvolutionStore lineage table."""
    with contextlib.suppress(Exception):
        from tqr.evolution.homeostasis import EvolutionStore

        cand = assessment.get("candidate_genotype")
        mut = assessment.get("mutation", {})
        if not isinstance(cand, Mapping):
            return
        store = EvolutionStore(config.state_dir, eager_init=False)
        store.record_lineage(
            component_id=str(cand.get("component_id") or assessment.get("candidate_id") or "unknown"),
            version=str(cand.get("version") or "0.0.0"),
            genotype_sha256=str(cand.get("genotype_sha256") or ""),
            parent_sha256=ancestral_sha256 or (mut.get("ancestral_sha256") if isinstance(mut, Mapping) else None),
            mutation_class=str(mut.get("mutation_class") or "NEUTRAL") if isinstance(mut, Mapping) else "NEUTRAL",
            shock_index=float(mut.get("shock_index") or 0.0) if isinstance(mut, Mapping) else 0.0,
            pleiotropy_index=int(mut.get("pleiotropy_index") or 1) if isinstance(mut, Mapping) else 1,
            canalization_score=float(mut.get("canalization_score") or 1.0) if isinstance(mut, Mapping) else 1.0,
            traits=cand,
        )


def install_plugin(
    config: TqrConfig,
    source: str,
    *,
    version: str | None = None,
    ref: str | None = None,
    expected_sha256: str | None = None,
    link: bool = False,
    activate: bool = True,
    with_live_hosts: bool = False,
    dry_run: bool = False,
    catalog_path: Path | str | None = None,
    force: bool = False,
    allow_saltation: bool = False,
    max_shock_index: float = 0.25,
) -> dict[str, Any]:
    """Install a plugin from catalog, local dir, archive, or Git repo with transactional rollback."""
    with tempfile.TemporaryDirectory(prefix="tqr-plugin-stage-") as tmp_dir_str:
        stage_parent = Path(tmp_dir_str)
        try:
            staged_dir, source_uri, install_mode = _resolve_and_stage_source(
                config,
                source,
                ref=ref,
                expected_sha256=expected_sha256,
                link=link,
                stage_parent=stage_parent,
                catalog_path=catalog_path,
            )
        except Exception as exc:
            return {
                "ok": False,
                "dry_run": dry_run,
                "mutated": False,
                "action": "install",
                "source": source,
                "error": str(exc),
            }

        pack_info, preflight_errors = preflight_verify_plugin(
            config,
            staged_dir,
            expected_version=version,
        )
        if pack_info is None or preflight_errors:
            return {
                "ok": False,
                "dry_run": dry_run,
                "mutated": False,
                "action": "install",
                "source": source,
                "preflight_errors": preflight_errors,
                "error": "; ".join(preflight_errors) if preflight_errors else "Pre-flight verification failed.",
            }

        manifest_sha = _sha256_file(staged_dir / "pack.toml")
        installed_root = _installed_packs_root(config)
        plugin_root = installed_root / pack_info.name
        version_dir = plugin_root / pack_info.version
        current_link = plugin_root / "current"

        final_path = staged_dir.resolve() if install_mode == "linked" else current_link
        state_val = "active" if activate else "suspended"

        record = {
            "name": pack_info.name,
            "version": pack_info.version,
            "tier": pack_info.tier,
            "protocol": pack_info.protocol,
            "path": str(final_path),
            "source_uri": source_uri,
            "install_mode": install_mode,
            "manifest_sha256": manifest_sha,
            "state": state_val,
            "private_quarantined": pack_info.private_quarantined,
            "allow_public_release": pack_info.allow_public_release,
        }

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "mutated": False,
                "action": "install",
                "plugin": record,
                "preflight_passed": True,
            }

        # Evolutionary Shock Governor & Epistasis Gate before mutating disk/generations.
        from tqr.evolution.homeostasis import simulate_candidate_evolution

        _prev_lock_rec, existing_pack = _find_installed_pack(config, pack_info.name)
        ancestral_snap = (
            _resolve_ancestral_snapshot(config, pack_info.name, existing_pack, staged_dir)
            if (_prev_lock_rec is not None or existing_pack is not None)
            else None
        )
        saltation_override = bool(force or allow_saltation)
        evolution_assessment = simulate_candidate_evolution(
            staged_dir,
            config,
            max_shock_index=max_shock_index,
            allow_saltation=saltation_override,
            ancestral=ancestral_snap,
        )
        ep_lethal = int(
            evolution_assessment.get(
                "candidate_synthetic_lethal_count",
                evolution_assessment.get("epistasis", {}).get("synthetic_lethal_count", 0),
            )
        )
        mut_class = str(evolution_assessment.get("mutation", {}).get("mutation_class") or "")
        if ep_lethal > 0:
            _record_evolution_block(
                config,
                action="install",
                candidate_id=pack_info.name,
                error_code="EVOLUTION_EPISTASIS_BLOCKED",
                assessment=evolution_assessment,
            )
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": False,
                "action": "install",
                "source": source,
                "plugin": record,
                "error_code": "EVOLUTION_EPISTASIS_BLOCKED",
                "error": str(
                    evolution_assessment.get("blocked_reason")
                    or "Evolutionary epistasis or worker-policing violation blocked install."
                ),
                "evolution_assessment": evolution_assessment,
                "canalization_recipes": list(evolution_assessment.get("canalization_recipes", [])),
            }
        evolution_warning: str | None = None
        if mut_class == "DELETERIOUS_SALTATION":
            if not saltation_override:
                _record_evolution_block(
                    config,
                    action="install",
                    candidate_id=pack_info.name,
                    error_code="EVOLUTION_SALTATION_BLOCKED",
                    assessment=evolution_assessment,
                )
                return {
                    "ok": False,
                    "dry_run": False,
                    "mutated": False,
                    "rolled_back": False,
                    "action": "install",
                    "source": source,
                    "plugin": record,
                    "error_code": "EVOLUTION_SALTATION_BLOCKED",
                    "error": str(
                        evolution_assessment.get("blocked_reason")
                        or "Deleterious saltation blocked install; pass force=True to override."
                    ),
                    "evolution_assessment": evolution_assessment,
                    "canalization_recipes": list(evolution_assessment.get("canalization_recipes", [])),
                }
            evolution_warning = (
                f"Saltation override forced for {pack_info.name} "
                f"(shock_index={evolution_assessment.get('mutation', {}).get('shock_index')})."
            )

        # Snapshot pre-tx state for full rollback if post-commit hook/adapt fails.
        prev_generation = get_current_generation(config.state_dir)
        lock_file = config.config_dir / "packs.lock"
        cfg_file = config.config_dir / "config.toml"
        prev_lock_bytes = lock_file.read_bytes() if lock_file.is_file() else None
        prev_cfg_bytes = cfg_file.read_bytes() if cfg_file.is_file() else None
        prev_current_target = os.readlink(current_link) if current_link.is_symlink() else None

        created_version_dir: Path | None = None
        if install_mode == "managed":
            existed_before = version_dir.exists()
            staging_ver_dir = plugin_root / f".staging-{pack_info.version}-{os.getpid()}"
            _copy_pack_tree(staged_dir, staging_ver_dir)
            if existed_before:
                shutil.rmtree(version_dir)
            os.replace(staging_ver_dir, version_dir)
            if not existed_before:
                created_version_dir = version_dir

        lock_doc = _read_packs_lock(config)
        _upsert_lock_record(lock_doc, record)

        plan = ExecutionPlan(
            operation="plugin-install",
            slug=config.identity.slug,
            display_name=config.identity.display_name,
            config_dir=config.config_dir,
            state_dir=config.state_dir,
            metadata={"plugin": pack_info.name, "version": pack_info.version, "mode": install_mode},
        )
        if install_mode == "managed":
            plan.add(
                PlanAction(
                    kind="symlink",
                    target=current_link,
                    link_target=pack_info.version,
                    description=f"Point {pack_info.name}/current -> {pack_info.version}",
                )
            )
        plan.add(
            PlanAction(
                kind="write_file",
                target=lock_file,
                content=_dump_toml(lock_doc),
                mode=0o644,
                description=f"Record {pack_info.name} ({pack_info.version}) in packs.lock",
            )
        )
        update_cfg = pack_info.tier == "battery" and activate
        if update_cfg:
            bat_update = _update_battery_config_doc(config, pack_info.name, enable=True)
            if bat_update is not None:
                target_cfg, cfg_content = bat_update
                plan.add(
                    PlanAction(
                        kind="write_file",
                        target=target_cfg,
                        content=cfg_content,
                        mode=0o644,
                        description=f"Enable battery {pack_info.name} in config.toml",
                    )
                )

        legacy_guards = [config.legacy_ai_path] if config.legacy_ai_path else []
        engine = TransactionEngine(
            state_dir=config.state_dir,
            config_dir=config.config_dir,
            slug=config.identity.slug,
            display_name=config.identity.display_name,
            legacy_guard_paths=legacy_guards,
        )
        doctor_cb = (
            (lambda: validate_config_dir(config.config_dir))
            if update_cfg and (config.config_dir / "identity.toml").is_file()
            else None
        )
        tx = engine.execute(plan, dry_run=False, create_generation=True, doctor_check=doctor_cb)
        if not tx.committed:
            if created_version_dir is not None and created_version_dir.exists():
                shutil.rmtree(created_version_dir, ignore_errors=True)
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": True,
                "action": "install",
                "plugin": record,
                "error": tx.error or "Transactional install failed.",
            }

        # Post-commit lifecycle hooks & workspace adaptation with automatic rollback on failure.
        lifecycle_results: dict[str, Any] = {}
        try:
            fresh_config = load_config(
                config_dir=config.config_dir,
                profile=config.active_profile,
            )
            installed_pack_info = load_pack_manifest(
                final_path / "pack.toml",
                accepted_protocols=_accepted_protocols(fresh_config),
                source=install_mode,
            )
            lifecycle_results["on_install"] = _invoke_plugin_lifecycle_hook(
                fresh_config, installed_pack_info, "on_install"
            )
            if activate:
                lifecycle_results["on_activate"] = _invoke_plugin_lifecycle_hook(
                    fresh_config, installed_pack_info, "on_activate"
                )
            fresh_registry = PackRegistry.discover(fresh_config)
            adapt_res = adapt_workspace(
                fresh_config,
                fresh_registry,
                apply_live_hosts=with_live_hosts,
                dry_run=False,
            )
            if isinstance(adapt_res, dict) and adapt_res.get("committed") is False:
                raise RuntimeError(str(adapt_res.get("error") or "adapt_workspace failed"))
        except Exception as exc:
            _restore_post_commit_rollback(
                config,
                prev_generation=prev_generation,
                prev_lock_bytes=prev_lock_bytes,
                prev_cfg_bytes=prev_cfg_bytes,
                current_link=current_link if install_mode == "managed" else None,
                prev_current_target=prev_current_target,
                created_version_dir=created_version_dir,
            )
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": True,
                "action": "install",
                "plugin": record,
                "error": f"Post-install step failed (auto-rolled back): {exc}",
            }

        from tqr.observability.store import emit_runtime_audit, emit_runtime_log

        emit_runtime_log(
            config,
            f"Installed plugin {pack_info.name} v{pack_info.version} ({install_mode})",
            level="INFO",
            service="plugin-manager",
            component="install",
            event_code="PLUGIN_INSTALL",
            context={"plugin": pack_info.name, "version": pack_info.version, "generation": tx.generation},
        )
        emit_runtime_audit(
            config,
            actor="plugin-manager",
            action="plugin.install",
            target=pack_info.name,
            category="plugin",
            outcome="ok",
            details={"version": pack_info.version, "install_mode": install_mode, "generation": tx.generation},
        )

        _record_evolution_lineage(
            config,
            assessment=evolution_assessment,
            ancestral_sha256=(ancestral_snap.genotype_sha256 if ancestral_snap is not None else None),
        )
        invalidate_hook_manifest_cache(config)

        result_payload: dict[str, Any] = {
            "ok": True,
            "dry_run": False,
            "mutated": True,
            "rolled_back": False,
            "action": "install",
            "plugin": record,
            "generation": tx.generation,
            "merkle_root": tx.merkle_root,
            "lifecycle": lifecycle_results,
            "evolution_assessment": evolution_assessment,
        }
        if evolution_warning:
            result_payload["evolution_warning"] = evolution_warning
        return result_payload


def _find_installed_pack(
    config: TqrConfig,
    name: str,
) -> tuple[dict[str, Any] | None, PackInfo | None]:
    lock_doc = _read_packs_lock(config)
    lock_rec: dict[str, Any] | None = None
    for item in lock_doc.get("packs", []):
        if isinstance(item, dict) and item.get("name") == name:
            lock_rec = dict(item)
            break
    pack_info: PackInfo | None = None
    if lock_rec and lock_rec.get("path"):
        p_dir = Path(str(lock_rec["path"])).expanduser()
        if (p_dir / "pack.toml").is_file():
            with contextlib.suppress(Exception):
                pack_info = load_pack_manifest(
                    p_dir / "pack.toml",
                    accepted_protocols=_accepted_protocols(config),
                    source=str(lock_rec.get("install_mode") or "installed"),
                )
    if pack_info is None:
        reg = PackRegistry.discover(config, verify_lock=False, include_disabled=True)
        pack_info = reg.get_pack(name)
    return lock_rec, pack_info


def activate_plugin(
    config: TqrConfig,
    name: str,
    *,
    with_live_hosts: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Activate an installed or discovered plugin transactionally."""
    lock_rec, pack_info = _find_installed_pack(config, name)
    if lock_rec is None and pack_info is None:
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "action": "activate",
            "name": name,
            "error": f"Plugin {name!r} is not installed.",
        }

    tier = pack_info.tier if pack_info is not None else str((lock_rec or {}).get("tier", "public"))
    private_q = (
        pack_info.private_quarantined
        if pack_info is not None
        else bool((lock_rec or {}).get("private_quarantined", tier == "private"))
    )
    if config.active_profile == "work-clean" and (tier == "private" or private_q):
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "action": "activate",
            "name": name,
            "error": f"Private plugin {name!r} cannot be activated under profile 'work-clean'.",
        }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "mutated": False,
            "action": "activate",
            "name": name,
            "tier": tier,
            "target_state": "active",
        }

    prev_generation = get_current_generation(config.state_dir)
    lock_file = config.config_dir / "packs.lock"
    cfg_file = config.config_dir / "config.toml"
    prev_lock_bytes = lock_file.read_bytes() if lock_file.is_file() else None
    prev_cfg_bytes = cfg_file.read_bytes() if cfg_file.is_file() else None

    lock_doc = _read_packs_lock(config)
    base_rec = dict(lock_rec) if lock_rec is not None else {}
    if pack_info is not None:
        base_rec.setdefault("name", pack_info.name)
        base_rec["version"] = pack_info.version
        base_rec["tier"] = pack_info.tier
        base_rec["protocol"] = pack_info.protocol
        if pack_info.path is not None:
            base_rec.setdefault("path", str(pack_info.path))
            base_rec.setdefault("source_uri", str(pack_info.path))
            base_rec["manifest_sha256"] = _sha256_file(pack_info.path / "pack.toml")
        base_rec.setdefault("install_mode", "workspace")
        base_rec["private_quarantined"] = pack_info.private_quarantined
        base_rec["allow_public_release"] = pack_info.allow_public_release
    base_rec["state"] = "active"
    _upsert_lock_record(lock_doc, base_rec)

    plan = ExecutionPlan(
        operation="plugin-activate",
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        config_dir=config.config_dir,
        state_dir=config.state_dir,
        metadata={"plugin": name},
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=lock_file,
            content=_dump_toml(lock_doc),
            mode=0o644,
            description=f"Activate plugin {name} in packs.lock",
        )
    )
    update_cfg = tier == "battery"
    if update_cfg:
        bat_update = _update_battery_config_doc(config, name, enable=True)
        if bat_update is not None:
            target_cfg, cfg_content = bat_update
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=target_cfg,
                    content=cfg_content,
                    mode=0o644,
                    description=f"Enable battery {name} in config.toml",
                )
            )

    legacy_guards = [config.legacy_ai_path] if config.legacy_ai_path else []
    engine = TransactionEngine(
        state_dir=config.state_dir,
        config_dir=config.config_dir,
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        legacy_guard_paths=legacy_guards,
    )
    doctor_cb = (
        (lambda: validate_config_dir(config.config_dir))
        if update_cfg and (config.config_dir / "identity.toml").is_file()
        else None
    )
    tx = engine.execute(plan, dry_run=False, create_generation=True, doctor_check=doctor_cb)
    if not tx.committed:
        return {
            "ok": False,
            "dry_run": False,
            "mutated": False,
            "rolled_back": True,
            "action": "activate",
            "name": name,
            "error": tx.error or "Failed to activate plugin.",
        }

    lifecycle_res: dict[str, Any] = {"invoked": False, "hook": "on_activate"}
    try:
        fresh_config = load_config(config_dir=config.config_dir, profile=config.active_profile)
        if pack_info is not None:
            lifecycle_res = _invoke_plugin_lifecycle_hook(fresh_config, pack_info, "on_activate")
        fresh_registry = PackRegistry.discover(fresh_config)
        adapt_res = adapt_workspace(
            fresh_config,
            fresh_registry,
            apply_live_hosts=with_live_hosts,
            dry_run=False,
        )
        if isinstance(adapt_res, dict) and adapt_res.get("committed") is False:
            raise RuntimeError(str(adapt_res.get("error") or "adapt_workspace failed"))
    except Exception as exc:
        _restore_post_commit_rollback(
            config,
            prev_generation=prev_generation,
            prev_lock_bytes=prev_lock_bytes,
            prev_cfg_bytes=prev_cfg_bytes,
        )
        return {
            "ok": False,
            "dry_run": False,
            "mutated": False,
            "rolled_back": True,
            "action": "activate",
            "name": name,
            "error": f"Activation failed (auto-rolled back): {exc}",
        }

    from tqr.observability.store import emit_runtime_audit, emit_runtime_log

    emit_runtime_log(
        config,
        f"Activated plugin {name}",
        level="INFO",
        service="plugin-manager",
        component="activate",
        event_code="PLUGIN_ACTIVATE",
        context={"plugin": name, "generation": tx.generation},
    )
    emit_runtime_audit(
        config,
        actor="plugin-manager",
        action="plugin.activate",
        target=name,
        category="plugin",
        outcome="ok",
        details={"generation": tx.generation},
    )
    invalidate_hook_manifest_cache(config)

    return {
        "ok": True,
        "dry_run": False,
        "mutated": True,
        "action": "activate",
        "name": name,
        "status": "active",
        "generation": tx.generation,
        "merkle_root": tx.merkle_root,
        "lifecycle": lifecycle_res,
    }


def deactivate_plugin(
    config: TqrConfig,
    name: str,
    *,
    with_live_hosts: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Deactivate (suspend) an installed plugin transactionally without deleting files."""
    lock_rec, pack_info = _find_installed_pack(config, name)
    if lock_rec is None and pack_info is None:
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "action": "deactivate",
            "name": name,
            "error": f"Plugin {name!r} is not installed.",
        }

    tier = pack_info.tier if pack_info is not None else str((lock_rec or {}).get("tier", "public"))
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "mutated": False,
            "action": "deactivate",
            "name": name,
            "tier": tier,
            "target_state": "suspended",
        }

    prev_generation = get_current_generation(config.state_dir)
    lock_file = config.config_dir / "packs.lock"
    cfg_file = config.config_dir / "config.toml"
    prev_lock_bytes = lock_file.read_bytes() if lock_file.is_file() else None
    prev_cfg_bytes = cfg_file.read_bytes() if cfg_file.is_file() else None

    lifecycle_res: dict[str, Any] = {"invoked": False, "hook": "on_deactivate"}
    if pack_info is not None:
        try:
            lifecycle_res = _invoke_plugin_lifecycle_hook(config, pack_info, "on_deactivate")
        except Exception as exc:
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": False,
                "action": "deactivate",
                "name": name,
                "error": f"on_deactivate hook failed: {exc}",
            }

    lock_doc = _read_packs_lock(config)
    base_rec = dict(lock_rec) if lock_rec is not None else {}
    if pack_info is not None:
        base_rec.setdefault("name", pack_info.name)
        base_rec["version"] = pack_info.version
        base_rec["tier"] = pack_info.tier
        base_rec["protocol"] = pack_info.protocol
        if pack_info.path is not None:
            base_rec.setdefault("path", str(pack_info.path))
            base_rec.setdefault("source_uri", str(pack_info.path))
            base_rec["manifest_sha256"] = _sha256_file(pack_info.path / "pack.toml")
        base_rec.setdefault("install_mode", "workspace")
        base_rec["private_quarantined"] = pack_info.private_quarantined
        base_rec["allow_public_release"] = pack_info.allow_public_release
    base_rec["state"] = "suspended"
    _upsert_lock_record(lock_doc, base_rec)

    plan = ExecutionPlan(
        operation="plugin-deactivate",
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        config_dir=config.config_dir,
        state_dir=config.state_dir,
        metadata={"plugin": name},
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=lock_file,
            content=_dump_toml(lock_doc),
            mode=0o644,
            description=f"Suspend plugin {name} in packs.lock",
        )
    )
    update_cfg = tier == "battery"
    if update_cfg:
        bat_update = _update_battery_config_doc(config, name, enable=False)
        if bat_update is not None:
            target_cfg, cfg_content = bat_update
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=target_cfg,
                    content=cfg_content,
                    mode=0o644,
                    description=f"Disable battery {name} in config.toml",
                )
            )

    legacy_guards = [config.legacy_ai_path] if config.legacy_ai_path else []
    engine = TransactionEngine(
        state_dir=config.state_dir,
        config_dir=config.config_dir,
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        legacy_guard_paths=legacy_guards,
    )
    doctor_cb = (
        (lambda: validate_config_dir(config.config_dir))
        if update_cfg and (config.config_dir / "identity.toml").is_file()
        else None
    )
    tx = engine.execute(plan, dry_run=False, create_generation=True, doctor_check=doctor_cb)
    if not tx.committed:
        return {
            "ok": False,
            "dry_run": False,
            "mutated": False,
            "rolled_back": True,
            "action": "deactivate",
            "name": name,
            "error": tx.error or "Failed to deactivate plugin.",
        }

    try:
        fresh_config = load_config(config_dir=config.config_dir, profile=config.active_profile)
        fresh_registry = PackRegistry.discover(fresh_config)
        adapt_res = adapt_workspace(
            fresh_config,
            fresh_registry,
            apply_live_hosts=with_live_hosts,
            dry_run=False,
        )
        if isinstance(adapt_res, dict) and adapt_res.get("committed") is False:
            raise RuntimeError(str(adapt_res.get("error") or "adapt_workspace failed"))
    except Exception as exc:
        _restore_post_commit_rollback(
            config,
            prev_generation=prev_generation,
            prev_lock_bytes=prev_lock_bytes,
            prev_cfg_bytes=prev_cfg_bytes,
        )
        return {
            "ok": False,
            "dry_run": False,
            "mutated": False,
            "rolled_back": True,
            "action": "deactivate",
            "name": name,
            "error": f"Deactivation adapt failed (auto-rolled back): {exc}",
        }

    from tqr.observability.store import emit_runtime_audit, emit_runtime_log

    emit_runtime_log(
        config,
        f"Deactivated plugin {name}",
        level="INFO",
        service="plugin-manager",
        component="deactivate",
        event_code="PLUGIN_DEACTIVATE",
        context={"plugin": name, "generation": tx.generation},
    )
    emit_runtime_audit(
        config,
        actor="plugin-manager",
        action="plugin.deactivate",
        target=name,
        category="plugin",
        outcome="ok",
        details={"generation": tx.generation},
    )
    invalidate_hook_manifest_cache(config)

    return {
        "ok": True,
        "dry_run": False,
        "mutated": True,
        "action": "deactivate",
        "name": name,
        "status": "suspended",
        "generation": tx.generation,
        "merkle_root": tx.merkle_root,
        "lifecycle": lifecycle_res,
    }


def _update_single_plugin(
    config: TqrConfig,
    name: str,
    *,
    with_live_hosts: bool = False,
    dry_run: bool = False,
    catalog_path: Path | str | None = None,
    force: bool = False,
    allow_saltation: bool = False,
    max_shock_index: float = 0.25,
) -> dict[str, Any]:
    """Update a single installed plugin from its source_uri/catalog with automatic rollback."""
    lock_rec, current_pack = _find_installed_pack(config, name)
    if lock_rec is None and current_pack is None:
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "rolled_back": False,
            "action": "update",
            "name": name,
            "error": f"Plugin {name!r} is not installed.",
        }

    install_mode = str((lock_rec or {}).get("install_mode") or "workspace")
    current_version = (
        current_pack.version
        if current_pack is not None
        else str((lock_rec or {}).get("version", "0.0.0"))
    )
    current_sha = str((lock_rec or {}).get("manifest_sha256") or "").strip().lower()
    current_state = str((lock_rec or {}).get("state") or "active").strip().lower()

    source_uri = str(
        (lock_rec or {}).get("source_uri")
        or (lock_rec or {}).get("source")
        or (str(current_pack.path) if current_pack and current_pack.path else "")
    ).strip()
    if not source_uri:
        catalog = discover_catalog(config, catalog_path=catalog_path)
        for item in catalog["plugins"]:
            if item["name"] == name:
                source_uri = str(item.get("local_path") or item.get("source_uri") or "")
                break
    if not source_uri:
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "rolled_back": False,
            "action": "update",
            "name": name,
            "error": f"No update source recorded for plugin {name!r}.",
        }

    with tempfile.TemporaryDirectory(prefix="tqr-plugin-update-") as tmp_dir_str:
        stage_parent = Path(tmp_dir_str)
        try:
            staged_dir, resolved_uri, _staged_mode = _resolve_and_stage_source(
                config,
                source_uri,
                ref=None,
                expected_sha256=None,
                link=(install_mode == "linked"),
                stage_parent=stage_parent,
                catalog_path=catalog_path,
            )
        except Exception as exc:
            return {
                "ok": False,
                "dry_run": dry_run,
                "mutated": False,
                "rolled_back": True,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "error": f"Update source resolution failed (kept {current_version}): {exc}",
            }

        new_pack, preflight_errors = preflight_verify_plugin(config, staged_dir)
        if new_pack is None or preflight_errors:
            return {
                "ok": False,
                "dry_run": dry_run,
                "mutated": False,
                "rolled_back": True,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "preflight_errors": preflight_errors,
                "error": (
                    f"Update pre-flight failed (auto-rolled back to {current_version}): "
                    + "; ".join(preflight_errors)
                ),
            }

        if new_pack.name != name:
            return {
                "ok": False,
                "dry_run": dry_run,
                "mutated": False,
                "rolled_back": True,
                "action": "update",
                "name": name,
                "error": f"Update source manifest name {new_pack.name!r} does not match {name!r}.",
            }

        new_sha = _sha256_file(staged_dir / "pack.toml")
        if new_pack.version == current_version and current_sha and hmac.compare_digest(new_sha, current_sha):
            return {
                "ok": True,
                "dry_run": dry_run,
                "mutated": False,
                "rolled_back": False,
                "up_to_date": True,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "to_version": new_pack.version,
            }

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "mutated": False,
                "rolled_back": False,
                "up_to_date": False,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "to_version": new_pack.version,
                "preflight_passed": True,
            }

        # Evolutionary Shock Governor & Epistasis Gate before mutating disk/generations.
        from tqr.evolution.homeostasis import simulate_candidate_evolution

        ancestral_snap = _resolve_ancestral_snapshot(config, name, current_pack, staged_dir)
        saltation_override = bool(force or allow_saltation)
        evolution_assessment = simulate_candidate_evolution(
            staged_dir,
            config,
            max_shock_index=max_shock_index,
            allow_saltation=saltation_override,
            ancestral=ancestral_snap,
        )
        ep_lethal = int(
            evolution_assessment.get(
                "candidate_synthetic_lethal_count",
                evolution_assessment.get("epistasis", {}).get("synthetic_lethal_count", 0),
            )
        )
        mut_class = str(evolution_assessment.get("mutation", {}).get("mutation_class") or "")
        if ep_lethal > 0:
            _record_evolution_block(
                config,
                action="update",
                candidate_id=name,
                error_code="EVOLUTION_EPISTASIS_BLOCKED",
                assessment=evolution_assessment,
            )
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": False,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "attempted_version": new_pack.version,
                "error_code": "EVOLUTION_EPISTASIS_BLOCKED",
                "error": str(
                    evolution_assessment.get("blocked_reason")
                    or "Evolutionary epistasis or worker-policing violation blocked update."
                ),
                "evolution_assessment": evolution_assessment,
                "canalization_recipes": list(evolution_assessment.get("canalization_recipes", [])),
            }
        evolution_warning: str | None = None
        if mut_class == "DELETERIOUS_SALTATION":
            if not saltation_override:
                _record_evolution_block(
                    config,
                    action="update",
                    candidate_id=name,
                    error_code="EVOLUTION_SALTATION_BLOCKED",
                    assessment=evolution_assessment,
                )
                return {
                    "ok": False,
                    "dry_run": False,
                    "mutated": False,
                    "rolled_back": False,
                    "action": "update",
                    "name": name,
                    "from_version": current_version,
                    "attempted_version": new_pack.version,
                    "error_code": "EVOLUTION_SALTATION_BLOCKED",
                    "error": str(
                        evolution_assessment.get("blocked_reason")
                        or "Deleterious saltation blocked update; pass force=True to override."
                    ),
                    "evolution_assessment": evolution_assessment,
                    "canalization_recipes": list(evolution_assessment.get("canalization_recipes", [])),
                }
            evolution_warning = (
                f"Saltation override forced for {name} "
                f"({current_version} -> {new_pack.version}, "
                f"shock_index={evolution_assessment.get('mutation', {}).get('shock_index')})."
            )

        prev_generation = get_current_generation(config.state_dir)
        lock_file = config.config_dir / "packs.lock"
        cfg_file = config.config_dir / "config.toml"
        prev_lock_bytes = lock_file.read_bytes() if lock_file.is_file() else None
        prev_cfg_bytes = cfg_file.read_bytes() if cfg_file.is_file() else None

        installed_root = _installed_packs_root(config)
        plugin_root = installed_root / name
        new_version_dir = plugin_root / new_pack.version
        current_link = plugin_root / "current"
        prev_current_target = os.readlink(current_link) if current_link.is_symlink() else None
        created_version_dir: Path | None = None

        if install_mode == "managed":
            existed_before = new_version_dir.exists()
            staging_ver_dir = plugin_root / f".staging-{new_pack.version}-{os.getpid()}"
            _copy_pack_tree(staged_dir, staging_ver_dir)
            if existed_before:
                shutil.rmtree(new_version_dir)
            os.replace(staging_ver_dir, new_version_dir)
            if not existed_before:
                created_version_dir = new_version_dir
            final_path = current_link
        else:
            final_path = staged_dir.resolve()

        record = {
            "name": new_pack.name,
            "version": new_pack.version,
            "tier": new_pack.tier,
            "protocol": new_pack.protocol,
            "path": str(final_path),
            "source_uri": resolved_uri,
            "install_mode": install_mode,
            "manifest_sha256": new_sha,
            "state": current_state if current_state in VALID_PACK_STATES else "active",
            "private_quarantined": new_pack.private_quarantined,
            "allow_public_release": new_pack.allow_public_release,
        }
        lock_doc = _read_packs_lock(config)
        _upsert_lock_record(lock_doc, record)

        plan = ExecutionPlan(
            operation="plugin-update",
            slug=config.identity.slug,
            display_name=config.identity.display_name,
            config_dir=config.config_dir,
            state_dir=config.state_dir,
            metadata={
                "plugin": name,
                "from_version": current_version,
                "to_version": new_pack.version,
            },
        )
        if install_mode == "managed":
            plan.add(
                PlanAction(
                    kind="symlink",
                    target=current_link,
                    link_target=new_pack.version,
                    description=f"Switch {name}/current -> {new_pack.version}",
                )
            )
        plan.add(
            PlanAction(
                kind="write_file",
                target=lock_file,
                content=_dump_toml(lock_doc),
                mode=0o644,
                description=f"Update {name} to {new_pack.version} in packs.lock",
            )
        )

        legacy_guards = [config.legacy_ai_path] if config.legacy_ai_path else []
        engine = TransactionEngine(
            state_dir=config.state_dir,
            config_dir=config.config_dir,
            slug=config.identity.slug,
            display_name=config.identity.display_name,
            legacy_guard_paths=legacy_guards,
        )
        tx = engine.execute(plan, dry_run=False, create_generation=True)
        if not tx.committed:
            if created_version_dir is not None and created_version_dir.exists():
                shutil.rmtree(created_version_dir, ignore_errors=True)
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": True,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "error": tx.error or "Transactional plugin update failed.",
            }

        try:
            fresh_config = load_config(config_dir=config.config_dir, profile=config.active_profile)
            updated_info = load_pack_manifest(
                final_path / "pack.toml",
                accepted_protocols=_accepted_protocols(fresh_config),
                source=install_mode,
            )
            lifecycle_res = _invoke_plugin_lifecycle_hook(fresh_config, updated_info, "on_update")
            fresh_registry = PackRegistry.discover(fresh_config)
            adapt_res = adapt_workspace(
                fresh_config,
                fresh_registry,
                apply_live_hosts=with_live_hosts,
                dry_run=False,
            )
            if isinstance(adapt_res, dict) and adapt_res.get("committed") is False:
                raise RuntimeError(str(adapt_res.get("error") or "adapt_workspace failed"))
        except Exception as exc:
            _restore_post_commit_rollback(
                config,
                prev_generation=prev_generation,
                prev_lock_bytes=prev_lock_bytes,
                prev_cfg_bytes=prev_cfg_bytes,
                current_link=current_link if install_mode == "managed" else None,
                prev_current_target=prev_current_target,
                created_version_dir=created_version_dir,
            )
            return {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": True,
                "action": "update",
                "name": name,
                "from_version": current_version,
                "attempted_version": new_pack.version,
                "error": f"Post-update hook/adapt failed (auto-rolled back to {current_version}): {exc}",
            }

        from tqr.observability.store import emit_runtime_audit, emit_runtime_log

        emit_runtime_log(
            config,
            f"Updated plugin {name} {current_version} -> {new_pack.version}",
            level="INFO",
            service="plugin-manager",
            component="update",
            event_code="PLUGIN_UPDATE",
            context={"plugin": name, "from_version": current_version, "to_version": new_pack.version},
        )
        emit_runtime_audit(
            config,
            actor="plugin-manager",
            action="plugin.update",
            target=name,
            category="plugin",
            outcome="ok",
            details={"from_version": current_version, "to_version": new_pack.version, "generation": tx.generation},
        )

        _record_evolution_lineage(
            config,
            assessment=evolution_assessment,
            ancestral_sha256=(ancestral_snap.genotype_sha256 if ancestral_snap is not None else None),
        )
        invalidate_hook_manifest_cache(config)

        upd_payload: dict[str, Any] = {
            "ok": True,
            "dry_run": False,
            "mutated": True,
            "rolled_back": False,
            "up_to_date": False,
            "action": "update",
            "name": name,
            "from_version": current_version,
            "to_version": new_pack.version,
            "plugin": record,
            "generation": tx.generation,
            "merkle_root": tx.merkle_root,
            "lifecycle": lifecycle_res,
            "evolution_assessment": evolution_assessment,
        }
        if evolution_warning:
            upd_payload["evolution_warning"] = evolution_warning
        return upd_payload


def update_plugin(
    config: TqrConfig,
    name: str | None = None,
    *,
    all_plugins: bool = False,
    with_live_hosts: bool = False,
    dry_run: bool = False,
    catalog_path: Path | str | None = None,
    force: bool = False,
    allow_saltation: bool = False,
    max_shock_index: float = 0.25,
) -> dict[str, Any]:
    """Update a named plugin or all locked/installed plugins with automatic rollback on failure."""
    if not name and not all_plugins:
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "action": "update",
            "error": "Provide a plugin name or set all_plugins=True.",
        }
    if name and not all_plugins:
        return _update_single_plugin(
            config,
            name,
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
            catalog_path=catalog_path,
            force=force,
            allow_saltation=allow_saltation,
            max_shock_index=max_shock_index,
        )

    lock_doc = _read_packs_lock(config)
    targets = [
        str(item["name"])
        for item in lock_doc.get("packs", [])
        if isinstance(item, dict) and item.get("name")
    ]
    results: list[dict[str, Any]] = []
    updated: list[str] = []
    up_to_date: list[str] = []
    failed: list[str] = []
    for target_name in sorted(set(targets)):
        res = _update_single_plugin(
            config,
            target_name,
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
            catalog_path=catalog_path,
            force=force,
            allow_saltation=allow_saltation,
            max_shock_index=max_shock_index,
        )
        results.append(res)
        if not res.get("ok"):
            failed.append(target_name)
        elif res.get("up_to_date"):
            up_to_date.append(target_name)
        else:
            updated.append(target_name)
    return {
        "ok": len(failed) == 0,
        "dry_run": dry_run,
        "mutated": (not dry_run) and len(updated) > 0,
        "action": "update",
        "all_plugins": True,
        "updated": updated,
        "up_to_date": up_to_date,
        "failed": failed,
        "results": results,
    }


def uninstall_plugin(
    config: TqrConfig,
    name: str,
    *,
    purge_state: bool = False,
    with_live_hosts: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Uninstall a plugin, removing managed files only and preserving state unless purge_state=True."""
    if not PACK_NAME_PATTERN.fullmatch(str(name or "").strip()):
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "action": "uninstall",
            "name": name,
            "error": f"Invalid plugin name: {name!r}",
        }

    lock_rec, pack_info = _find_installed_pack(config, name)
    installed_root = _installed_packs_root(config)
    managed_dir = installed_root / name
    state_target = config.state_dir / name

    if lock_rec is None and pack_info is None and not managed_dir.exists():
        return {
            "ok": False,
            "dry_run": dry_run,
            "mutated": False,
            "action": "uninstall",
            "name": name,
            "error": f"Plugin {name!r} is not installed.",
        }

    install_mode = str((lock_rec or {}).get("install_mode") or ("managed" if managed_dir.exists() else "linked"))
    tier = pack_info.tier if pack_info is not None else str((lock_rec or {}).get("tier", "public"))
    will_remove_managed = install_mode == "managed" and managed_dir.exists()
    will_purge_state = bool(purge_state and state_target.exists())

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "mutated": False,
            "action": "uninstall",
            "name": name,
            "install_mode": install_mode,
            "would_remove_managed_dir": will_remove_managed,
            "would_purge_state": will_purge_state,
            "state_dir": str(state_target),
        }

    lifecycle_res: dict[str, Any] = {"invoked": False, "hook": "on_uninstall"}
    if pack_info is not None:
        with contextlib.suppress(Exception):
            lifecycle_res = _invoke_plugin_lifecycle_hook(config, pack_info, "on_uninstall")

    lock_file = config.config_dir / "packs.lock"
    lock_doc = _read_packs_lock(config)
    lock_doc["packs"] = [
        item
        for item in lock_doc.get("packs", [])
        if isinstance(item, dict) and item.get("name") != name
    ]
    lock_doc["generated_at"] = _utc_now_z()

    plan = ExecutionPlan(
        operation="plugin-uninstall",
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        config_dir=config.config_dir,
        state_dir=config.state_dir,
        metadata={"plugin": name, "purge_state": purge_state},
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=lock_file,
            content=_dump_toml(lock_doc),
            mode=0o644,
            description=f"Remove plugin {name} from packs.lock",
        )
    )
    update_cfg = tier == "battery"
    if update_cfg:
        bat_update = _update_battery_config_doc(config, name, enable=False)
        if bat_update is not None:
            target_cfg, cfg_content = bat_update
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=target_cfg,
                    content=cfg_content,
                    mode=0o644,
                    description=f"Remove battery {name} from config.toml enabled list",
                )
            )

    legacy_guards = [config.legacy_ai_path] if config.legacy_ai_path else []
    engine = TransactionEngine(
        state_dir=config.state_dir,
        config_dir=config.config_dir,
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        legacy_guard_paths=legacy_guards,
    )
    doctor_cb = (
        (lambda: validate_config_dir(config.config_dir))
        if update_cfg and (config.config_dir / "identity.toml").is_file()
        else None
    )
    tx = engine.execute(plan, dry_run=False, create_generation=True, doctor_check=doctor_cb)
    if not tx.committed:
        return {
            "ok": False,
            "dry_run": False,
            "mutated": False,
            "rolled_back": True,
            "action": "uninstall",
            "name": name,
            "error": tx.error or "Failed to update packs.lock during uninstall.",
        }

    # Strictly delete ONLY managed installed-packs/<name> directory (NEVER linked workspace dirs).
    removed_managed = False
    if will_remove_managed:
        resolved_installed = installed_root.resolve()
        resolved_managed = managed_dir.resolve()
        if resolved_managed != resolved_installed and resolved_managed.is_relative_to(resolved_installed):
            shutil.rmtree(managed_dir, ignore_errors=True)
            removed_managed = True

    state_purged = False
    if will_purge_state:
        resolved_state_root = config.state_dir.resolve()
        resolved_target = state_target.resolve()
        if resolved_target != resolved_state_root and resolved_target.is_relative_to(resolved_state_root):
            if state_target.is_dir():
                shutil.rmtree(state_target, ignore_errors=True)
            else:
                state_target.unlink(missing_ok=True)
            state_purged = True

    with contextlib.suppress(Exception):
        fresh_config = load_config(config_dir=config.config_dir, profile=config.active_profile)
        fresh_registry = PackRegistry.discover(fresh_config)
        adapt_workspace(
            fresh_config,
            fresh_registry,
            apply_live_hosts=with_live_hosts,
            dry_run=False,
        )

    from tqr.observability.store import emit_runtime_audit, emit_runtime_log

    emit_runtime_log(
        config,
        f"Uninstalled plugin {name} (purge_state={state_purged})",
        level="INFO",
        service="plugin-manager",
        component="uninstall",
        event_code="PLUGIN_UNINSTALL",
        context={"plugin": name, "purge_state": state_purged, "generation": tx.generation},
    )
    emit_runtime_audit(
        config,
        actor="plugin-manager",
        action="plugin.uninstall",
        target=name,
        category="plugin",
        outcome="ok",
        details={"install_mode": install_mode, "purge_state": state_purged, "generation": tx.generation},
    )
    invalidate_hook_manifest_cache(config)

    return {
        "ok": True,
        "dry_run": False,
        "mutated": True,
        "action": "uninstall",
        "name": name,
        "install_mode": install_mode,
        "removed_managed_dir": removed_managed,
        "state_purged": state_purged,
        "state_preserved": not state_purged,
        "generation": tx.generation,
        "merkle_root": tx.merkle_root,
        "lifecycle": lifecycle_res,
    }
