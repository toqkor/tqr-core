"""Read-only inbound agy introspection & capability-guarded outbound sync bridge.

SECURITY INVARIANT:
- Strictly read-only on host agy brain/config paths during introspection.
- NEVER opens, stats, reads, or exposes `antigravity-oauth-token`, `*.env`,
  `*.key`, `*.pem`, or any file whose name contains `oauth`, `token`, or `secret`.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tqr import __version__
from tqr.config import TqrConfig
from tqr.installer.planner import (
    AGY_MAX_MCP_TOOL_NAME_CHARS,
    adapt_workspace,
    estimate_agy_budgets,
)
from tqr.kernel import get_kernel
from tqr.sdk.registry import PackRegistry

_FORBIDDEN_NAME_MARKERS: tuple[str, ...] = (
    "oauth",
    "token",
    "secret",
    "credential",
    "passwd",
    "password",
    "private_key",
)
_FORBIDDEN_SUFFIXES: frozenset[str] = frozenset({".env", ".key", ".pem", ".p12"})


def _is_protected_host_file(path: Path) -> bool:
    name_low = path.name.lower()
    if any(marker in name_low for marker in _FORBIDDEN_NAME_MARKERS):
        return True
    return path.suffix.lower() in _FORBIDDEN_SUFFIXES


def _default_agy_root(config: TqrConfig, agy_root: Path | None = None) -> Path:
    if agy_root is not None:
        return Path(agy_root).expanduser()
    home = (
        config.config_dir.parent.parent
        if config.config_dir.parent.name == ".config"
        else Path.home()
    )
    return home / ".gemini" / "antigravity-cli"


def _resolve_active_plugin_dir(config: TqrConfig, agy_root: Path | None = None) -> Path:
    slug = config.identity.slug
    staged = config.data_dir / "host-adapters" / "agy-plugin" / slug
    if staged.is_dir():
        return staged
    if agy_root is not None:
        live = Path(agy_root).expanduser().parent / "config" / "plugins" / slug
        if live.is_dir():
            return live
    return staged


def introspect_agy_status(
    config: TqrConfig,
    registry: PackRegistry,
    *,
    agy_root: Path | None = None,
) -> dict[str, Any]:
    """Return read-only status of the bidirectional agy <-> tqr integration."""
    slug = config.identity.slug
    plugin_dir = _resolve_active_plugin_dir(config, agy_root=agy_root)
    manifest_path = plugin_dir / "plugin.json"
    hooks_path = plugin_dir / "hooks.json"
    mcp_path = plugin_dir / "mcp_config.json"

    plugin_meta: dict[str, Any] = {}
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                plugin_meta = loaded
        except (OSError, json.JSONDecodeError):
            plugin_meta = {}

    hooks_chars = 0
    if hooks_path.is_file():
        try:
            hooks_chars = len(hooks_path.read_text(encoding="utf-8"))
        except OSError:
            hooks_chars = 0

    agy_bin = shutil.which("agy")
    resolved_agy_root = _default_agy_root(config, agy_root=agy_root)
    brain_dir = resolved_agy_root / "brain"
    sessions_count = (
        sum(1 for entry in brain_dir.iterdir() if entry.is_dir() and not entry.name.startswith("."))
        if brain_dir.is_dir()
        else 0
    )

    return {
        "ok": True,
        "version": __version__,
        "slug": slug,
        "active_profile": config.active_profile,
        "agy_cli_available": agy_bin is not None,
        "agy_cli_path": agy_bin,
        "plugin_dir": str(plugin_dir),
        "plugin_staged": plugin_dir.is_dir(),
        "plugin_manifest": plugin_meta,
        "hooks_present": hooks_path.is_file(),
        "hooks_chars": hooks_chars,
        "hooks_within_ceiling": hooks_chars <= config.max_hook_chars,
        "mcp_config_present": mcp_path.is_file(),
        "packs_loaded": len(registry.list_packs()),
        "brain_sessions_count": sessions_count,
        "oauth_token_untouched": True,
    }


def _extract_markdown_title(path: Path) -> str:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")[:2048]
    except OSError:
        return path.stem
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            title = stripped.lstrip("#").strip()
            if title:
                return title[:120]
    return path.stem


def introspect_agy_sessions(
    config: TqrConfig,
    *,
    agy_root: Path | None = None,
    limit: int = 40,
) -> dict[str, Any]:
    """Read-only summary of agy brain sessions (titles, sizes, artifacts, swarm plans).

    Strictly skips any credential/OAuth/token files and never reads raw transcripts.
    """
    resolved_root = _default_agy_root(config, agy_root=agy_root)
    brain_dir = resolved_root / "brain"
    bounded_limit = max(1, min(int(limit), 200))

    if not brain_dir.is_dir():
        return {
            "brain_dir": str(brain_dir),
            "present": False,
            "total": 0,
            "sessions": [],
            "oauth_token_untouched": True,
        }

    session_dirs: list[tuple[float, Path]] = []
    for entry in brain_dir.iterdir():
        if not entry.is_dir() or entry.is_symlink() or entry.name.startswith("."):
            continue
        if _is_protected_host_file(entry):
            continue
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            mtime = 0.0
        session_dirs.append((mtime, entry))

    session_dirs.sort(key=lambda pair: (-pair[0], pair[1].name))

    sessions: list[dict[str, Any]] = []
    for mtime, sdir in session_dirs[:bounded_limit]:
        artifacts: list[dict[str, Any]] = []
        total_bytes = 0
        title = sdir.name
        has_swarm_plan = False

        try:
            children = sorted(sdir.iterdir(), key=lambda p: p.name)
        except OSError:
            children = []

        for child in children:
            if child.name.startswith(".") or child.is_symlink():
                continue
            if _is_protected_host_file(child):
                continue
            if child.is_file():
                try:
                    size = child.stat().st_size
                except OSError:
                    size = 0
                total_bytes += size
                if child.suffix.lower() == ".md":
                    art_title = _extract_markdown_title(child)
                    if title == sdir.name:
                        title = art_title
                    low_name = child.name.lower()
                    if any(k in low_name for k in ("plan", "task", "swarm", "walkthrough")):
                        has_swarm_plan = True
                    artifacts.append(
                        {
                            "name": child.name,
                            "title": art_title,
                            "bytes": size,
                        }
                    )

        sessions.append(
            {
                "conversation_id": sdir.name,
                "title": title,
                "updated_at": datetime.fromtimestamp(mtime, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                if mtime > 0
                else None,
                "total_bytes": total_bytes,
                "artifacts_count": len(artifacts),
                "has_plan_summary": has_swarm_plan,
                "artifacts": artifacts[:20],
            }
        )

    return {
        "brain_dir": str(brain_dir),
        "present": True,
        "total": len(session_dirs),
        "returned": len(sessions),
        "sessions": sessions,
        "oauth_token_untouched": True,
    }


def introspect_agy_budgets(
    config: TqrConfig,
    registry: PackRegistry,
    *,
    mcp_tool_names: Iterable[str] = (),
    agy_root: Path | None = None,
) -> dict[str, Any]:
    """Return live 20k rules + 20k customization index token meter and tool-name compliance."""
    plugin_dir = _resolve_active_plugin_dir(config, agy_root=agy_root)
    budgets = estimate_agy_budgets(plugin_dir, mcp_tool_names=mcp_tool_names)
    overflow_path = config.data_dir / "skills_overflow_catalog.json"
    overflow_count = 0
    if overflow_path.is_file():
        try:
            raw_ov = json.loads(overflow_path.read_text(encoding="utf-8"))
            if isinstance(raw_ov, dict):
                overflow_count = int(raw_ov.get("overflow_count", 0))
        except (OSError, json.JSONDecodeError, ValueError):
            overflow_count = 0

    budgets["active_profile"] = config.active_profile
    budgets["packs_loaded"] = len(registry.list_packs())
    budgets["overflow_catalog_count"] = overflow_count
    budgets["mcp_tool_name_limit"] = AGY_MAX_MCP_TOOL_NAME_CHARS
    return budgets


def introspect_agy_hooks_telemetry(
    config: TqrConfig,
    *,
    limit: int = 100,
    window_secs: float = 300.0,
) -> dict[str, Any]:
    """Read hook telemetry JSONL and compute Rust/Python dual-kernel Pulse rollup metrics."""
    tel_path = config.state_dir / "hooks" / "telemetry.jsonl"
    bounded_limit = max(1, min(int(limit), 500))
    records: list[dict[str, Any]] = []
    if tel_path.is_file():
        try:
            lines = tel_path.read_text(encoding="utf-8", errors="replace").splitlines()
            for raw_line in lines[-bounded_limit:]:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        records.append(parsed)
                except json.JSONDecodeError:
                    continue
        except OSError:
            records = []

    latencies = [float(r.get("elapsed_ms", 0.0) or 0.0) for r in records]
    error_flags = [1 if bool(r.get("blocked", False)) else 0 for r in records]
    kernel = get_kernel()
    total, rps, p50, p95, p99, blocked_count = kernel.pulse_rollup(
        latencies, error_flags, window_secs=max(1.0, float(window_secs))
    )

    by_event: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    for rec in records:
        ev = str(rec.get("event") or "unknown")
        by_event[ev] = by_event.get(ev, 0) + 1
        tool = str(rec.get("tool") or "").strip()
        if tool:
            by_tool[tool] = by_tool.get(tool, 0) + 1

    return {
        "telemetry_path": str(tel_path),
        "kernel_backend": kernel.backend_name,
        "total_events": total,
        "blocked_count": blocked_count,
        "rps": round(rps, 4),
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "p99_ms": round(p99, 3),
        "by_event": dict(sorted(by_event.items())),
        "by_tool": dict(sorted(by_tool.items())),
        "recent": records[-20:],
    }


def run_agy_sync(
    config: TqrConfig,
    registry: PackRegistry,
    *,
    dry_run: bool = True,
    apply_live_hosts: bool = False,
) -> dict[str, Any]:
    """Execute outbound `tqr -> agy` projection (dry-run by default)."""
    res = adapt_workspace(
        config,
        registry,
        hosts=("antigravity",),
        apply_live_hosts=apply_live_hosts,
        dry_run=dry_run,
    )
    return {
        "ok": True,
        "direction": "tqr->agy",
        "dry_run": dry_run,
        "apply_live_hosts": apply_live_hosts,
        "mutated": bool(res.get("mutated", False)),
        "counts": dict(res.get("counts", {})),
        "agy_plugin_dir": res.get("agy_plugin_dir"),
        "agy_staged_plugin_dir": res.get("agy_staged_plugin_dir"),
        "hooks_chars": res.get("hooks_chars"),
    }


__all__ = [
    "introspect_agy_budgets",
    "introspect_agy_hooks_telemetry",
    "introspect_agy_sessions",
    "introspect_agy_status",
    "run_agy_sync",
]
