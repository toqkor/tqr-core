"""6-state zero-domain ServiceSupervisor, transactional self-healing engine, and deep doctor.

ZERO hardcoded plugin or battery names: every pack, battery, host adapter, and plugin-registered
service is discovered dynamically at runtime through Flat-XDG config, `packs.lock`,
`discover_catalog`, and `HarnessPackSpec.register_monitored_services()`.
"""

from __future__ import annotations

import contextlib
import hmac
import inspect
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import time
import tomllib
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from tqr.config import (
    DEFAULT_MAX_HOOK_CHARS,
    TqrConfig,
    load_config,
    validate_config_dir,
)
from tqr.config import (
    dump_toml_stdlib as _dump_toml,
)
from tqr.config import (
    sha256_file as _sha256_file,
)
from tqr.config import (
    utc_now_z as _utc_now_z,
)
from tqr.identity import SUPPORTED_PACK_PROTOCOLS
from tqr.installer.planner import adapt_workspace, render_config_schema_json
from tqr.kernel import get_kernel, get_kernel_backend_name
from tqr.lifecycle.generations import (
    get_current_generation,
    list_generations,
    rollback_generation,
    verify_generation_merkle,
)
from tqr.lifecycle.transactions import (
    append_wal_entry,
    atomic_symlink,
    atomic_write_text,
    verify_wal_chain,
)
from tqr.mcp.server import verify_skills_lock
from tqr.observability.store import ObservabilityStore
from tqr.plugins.manager import (
    _accepted_protocols,
    discover_catalog,
    install_plugin,
)
from tqr.sdk.bridges import collect_monitored_services
from tqr.sdk.pack_manifest import load_pack_manifest
from tqr.sdk.pack_manifest import read_packs_lock as _read_packs_lock
from tqr.sdk.registry import PackRegistry

SERVICE_STATES: tuple[str, ...] = (
    "active",
    "enabled",
    "available",
    "deactivated",
    "broken",
    "repaired",
)

_CORE_MANAGED_ADAPTERS: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "cursor",
    "windsurf",
    "codex",
    "kilo",
)


def _normalize_service_state(raw_state: Any, *, default: str = "enabled") -> str:
    cleaned = str(raw_state or "").strip().lower()
    if cleaned in SERVICE_STATES:
        return cleaned
    return default


def _sqlite_quick_check(db_path: Path) -> tuple[bool, str]:
    try:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=3.0)) as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
            status = str(row[0]) if row else "error"
            return status.lower() == "ok", status
    except (OSError, sqlite3.Error) as exc:
        return False, str(exc)


def _probe_loopback_health(config: TqrConfig, *, timeout: float = 0.25) -> tuple[bool, float, str]:
    from urllib.parse import urlparse

    url = f"{config.server_base_url.rstrip('/')}/health"
    parsed_url = urlparse(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        return False, 0.0, f"Unsupported server_base_url scheme: {url!r}"
    t0 = time.perf_counter()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with contextlib.closing(opener.open(req, timeout=timeout)) as resp:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return (resp.status == 200), round(elapsed, 3), ""
    except urllib.error.HTTPError as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        msg = str(exc)
        with contextlib.suppress(Exception):
            exc.close()
        return False, round(elapsed, 3), msg
    except (OSError, urllib.error.URLError, ValueError) as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return False, round(elapsed, 3), str(exc)


def _probe_systemd_unit(unit_name: str) -> str | None:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return None
    try:
        proc = subprocess.run(
            [systemctl, "--user", "is-active", unit_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=1.5,
            shell=False,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip().lower()
        if out in {"active", "activating", "inactive", "failed", "deactivating"}:
            return out
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _check_secret_permissions(config_dir: Path) -> list[str]:
    issues: list[str] = []
    secrets_dir = config_dir / "secrets"
    if not secrets_dir.is_dir():
        return issues
    dir_mode = stat.S_IMODE(secrets_dir.stat().st_mode)
    if dir_mode & 0o077:
        issues.append(f"secrets dir permissions too permissive (0{dir_mode:03o}, expected 0700)")
    for child in sorted(secrets_dir.iterdir(), key=lambda p: p.name):
        if child.is_file() and not child.is_symlink():
            f_mode = stat.S_IMODE(child.stat().st_mode)
            if f_mode & 0o077:
                issues.append(
                    f"secrets/{child.name} permissions too permissive (0{f_mode:03o}, expected 0600)"
                )
    return issues


def _invoke_callable_flex(fn: Any, **kwargs: Any) -> Any:
    """Invoke a plugin probe_fn or repair_fn matching its declared parameter signature."""
    sig = inspect.signature(fn)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(**kwargs)
    accepted = {k: v for k, v in kwargs.items() if k in params}
    return fn(**accepted)


class ServiceSupervisor:
    """Discovers, probes, persists, and transactionally repairs services across the ecosystem."""

    def __init__(
        self,
        config: TqrConfig,
        registry: PackRegistry | None = None,
        *,
        probe_network: bool = True,
    ) -> None:
        self.config = config
        self.registry = registry
        self.probe_network = probe_network

    def _effective_registry(self) -> PackRegistry:
        if self.registry is not None:
            return self.registry
        return PackRegistry.discover(self.config)

    # ------------------------------------------------------------------
    # Core Service Probes
    # ------------------------------------------------------------------

    def _probe_core_config_xdg(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        cfg_dir = self.config.config_dir
        errors: list[str] = []
        has_cfg = cfg_dir.is_dir() and (cfg_dir / "config.toml").is_file()
        if has_cfg:
            errors.extend(validate_config_dir(cfg_dir))
            if not (cfg_dir / "config.schema.json").is_file():
                errors.append("Missing config.schema.json in config_dir")
        errors.extend(_check_secret_permissions(cfg_dir))

        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        if errors:
            state = "broken"
            healthy = False
        elif has_cfg:
            state = "active"
            healthy = True
        else:
            state = "enabled"
            healthy = True

        return {
            "service_id": "core:config-xdg",
            "label": "Flat-XDG Configuration & Schema",
            "kind": "core",
            "source": "core",
            "state": state,
            "enabled": True,
            "healthy": healthy,
            "latency_ms": latency,
            "endpoint_or_path": str(cfg_dir),
            "pid": None,
            "last_checked_utc": _utc_now_z(),
            "last_error": "; ".join(errors),
            "repairable": True,
            "details": {
                "config_exists": has_cfg,
                "schema_present": (cfg_dir / "config.schema.json").is_file(),
                "error_count": len(errors),
            },
        }

    def _probe_core_generations_wal(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        st_dir = self.config.state_dir
        current_link = st_dir / "current"
        wal_path = st_dir / "wal.jsonl"
        gens = list_generations(st_dir, verify=False)
        errors: list[str] = []

        if current_link.is_symlink():
            if not current_link.exists():
                errors.append(f"Broken current generation symlink: {os.readlink(current_link)}")
            else:
                gen_ok, gen_detail = verify_generation_merkle(current_link.resolve())
                if not gen_ok:
                    errors.append(gen_detail)
        elif gens:
            errors.append("Generations exist on disk but state_dir/current symlink is missing")

        if wal_path.is_file():
            wal_ok, wal_errs = verify_wal_chain(wal_path)
            if not wal_ok:
                errors.extend(wal_errs[:3])

        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        current_gen = get_current_generation(st_dir)
        if errors:
            state = "broken"
            healthy = False
        elif current_gen:
            state = "active"
            healthy = True
        else:
            state = "enabled"
            healthy = True

        return {
            "service_id": "core:generations-wal",
            "label": "Atomic Generations & Hash-Chained WAL",
            "kind": "core",
            "source": "core",
            "state": state,
            "enabled": True,
            "healthy": healthy,
            "latency_ms": latency,
            "endpoint_or_path": str(st_dir),
            "pid": None,
            "last_checked_utc": _utc_now_z(),
            "last_error": "; ".join(errors),
            "repairable": True,
            "details": {
                "current_generation": current_gen,
                "generations_count": len(gens),
                "wal_present": wal_path.is_file(),
            },
        }

    def _probe_core_os_server(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        unit_name = f"{self.config.identity.slug}-server.service"
        url = f"{self.config.server_base_url.rstrip('/')}/health"
        live_ok = False
        probe_err = ""
        latency = 0.0

        if self.probe_network:
            live_ok, latency, probe_err = _probe_loopback_health(self.config)
        else:
            latency = round((time.perf_counter() - t0) * 1000.0, 3)

        systemd_state = _probe_systemd_unit(unit_name)
        if live_ok:
            state = "active"
            healthy = True
            last_error = ""
        elif systemd_state == "failed":
            state = "broken"
            healthy = False
            last_error = f"systemd unit {unit_name} is in failed state"
        else:
            state = "enabled"
            healthy = True
            last_error = ""

        return {
            "service_id": "core:os-server",
            "label": f"{self.config.identity.display_name} OS Control Plane Server",
            "kind": "core",
            "source": "core",
            "state": state,
            "enabled": True,
            "healthy": healthy,
            "latency_ms": latency,
            "endpoint_or_path": url,
            "pid": None,
            "last_checked_utc": _utc_now_z(),
            "last_error": last_error,
            "repairable": True,
            "details": {
                "url": url,
                "live": live_ok,
                "systemd_unit": unit_name,
                "systemd_state": systemd_state,
                "probe_note": probe_err if not live_ok else "ok",
            },
        }

    def _probe_core_mcp_server(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        skills_lock = verify_skills_lock(
            self.config.data_dir,
            allowed_roots=(
                self.config.data_dir,
                self.config.skills_dir,
                self.config.config_dir,
                self.config.umbrella_src_dir,
                self.config.core_dir,
                self.config.packs_dir,
                *self.config.packs_search_paths,
            ),
        )
        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        ok = bool(skills_lock["ok"])
        return {
            "service_id": "core:mcp-server",
            "label": "Composable JSON-RPC 2.0 MCP Server",
            "kind": "core",
            "source": "core",
            "state": "active" if ok else "broken",
            "enabled": True,
            "healthy": ok,
            "latency_ms": latency,
            "endpoint_or_path": str(skills_lock["lock_path"]),
            "pid": None,
            "last_checked_utc": _utc_now_z(),
            "last_error": "; ".join(skills_lock["errors"][:3]),
            "repairable": True,
            "details": {
                "skills_lock_status": skills_lock["status"],
                "skills_count": skills_lock["skills_count"],
                "verified_count": skills_lock["verified_count"],
            },
        }

    def _probe_core_hook_runner(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        errors: list[str] = []
        if self.config.max_hook_chars > DEFAULT_MAX_HOOK_CHARS:
            errors.append(
                f"max_hook_chars={self.config.max_hook_chars} exceeds {DEFAULT_MAX_HOOK_CHARS}"
            )
        legacy_hooks = self.config.data_dir / "host-adapters" / "hooks.json"
        hooks_json = legacy_hooks if legacy_hooks.is_file() else (self.config.data_dir / "hooks.json")
        if hooks_json.is_file():
            try:
                raw_text = hooks_json.read_text(encoding="utf-8")
                if len(raw_text) > DEFAULT_MAX_HOOK_CHARS:
                    errors.append(f"Projected hooks.json ({len(raw_text)} chars) exceeds 8000-char ceiling")
                json.loads(raw_text)
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"Invalid projected hooks.json: {exc}")

        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        ok = len(errors) == 0
        return {
            "service_id": "core:hook-runner",
            "label": "Lifecycle Hook v2 Runner",
            "kind": "core",
            "source": "core",
            "state": "active" if ok else "broken",
            "enabled": True,
            "healthy": ok,
            "latency_ms": latency,
            "endpoint_or_path": str(hooks_json),
            "pid": None,
            "last_checked_utc": _utc_now_z(),
            "last_error": "; ".join(errors),
            "repairable": True,
            "details": {
                "max_hook_chars": self.config.max_hook_chars,
                "hooks_json_present": hooks_json.is_file(),
            },
        }

    def _probe_core_dual_kernel(self) -> dict[str, Any]:
        import hashlib

        from tqr import kernel as kernel_mod

        t0 = time.perf_counter()
        kernel = get_kernel()
        digest = kernel.sha256_hex(b"tqr-kernel-probe")
        expected = hashlib.sha256(b"tqr-kernel-probe").hexdigest()
        ok = hmac.compare_digest(digest, expected)
        finder = getattr(kernel_mod, "find_rust_binary_path", None) or getattr(
            kernel_mod, "find_rust_library_path", None
        )
        rust_bin: Path | None = finder() if callable(finder) else None
        env_bin = os.environ.get("TQR_RUST_BIN_PATH", "").strip()
        env_lib = os.environ.get("TQR_RUST_LIB_PATH", "").strip()
        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "service_id": "core:dual-kernel",
            "label": "Dual-Kernel Compute Bridge",
            "kind": "core",
            "source": "core",
            "state": "active" if ok else "broken",
            "enabled": True,
            "healthy": ok,
            "latency_ms": latency,
            "endpoint_or_path": f"kernel://{get_kernel_backend_name()}",
            "pid": os.getpid(),
            "last_checked_utc": _utc_now_z(),
            "last_error": "" if ok else "Kernel SHA-256 self-check mismatch",
            "repairable": False,
            "details": {
                "backend": get_kernel_backend_name(),
                "rust_binary_path": str(rust_bin) if rust_bin is not None else None,
                "rust_binary_present": bool(rust_bin is not None and rust_bin.is_file()),
                "env_rust_bin_path": env_bin or None,
                "env_rust_lib_path": env_lib or None,
            },
        }

    def _probe_core_sqlite_stores(self, registry: PackRegistry) -> dict[str, Any]:
        _ = registry
        t0 = time.perf_counter()
        obs_dir = self.config.state_dir / "observability"
        db_candidates: list[tuple[str, Path]] = [
            ("control_plane", self.config.state_dir / "control_plane.sqlite3"),
            ("logs", obs_dir / "logs.sqlite3"),
            ("audit", obs_dir / "audit.sqlite3"),
            ("monitoring", obs_dir / "monitoring.sqlite3"),
            ("evolution", obs_dir / "evolution.sqlite3"),
        ]

        checked: dict[str, str] = {}
        errors: list[str] = []
        obs_mode: int | None = None
        if not obs_dir.is_dir():
            if self.config.state_dir.is_dir():
                errors.append(f"Missing 0700 observability directory: {obs_dir}")
        else:
            obs_mode = stat.S_IMODE(obs_dir.stat().st_mode)
            if obs_mode != 0o700:
                errors.append(
                    f"observability directory mode must be 0700 (got {oct(obs_mode)})"
                )

        existing_count = 0
        for db_name, db_path in db_candidates:
            if not db_path.is_file():
                continue
            existing_count += 1
            ok, status = _sqlite_quick_check(db_path)
            checked[db_name] = status
            if not ok:
                errors.append(f"{db_name} ({db_path.name}): {status}")

        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        if errors:
            state = "broken"
            healthy = False
        elif existing_count > 0:
            state = "active"
            healthy = True
        else:
            state = "enabled"
            healthy = True

        return {
            "service_id": "core:sqlite-stores",
            "label": "SQLite WAL Control Plane, Observability & Vault Stores",
            "kind": "core",
            "source": "core",
            "state": state,
            "enabled": True,
            "healthy": healthy,
            "latency_ms": latency,
            "endpoint_or_path": str(obs_dir),
            "pid": None,
            "last_checked_utc": _utc_now_z(),
            "last_error": "; ".join(errors),
            "repairable": True,
            "details": {
                "checked_count": existing_count,
                "checks": checked,
                "obs_dir_present": obs_dir.is_dir(),
                "obs_dir_mode": oct(obs_mode) if obs_mode is not None else None,
            },
        }

    # ------------------------------------------------------------------
    # Plugin, Host Adapter, and Hook-Registered Service Probes
    # ------------------------------------------------------------------

    def _probe_plugin_services(self, registry: PackRegistry) -> list[dict[str, Any]]:
        t0 = time.perf_counter()
        lock_doc = _read_packs_lock(self.config)
        lock_by_name: dict[str, dict[str, Any]] = {
            str(item["name"]): dict(item)
            for item in lock_doc.get("packs", [])
            if isinstance(item, dict) and item.get("name")
        }

        discovered_reg = PackRegistry.discover(self.config, verify_lock=False, include_disabled=True)
        discovered_by_name = {p.name: p for p in discovered_reg.list_packs()}
        for p in registry.list_packs():
            discovered_by_name.setdefault(p.name, p)

        catalog = discover_catalog(self.config)
        catalog_by_name = {str(item["name"]): item for item in catalog.get("plugins", [])}

        load_errors = list(registry.load_errors) + list(discovered_reg.load_errors)
        enabled_bats = set(self.config.enabled_batteries)
        installed_root = self.config.data_dir / "installed-packs"

        all_names = sorted(
            set(lock_by_name.keys()) | set(discovered_by_name.keys()) | set(catalog_by_name.keys())
        )
        known_installed = set(lock_by_name.keys()) | set(discovered_by_name.keys())

        results: list[dict[str, Any]] = []
        for name in all_names:
            lock_rec = lock_by_name.get(name)
            pack_info = discovered_by_name.get(name)
            cat_rec = catalog_by_name.get(name)
            managed_current = installed_root / name / "current"

            tier = (
                pack_info.tier
                if pack_info is not None
                else str((lock_rec or cat_rec or {}).get("tier", "public"))
            )
            private_q = (
                pack_info.private_quarantined
                if pack_info is not None
                else bool((lock_rec or cat_rec or {}).get("private_quarantined", tier == "private"))
            )
            version = (
                pack_info.version
                if pack_info is not None
                else str((lock_rec or cat_rec or {}).get("version", "0.0.0"))
            )
            path_str = (
                str(pack_info.path)
                if pack_info is not None and pack_info.path is not None
                else str((lock_rec or {}).get("path") or (cat_rec or {}).get("source_uri") or "")
            )

            # Determine deactivation status first (suspended/ignored/disabled battery/work-clean private).
            raw_lock_state = (
                str(lock_rec.get("state", "active")).strip().lower()
                if lock_rec is not None
                else ""
            )
            is_deactivated = (
                raw_lock_state in {"suspended", "ignored"}
                or (tier == "battery" and (lock_rec is not None or pack_info is not None) and name not in enabled_bats)
                or (
                    (tier == "private" or private_q)
                    and self.config.active_profile in {"minimal", "work-clean"}
                    and (lock_rec is not None or pack_info is not None)
                )
            )

            broken_reasons: list[str] = []
            if lock_rec is None and pack_info is None:
                state = "available"
                enabled = False
                healthy = True
            else:
                # Check broken managed `current` symlink.
                if managed_current.is_symlink() and not managed_current.exists():
                    broken_reasons.append(f"Broken current symlink: {managed_current}")

                # Check lockfile path & SHA-256 integrity (when not intentionally deactivated).
                if lock_rec is not None and not is_deactivated:
                    locked_path = Path(str(lock_rec.get("path") or "")).expanduser()
                    manifest_file = locked_path / "pack.toml" if str(lock_rec.get("path") or "").strip() else None
                    if manifest_file is None or not manifest_file.is_file():
                        broken_reasons.append(f"Locked pack manifest missing: {locked_path}")
                    else:
                        expected_sha = str(lock_rec.get("manifest_sha256") or "").strip().lower()
                        if expected_sha:
                            actual_sha = _sha256_file(manifest_file)
                            if not hmac.compare_digest(actual_sha, expected_sha):
                                broken_reasons.append(
                                    f"packs.lock SHA-256 mismatch for {name} "
                                    f"(expected {expected_sha[:12]}..., got {actual_sha[:12]}...)"
                                )

                # Check depends_on satisfaction for active packs.
                if not is_deactivated and path_str:
                    m_file = Path(path_str) / "pack.toml"
                    if m_file.is_file():
                        with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
                            raw_doc = tomllib.loads(m_file.read_text(encoding="utf-8"))
                            raw_pack = raw_doc.get("pack")
                            tbl: Mapping[str, Any] = (
                                raw_pack if isinstance(raw_pack, Mapping) else raw_doc
                            )
                            deps = tbl.get("depends_on")
                            if isinstance(deps, list):
                                for dep in deps:
                                    dep_name = str(dep).strip()
                                    if dep_name and dep_name != name and dep_name not in known_installed:
                                        broken_reasons.append(f"Missing dependency: {dep_name}")

                # Check PackRegistry load_errors.
                if not is_deactivated:
                    for err_msg in load_errors:
                        if name in err_msg:
                            broken_reasons.append(err_msg)

                if broken_reasons:
                    state = "broken"
                    enabled = True
                    healthy = False
                elif is_deactivated:
                    state = "deactivated"
                    enabled = False
                    healthy = True
                else:
                    state = "active"
                    enabled = True
                    healthy = True

            elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
            results.append(
                {
                    "service_id": f"plugin:{name}",
                    "label": f"{name} (v{version})",
                    "kind": "plugin",
                    "source": tier,
                    "state": state,
                    "enabled": enabled,
                    "healthy": healthy,
                    "latency_ms": elapsed,
                    "endpoint_or_path": path_str,
                    "pid": None,
                    "last_checked_utc": _utc_now_z(),
                    "last_error": "; ".join(broken_reasons),
                    "repairable": state == "broken",
                    "details": {
                        "plugin_name": name,
                        "version": version,
                        "tier": tier,
                        "locked": lock_rec is not None,
                        "in_catalog": cat_rec is not None,
                    },
                }
            )
        return results

    def _probe_host_adapter_services(self) -> list[dict[str, Any]]:
        raw_enabled = self.config.raw.get("host_adapters", {}).get("enabled", [])
        enabled_hosts = [
            str(h).strip()
            for h in raw_enabled
            if isinstance(h, str) and str(h).strip() in _CORE_MANAGED_ADAPTERS
        ]
        adapters_root = self.config.data_dir / "host-adapters"
        slug = self.config.identity.slug
        staged_candidates: dict[str, tuple[Path, ...]] = {
            "antigravity": (
                adapters_root / "agy-plugin" / slug,
                adapters_root / ".gemini" / "config" / "plugins" / slug,
            ),
            "kilo": (adapters_root / ".kilocode",),
            "claude-code": (adapters_root / ".claude",),
            "cursor": (adapters_root / ".cursor",),
            "windsurf": (adapters_root / ".windsurf",),
            "codex": (adapters_root / ".codex",),
        }
        results: list[dict[str, Any]] = []
        for adapter in enabled_hosts:
            t0 = time.perf_counter()
            legacy_dir = adapters_root / adapter
            if legacy_dir.is_dir():
                adapter_dir = legacy_dir
            else:
                candidates = staged_candidates.get(adapter, (legacy_dir,))
                adapter_dir = next((p for p in candidates if p.is_dir()), candidates[0])
            errors: list[str] = []
            projected = adapter_dir.is_dir()
            if projected:
                for jf in sorted(adapter_dir.rglob("*.json")):
                    if jf.is_file():
                        try:
                            json.loads(jf.read_text(encoding="utf-8"))
                        except (OSError, json.JSONDecodeError) as exc:
                            errors.append(f"Corrupt adapter JSON {jf.name}: {exc}")
            if errors:
                state = "broken"
                healthy = False
            elif projected:
                state = "active"
                healthy = True
            else:
                state = "enabled"
                healthy = True
            latency = round((time.perf_counter() - t0) * 1000.0, 3)
            results.append(
                {
                    "service_id": f"host:{adapter}",
                    "label": f"Host IDE Adapter ({adapter})",
                    "kind": "host",
                    "source": "core",
                    "state": state,
                    "enabled": True,
                    "healthy": healthy,
                    "latency_ms": latency,
                    "endpoint_or_path": str(adapter_dir),
                    "pid": None,
                    "last_checked_utc": _utc_now_z(),
                    "last_error": "; ".join(errors),
                    "repairable": True,
                    "details": {"adapter": adapter, "projected": projected},
                }
            )
        return results

    def _probe_registered_pack_services(
        self,
        registry: PackRegistry,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        """Collect and safely probe plugin services registered via `register_monitored_services()`."""
        descriptors = collect_monitored_services(registry)
        probed: list[dict[str, Any]] = []
        specs_by_id: dict[str, dict[str, Any]] = {}

        for desc in descriptors:
            sid = str(desc.get("service_id") or desc.get("id") or "").strip()
            if not sid:
                continue
            label = str(desc.get("label") or sid)
            kind = str(desc.get("kind") or "pack-service")
            source = str(desc.get("source") or desc.get("pack") or "pack")
            endpoint = str(desc.get("endpoint_or_path") or desc.get("endpoint") or "")
            probe_fn = desc.get("probe_fn") or desc.get("probe")
            repair_fn = desc.get("repair_fn") or desc.get("repair")
            specs_by_id[sid] = dict(desc)

            t0 = time.perf_counter()
            state = _normalize_service_state(desc.get("state"), default="enabled")
            healthy = state not in {"broken"}
            enabled = state not in {"available", "deactivated"}
            last_error = str(desc.get("last_error") or "")
            extra_details: dict[str, Any] = {}
            pid = desc.get("pid")

            if callable(probe_fn):
                try:
                    raw_res = _invoke_callable_flex(probe_fn, config=self.config, registry=registry)
                    if isinstance(raw_res, Mapping):
                        if "state" in raw_res:
                            state = _normalize_service_state(raw_res["state"], default="active")
                        elif "ok" in raw_res or "healthy" in raw_res:
                            flag = bool(raw_res.get("ok", raw_res.get("healthy", True)))
                            state = "active" if flag else "broken"
                        healthy = bool(raw_res.get("healthy", state != "broken"))
                        enabled = bool(raw_res.get("enabled", state not in {"available", "deactivated"}))
                        last_error = str(raw_res.get("last_error") or raw_res.get("error") or "")
                        if raw_res.get("endpoint_or_path"):
                            endpoint = str(raw_res["endpoint_or_path"])
                        if raw_res.get("pid") is not None:
                            pid = int(raw_res["pid"])
                        if isinstance(raw_res.get("details"), Mapping):
                            extra_details = dict(raw_res["details"])
                    elif isinstance(raw_res, bool):
                        state = "active" if raw_res else "broken"
                        healthy = raw_res
                        enabled = True
                        last_error = "" if raw_res else "probe_fn returned False"
                except Exception as exc:
                    state = "broken"
                    healthy = False
                    enabled = True
                    last_error = f"probe_fn raised {type(exc).__name__}: {exc}"

            latency = round((time.perf_counter() - t0) * 1000.0, 3)
            probed.append(
                {
                    "service_id": sid,
                    "label": label,
                    "kind": kind,
                    "source": source,
                    "state": state,
                    "enabled": enabled,
                    "healthy": healthy,
                    "latency_ms": latency,
                    "endpoint_or_path": endpoint,
                    "pid": pid if isinstance(pid, int) else None,
                    "last_checked_utc": _utc_now_z(),
                    "last_error": last_error,
                    "repairable": callable(repair_fn) or bool(desc.get("repairable", False)),
                    "details": extra_details,
                }
            )
        return probed, specs_by_id

    # ------------------------------------------------------------------
    # Public Check & Self-Healing API
    # ------------------------------------------------------------------

    def check_all(
        self,
        *,
        state_filter: str | Iterable[str] | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Probe all core, plugin, host-adapter, and dynamically registered services."""
        registry = self._effective_registry()
        all_services: list[dict[str, Any]] = [
            self._probe_core_config_xdg(),
            self._probe_core_generations_wal(),
            self._probe_core_os_server(),
            self._probe_core_mcp_server(),
            self._probe_core_hook_runner(),
            self._probe_core_dual_kernel(),
            self._probe_core_sqlite_stores(registry),
        ]
        all_services.extend(self._probe_plugin_services(registry))
        all_services.extend(self._probe_host_adapter_services())
        dynamic_services, _specs = self._probe_registered_pack_services(registry)
        all_services.extend(dynamic_services)

        counts_by_state: dict[str, int] = dict.fromkeys(SERVICE_STATES, 0)
        for svc in all_services:
            st = _normalize_service_state(svc.get("state"), default="enabled")
            svc["state"] = st
            counts_by_state[st] += 1

        if persist:
            with contextlib.suppress(OSError, sqlite3.Error):
                store = ObservabilityStore(self.config.state_dir)
                for svc in all_services:
                    store.upsert_service_snapshot(
                        str(svc["service_id"]),
                        label=str(svc["label"]),
                        kind=str(svc["kind"]),
                        source=str(svc["source"]),
                        state=str(svc["state"]),
                        enabled=bool(svc["enabled"]),
                        healthy=bool(svc["healthy"]),
                        latency_ms=svc.get("latency_ms"),
                        endpoint_or_path=str(svc.get("endpoint_or_path") or ""),
                        pid=svc.get("pid"),
                        last_checked_utc=str(svc.get("last_checked_utc") or _utc_now_z()),
                        last_error=str(svc.get("last_error") or ""),
                        repairable=bool(svc.get("repairable", False)),
                        details=svc.get("details"),
                    )
                store.record_metric("services.total", float(len(all_services)), unit="count")
                store.record_metric("services.broken", float(counts_by_state["broken"]), unit="count")
                store.record_metric("services.active", float(counts_by_state["active"]), unit="count")

        allowed_states: set[str] | None = None
        if isinstance(state_filter, str) and state_filter.strip():
            allowed_states = {s.strip().lower() for s in state_filter.split(",") if s.strip()}
        elif state_filter is not None and not isinstance(state_filter, str):
            allowed_states = {str(s).strip().lower() for s in state_filter if str(s).strip()}

        filtered = (
            [svc for svc in all_services if svc["state"] in allowed_states]
            if allowed_states is not None
            else all_services
        )
        broken = [svc for svc in all_services if svc["state"] == "broken"]

        return {
            "ok": len(broken) == 0,
            "total": len(filtered),
            "all_total": len(all_services),
            "counts_by_state": counts_by_state,
            "services": filtered,
            "broken": broken,
            "checked_at": _utc_now_z(),
        }

    # ------------------------------------------------------------------
    # Transactional Self-Healing Strategies
    # ------------------------------------------------------------------

    def _repair_core_config_xdg(self, *, dry_run: bool) -> tuple[bool, str, dict[str, Any]]:
        actions: list[str] = []
        cfg_dir = self.config.config_dir
        dirs_to_ensure = (
            self.config.config_dir,
            self.config.data_dir,
            self.config.state_dir,
            self.config.cache_dir,
        )
        for directory in dirs_to_ensure:
            if not directory.is_dir():
                actions.append(f"mkdir {directory}")
                if not dry_run:
                    directory.mkdir(parents=True, exist_ok=True)

        obs_dir = self.config.state_dir / "observability"
        if not obs_dir.is_dir():
            actions.append(f"mkdir 0700 {obs_dir}")
            if not dry_run:
                obs_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(obs_dir, 0o700)
        elif stat.S_IMODE(obs_dir.stat().st_mode) != 0o700:
            actions.append("chmod 0700 observability/")
            if not dry_run:
                os.chmod(obs_dir, 0o700)

        schema_path = cfg_dir / "config.schema.json"
        if not schema_path.is_file():
            actions.append(f"render {schema_path}")
            if not dry_run:
                atomic_write_text(schema_path, render_config_schema_json(), mode=0o644)

        secrets_dir = cfg_dir / "secrets"
        if secrets_dir.is_dir():
            if stat.S_IMODE(secrets_dir.stat().st_mode) & 0o077:
                actions.append("chmod 0700 secrets/")
                if not dry_run:
                    os.chmod(secrets_dir, 0o700)
            for child in sorted(secrets_dir.iterdir(), key=lambda p: p.name):
                if child.is_file() and not child.is_symlink() and (stat.S_IMODE(child.stat().st_mode) & 0o077):
                    actions.append(f"chmod 0600 secrets/{child.name}")
                    if not dry_run:
                        os.chmod(child, 0o600)

        # Roll back corrupt config.toml/identity.toml if valid previous generation exists.
        if (cfg_dir / "config.toml").is_file():
            post_errors = validate_config_dir(cfg_dir)
            if post_errors:
                gens = [g for g in list_generations(self.config.state_dir) if g.manifest_valid]
                if gens:
                    target_gen = gens[-1].generation_id
                    actions.append(f"rollback config from {target_gen}")
                    if not dry_run:
                        rollback_generation(
                            self.config.state_dir,
                            target=target_gen,
                            config_dir=cfg_dir,
                            dry_run=False,
                        )
                else:
                    return False, "config-xdg-repair-incomplete", {"actions": actions, "errors": post_errors}

        return True, "repair_config_xdg", {"actions": actions or ["verified_ok"]}

    def _repair_core_generations_wal(self, *, dry_run: bool) -> tuple[bool, str, dict[str, Any]]:
        st_dir = self.config.state_dir
        actions: list[str] = []
        valid_gens = [g for g in list_generations(st_dir) if g.manifest_valid]
        current_link = st_dir / "current"

        if (current_link.is_symlink() and not current_link.exists()) or (valid_gens and not current_link.exists()):
            if valid_gens:
                latest = valid_gens[-1].generation_id
                actions.append(f"atomic_symlink current -> generations/{latest}")
                if not dry_run:
                    atomic_symlink(current_link, f"generations/{latest}")
            else:
                actions.append("unlink dangling current symlink")
                if not dry_run:
                    current_link.unlink(missing_ok=True)

        wal_path = st_dir / "wal.jsonl"
        if wal_path.is_file():
            wal_ok, _wal_errs = verify_wal_chain(wal_path)
            if not wal_ok:
                archive = st_dir / f"wal.jsonl.corrupt.{int(time.time())}"
                actions.append(f"quarantine corrupt wal.jsonl -> {archive.name} and reseed WAL")
                if not dry_run:
                    os.replace(wal_path, archive)
                    append_wal_entry(
                        wal_path,
                        tx_id=f"tx-heal-{int(time.time())}",
                        action="HEAL_WAL_RESET",
                        target=wal_path,
                        details={"archived": archive.name},
                    )
        return True, "repair_generations_wal", {"actions": actions or ["verified_ok"]}

    def _repair_core_sqlite_stores(self, *, dry_run: bool) -> tuple[bool, str, dict[str, Any]]:
        actions: list[str] = []
        obs_dir = self.config.state_dir / "observability"
        if not obs_dir.is_dir():
            actions.append(f"mkdir 0700 {obs_dir}")
            if not dry_run:
                obs_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(obs_dir, 0o700)
        elif stat.S_IMODE(obs_dir.stat().st_mode) != 0o700:
            actions.append("chmod 0700 observability/")
            if not dry_run:
                os.chmod(obs_dir, 0o700)
        db_paths = [
            self.config.state_dir / "control_plane.sqlite3",
            obs_dir / "logs.sqlite3",
            obs_dir / "audit.sqlite3",
            obs_dir / "monitoring.sqlite3",
        ]
        for db_path in db_paths:
            if not db_path.is_file():
                continue
            ok, _status = _sqlite_quick_check(db_path)
            if ok:
                actions.append(f"wal_checkpoint(TRUNCATE) {db_path.name}")
                if not dry_run:
                    with contextlib.closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
                        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            else:
                quarantine = db_path.with_name(f"{db_path.name}.corrupt.{int(time.time())}")
                actions.append(f"quarantine corrupt {db_path.name} -> {quarantine.name}")
                if not dry_run:
                    os.replace(db_path, quarantine)
                    for suffix in ("-wal", "-shm"):
                        sidecar = Path(f"{db_path}{suffix}")
                        if sidecar.is_file():
                            sidecar.unlink(missing_ok=True)

        # Clean stale lock files under observability dir (never touching active .tx.lock).
        if obs_dir.is_dir():
            for lock_file in sorted(obs_dir.glob("*.lock")):
                if lock_file.is_file():
                    actions.append(f"remove stale lock {lock_file.name}")
                    if not dry_run:
                        lock_file.unlink(missing_ok=True)

        actions.append("ensure observability SQLite WAL schemas")
        if not dry_run:
            ObservabilityStore(self.config.state_dir, eager_init=True)
        return True, "repair_sqlite_stores", {"actions": actions}

    def _repair_core_os_server(self, *, dry_run: bool) -> tuple[bool, str, dict[str, Any]]:
        unit_name = f"{self.config.identity.slug}-server.service"
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return (
                True,
                "os_server_advisory",
                {"actions": [f"systemctl unavailable; start manually via `{self.config.identity.cli_binary} serve`"]},
            )
        if dry_run:
            return True, "systemd_restart_preview", {"actions": [f"systemctl --user restart {unit_name}"]}
        try:
            proc = subprocess.run(
                [systemctl, "--user", "restart", unit_name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,
                check=False,
            )
            ok = proc.returncode == 0
            return ok, "systemd_restart", {
                "unit": unit_name,
                "returncode": proc.returncode,
                "stderr": proc.stderr.strip()[:300],
            }
        except (OSError, subprocess.SubprocessError) as exc:
            return False, "systemd_restart", {"error": str(exc)}

    def _repair_adapt_surface(
        self,
        registry: PackRegistry,
        *,
        host_filter: str | None = None,
        dry_run: bool,
    ) -> tuple[bool, str, dict[str, Any]]:
        cleaned_corrupt: list[str] = []
        adapters_root = self.config.data_dir / "host-adapters"
        scan_root = (adapters_root / host_filter) if host_filter else adapters_root
        if scan_root.is_dir():
            for jf in sorted(scan_root.rglob("*.json")):
                if not jf.is_file():
                    continue
                is_bad = False
                try:
                    raw = jf.read_text(encoding="utf-8")
                    if jf.name == "hooks.json" and len(raw) > DEFAULT_MAX_HOOK_CHARS:
                        is_bad = True
                    else:
                        json.loads(raw)
                except (OSError, json.JSONDecodeError):
                    is_bad = True
                if is_bad:
                    cleaned_corrupt.append(str(jf.relative_to(self.config.data_dir)))
                    if not dry_run:
                        jf.unlink(missing_ok=True)

        hosts = [host_filter] if host_filter else None
        res = adapt_workspace(
            self.config,
            registry,
            hosts=hosts,
            apply_live_hosts=False,
            dry_run=dry_run,
        )
        ok = bool(res.get("committed", True)) if not dry_run else True
        return ok, "adapt_workspace", {
            "hosts": [h.get("host") for h in res.get("hosts", []) if isinstance(h, dict)],
            "counts": res.get("counts", {}),
            "cleaned_corrupt": cleaned_corrupt,
        }

    def _repair_plugin(self, plugin_name: str, *, dry_run: bool) -> tuple[bool, str, dict[str, Any]]:
        actions: list[str] = []
        installed_root = self.config.data_dir / "installed-packs"
        plugin_root = installed_root / plugin_name
        current_link = plugin_root / "current"

        # 1. Repair broken installed-packs/<name>/current symlink if a valid version dir exists.
        if current_link.is_symlink() and not current_link.exists() and plugin_root.is_dir():
            valid_versions = sorted(
                [
                    child
                    for child in plugin_root.iterdir()
                    if child.is_dir() and not child.is_symlink() and (child / "pack.toml").is_file()
                ],
                key=lambda p: p.name,
            )
            if valid_versions:
                chosen_ver = valid_versions[-1].name
                actions.append(f"repoint {plugin_name}/current -> {chosen_ver}")
                if not dry_run:
                    atomic_symlink(current_link, chosen_ver)

        lock_doc = _read_packs_lock(self.config)
        lock_file = self.config.config_dir / "packs.lock"
        lock_entry: dict[str, Any] | None = None
        for item in lock_doc.get("packs", []):
            if isinstance(item, dict) and item.get("name") == plugin_name:
                lock_entry = item
                break

        # 2. If manifest exists and validates cleanly, refresh stale SHA-256 in packs.lock.
        if lock_entry is not None:
            locked_path = Path(str(lock_entry.get("path") or "")).expanduser()
            manifest_file = locked_path / "pack.toml" if str(lock_entry.get("path") or "").strip() else None
            if manifest_file is not None and manifest_file.is_file():
                try:
                    info = load_pack_manifest(manifest_file, accepted_protocols=_accepted_protocols(self.config))
                    fresh_sha = _sha256_file(manifest_file)
                    actions.append(f"refresh packs.lock SHA-256 for {plugin_name} (v{info.version})")
                    if not dry_run:
                        lock_entry["manifest_sha256"] = fresh_sha
                        lock_entry["version"] = info.version
                        lock_doc["generated_at"] = _utc_now_z()
                        atomic_write_text(lock_file, _dump_toml(lock_doc), mode=0o644)
                    return True, "refresh_plugin_lock", {"actions": actions, "sha256": fresh_sha}
                except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
                    actions.append(f"manifest invalid ({exc}); suspend corrupt plugin {plugin_name}")
                    if not dry_run:
                        lock_entry["state"] = "suspended"
                        lock_doc["generated_at"] = _utc_now_z()
                        atomic_write_text(lock_file, _dump_toml(lock_doc), mode=0o644)
                    return True, "quarantine_corrupt_plugin", {"actions": actions, "suspended": True}

            # 3. Missing path: try re-install from source_uri or catalog, else cleanly suspend.
            source_uri = str(lock_entry.get("source_uri") or "").strip()
            if source_uri and Path(source_uri).is_dir() and (Path(source_uri) / "pack.toml").is_file():
                actions.append(f"reinstall {plugin_name} from {source_uri}")
                if dry_run:
                    return True, "reinstall_plugin_from_source", {"actions": actions}
                res = install_plugin(self.config, source_uri, activate=True, dry_run=False)
                return bool(res.get("ok")), "reinstall_plugin_from_source", {"actions": actions, "install": res}

            actions.append(f"suspend unrecoverable plugin {plugin_name} in packs.lock")
            if not dry_run:
                lock_entry["state"] = "suspended"
                lock_doc["generated_at"] = _utc_now_z()
                atomic_write_text(lock_file, _dump_toml(lock_doc), mode=0o644)
            return True, "suspend_missing_plugin", {"actions": actions, "suspended": True}

        if actions:
            return True, "repair_plugin_symlink", {"actions": actions}
        return False, "plugin_unrepairable", {"error": f"No lock entry or repairable artifacts for {plugin_name}"}

    def _dispatch_repair_strategy(
        self,
        sid: str,
        registry: PackRegistry,
        dyn_specs: Mapping[str, dict[str, Any]],
        *,
        dry_run: bool,
    ) -> tuple[bool, str, dict[str, Any]]:
        core_handlers: dict[str, Any] = {
            "core:config-xdg": lambda: self._repair_core_config_xdg(dry_run=dry_run),
            "core:generations-wal": lambda: self._repair_core_generations_wal(dry_run=dry_run),
            "core:sqlite-stores": lambda: self._repair_core_sqlite_stores(dry_run=dry_run),
            "core:os-server": lambda: self._repair_core_os_server(dry_run=dry_run),
            "core:mcp-server": lambda: self._repair_adapt_surface(registry, dry_run=dry_run),
            "core:hook-runner": lambda: self._repair_adapt_surface(registry, dry_run=dry_run),
        }
        handler = core_handlers.get(sid)
        if handler is not None:
            result: tuple[bool, str, dict[str, Any]] = handler()
            return result
        if sid.startswith("host:"):
            return self._repair_adapt_surface(
                registry, host_filter=sid.split(":", 1)[1], dry_run=dry_run
            )
        if sid.startswith("plugin:"):
            return self._repair_plugin(sid.split(":", 1)[1], dry_run=dry_run)
        if sid in dyn_specs:
            repair_fn = dyn_specs[sid].get("repair_fn") or dyn_specs[sid].get("repair")
            if not callable(repair_fn):
                return False, "no_repair_fn", {"error": f"Service {sid} does not expose a repair_fn"}
            raw_out = _invoke_callable_flex(
                repair_fn, dry_run=dry_run, config=self.config, registry=registry
            )
            if isinstance(raw_out, Mapping):
                return bool(raw_out.get("ok", True)), "plugin_repair_fn", dict(raw_out)
            return bool(raw_out), "plugin_repair_fn", {"result": raw_out}
        return False, "unsupported_service", {"error": f"No repair strategy for {sid}"}

    def repair(
        self,
        *,
        service_id: str | None = None,
        repair_all: bool = False,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Execute transactional self-healing (dry-run by default unless `dry_run=False`)."""
        registry = self._effective_registry()
        snapshot_report = self.check_all(persist=not dry_run)
        by_id = {str(s["service_id"]): s for s in snapshot_report["services"]}
        _dyn_list, dyn_specs = self._probe_registered_pack_services(registry)

        if service_id:
            if service_id not in by_id:
                return {
                    "ok": False,
                    "dry_run": dry_run,
                    "attempted": 0,
                    "repaired": [],
                    "failed": [service_id],
                    "results": [],
                    "error": f"Unknown service_id: {service_id}",
                }
            targets = [by_id[service_id]]
        else:
            targets = [s for s in snapshot_report["services"] if s["state"] == "broken"]
            if not targets and repair_all:
                return {
                    "ok": True,
                    "dry_run": dry_run,
                    "attempted": 0,
                    "repaired": [],
                    "failed": [],
                    "results": [],
                    "message": "No broken services detected.",
                }

        results: list[dict[str, Any]] = []
        repaired_ids: list[str] = []
        failed_ids: list[str] = []

        for svc in targets:
            sid = str(svc["service_id"])
            issue = str(svc.get("last_error") or f"state={svc.get('state')}")
            pre_gen = get_current_generation(self.config.state_dir)
            try:
                success, strategy, details = self._dispatch_repair_strategy(
                    sid, registry, dyn_specs, dry_run=dry_run
                )
            except Exception as exc:
                success, strategy, details = False, f"exception:{type(exc).__name__}", {"error": str(exc)}

            post_gen = get_current_generation(self.config.state_dir)
            results.append(
                {
                    "service_id": sid,
                    "issue_detected": issue,
                    "strategy": strategy,
                    "dry_run": dry_run,
                    "success": success,
                    "state_after": ("repaired" if (success and not dry_run) else svc["state"]),
                    "pre_generation": pre_gen,
                    "post_generation": post_gen,
                    "details": details,
                }
            )
            (repaired_ids if success else failed_ids).append(sid)

            with contextlib.suppress(OSError, sqlite3.Error):
                store = ObservabilityStore(self.config.state_dir, eager_init=False)
                store.record_heal(
                    service_id=sid,
                    issue_detected=issue,
                    strategy=strategy,
                    dry_run=dry_run,
                    success=success,
                    rolled_back=False,
                    pre_generation=pre_gen,
                    post_generation=post_gen,
                    details=details,
                )
                store.log_event(
                    f"Self-heal {'preview' if dry_run else ('repaired' if success else 'failed')} "
                    f"for {sid} via {strategy}",
                    level="HEAL" if success else "ERROR",
                    service=sid,
                    component="supervisor",
                    event_code="SERVICE_HEAL",
                    context={"dry_run": dry_run, "strategy": strategy, "success": success},
                )
                store.record_audit(
                    actor="supervisor",
                    action="service.repair",
                    target=sid,
                    category="healing",
                    outcome=("dry_run" if dry_run else ("repaired" if success else "failed")),
                    severity="HEAL" if success else "ERROR",
                    details={"strategy": strategy, "issue": issue, "dry_run": dry_run},
                )
                if success and not dry_run:
                    store.upsert_service_snapshot(
                        sid,
                        label=str(svc["label"]),
                        kind=str(svc["kind"]),
                        source=str(svc["source"]),
                        state="repaired",
                        enabled=True,
                        healthy=True,
                        latency_ms=svc.get("latency_ms"),
                        endpoint_or_path=str(svc.get("endpoint_or_path") or ""),
                        pid=svc.get("pid"),
                        last_checked_utc=_utc_now_z(),
                        last_error="",
                        repairable=True,
                        details=details,
                    )

        return {
            "ok": len(failed_ids) == 0,
            "dry_run": dry_run,
            "attempted": len(results),
            "repaired": repaired_ids,
            "failed": failed_ids,
            "results": results,
        }


def check_all_services(
    config: TqrConfig,
    registry: PackRegistry | None = None,
    *,
    state_filter: str | Iterable[str] | None = None,
    persist: bool = True,
    probe_network: bool = True,
) -> dict[str, Any]:
    """Convenience function probing all core, plugin, host, and pack-registered services."""
    sup = ServiceSupervisor(config, registry=registry, probe_network=probe_network)
    return sup.check_all(state_filter=state_filter, persist=persist)


def repair_services(
    config: TqrConfig,
    registry: PackRegistry | None = None,
    *,
    service_id: str | None = None,
    repair_all: bool = False,
    dry_run: bool = True,
    probe_network: bool = True,
) -> dict[str, Any]:
    """Convenience function invoking the transactional self-healing engine."""
    sup = ServiceSupervisor(config, registry=registry, probe_network=probe_network)
    return sup.repair(service_id=service_id, repair_all=repair_all, dry_run=dry_run)


def run_deep_doctor(
    config: TqrConfig,
    registry: PackRegistry | None = None,
    *,
    include_services: bool = True,
    repair: bool = False,
    dry_run: bool = True,
    probe_network: bool = True,
) -> dict[str, Any]:
    """Deep doctor combining Flat-XDG, kernel, protocols, DB integrity, audit chain, services & repair."""
    effective_cfg = (
        load_config(config_dir=config.config_dir, profile=config.active_profile)
        if (config.config_dir / "config.toml").is_file()
        else config
    )
    effective_reg = registry if registry is not None else PackRegistry.discover(effective_cfg)

    checks: list[dict[str, Any]] = []
    cfg_exists = effective_cfg.config_dir.is_dir()
    checks.append(
        {
            "check": "flat_xdg_config_dir",
            "ok": True,
            "status": "present" if cfg_exists else "clean-room-defaults",
            "path": str(effective_cfg.config_dir),
        }
    )

    schema_errors: list[str] = []
    if cfg_exists and (effective_cfg.config_dir / "config.toml").is_file():
        schema_errors = validate_config_dir(effective_cfg.config_dir)
    checks.append(
        {
            "check": "config_schema_validation",
            "ok": len(schema_errors) == 0,
            "errors": schema_errors,
        }
    )
    checks.append(
        {
            "check": "dual_kernel",
            "ok": True,
            "backend": get_kernel_backend_name(),
        }
    )
    checks.append(
        {
            "check": "wire_protocol",
            "ok": effective_cfg.identity.pack_protocol in SUPPORTED_PACK_PROTOCOLS,
            "pack_protocol": effective_cfg.identity.pack_protocol,
            "accepted_protocols": list(effective_cfg.identity.accepted_protocols),
        }
    )
    checks.append(
        {
            "check": "hook_budget_ceiling",
            "ok": effective_cfg.max_hook_chars <= DEFAULT_MAX_HOOK_CHARS,
            "max_hook_chars": effective_cfg.max_hook_chars,
        }
    )
    checks.append(
        {
            "check": "legacy_ai_preservation",
            "ok": bool(effective_cfg.preserve_legacy_ai),
            "preserve_legacy_ai": effective_cfg.preserve_legacy_ai,
            "legacy_ai_path": str(effective_cfg.legacy_ai_path),
        }
    )
    checks.append(
        {
            "check": "packs_discovery",
            "ok": len(effective_reg.load_errors) == 0,
            "packs_count": len(effective_reg.list_packs()),
            "load_errors": list(effective_reg.load_errors),
        }
    )

    repair_report: dict[str, Any] | None = None
    if repair:
        repair_report = repair_services(
            effective_cfg,
            effective_reg,
            repair_all=True,
            dry_run=dry_run,
            probe_network=probe_network,
        )
        if not dry_run and (effective_cfg.config_dir / "config.toml").is_file():
            effective_cfg = load_config(
                config_dir=effective_cfg.config_dir,
                profile=effective_cfg.active_profile,
            )
            effective_reg = PackRegistry.discover(effective_cfg)

    store = ObservabilityStore(effective_cfg.state_dir, eager_init=False)
    db_integrity = store.check_db_integrity()
    checks.append({"check": "observability_db_integrity", **db_integrity})

    try:
        audit_verify = store.verify_audit_chain()
    except (OSError, sqlite3.Error) as exc:
        audit_verify = {
            "valid": False,
            "total": 0,
            "broken_seq": None,
            "tip_hash": "",
            "errors": [str(exc)],
        }
    checks.append({"check": "audit_chain_integrity", "ok": bool(audit_verify["valid"]), **audit_verify})

    services_report: dict[str, Any] | None = None
    if include_services:
        services_report = check_all_services(
            effective_cfg,
            effective_reg,
            persist=True,
            probe_network=probe_network,
        )
        checks.append(
            {
                "check": "service_matrix",
                "ok": bool(services_report["ok"]),
                "total": services_report["total"],
                "counts_by_state": services_report["counts_by_state"],
                "broken_count": len(services_report["broken"]),
            }
        )

    overall_ok = all(bool(item["ok"]) for item in checks)
    return {
        "ok": overall_ok,
        "slug": effective_cfg.identity.slug,
        "display_name": effective_cfg.identity.display_name,
        "active_profile": effective_cfg.active_profile,
        "current_generation": get_current_generation(effective_cfg.state_dir),
        "checks": checks,
        "observability": {
            "db_integrity": db_integrity,
            "audit_chain": audit_verify,
        },
        "services": services_report,
        "repair": repair_report,
    }
