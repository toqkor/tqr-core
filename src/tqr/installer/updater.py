"""Transactional Day-2 `tqr update` orchestrator with automatic generation rollback."""

from __future__ import annotations

import os
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tqr.config import TqrConfig, load_config, validate_config_dir
from tqr.config import dump_toml_stdlib as _dump_toml
from tqr.config import sha256_file as _sha256_file
from tqr.config import toml_scalar as _toml_scalar  # noqa: F401
from tqr.config import utc_now_z as _utc_now_z
from tqr.hooks.runner import invalidate_hook_manifest_cache
from tqr.installer.planner import adapt_workspace, render_cli_shim
from tqr.installer.wizard import migrate_config_schema
from tqr.lifecycle.generations import (
    get_current_generation,
    rollback_generation,
    verify_generation_merkle,
)
from tqr.lifecycle.transactions import (
    ExecutionPlan,
    PlanAction,
    TransactionEngine,
)
from tqr.sdk.pack_manifest import VALID_PACK_STATES, load_pack_manifest
from tqr.sdk.registry import PackRegistry


@dataclass(frozen=True, slots=True)
class UpdateResult:
    """Structured outcome returned by `run_update()`."""

    ok: bool
    dry_run: bool
    check_only: bool
    mutated: bool
    rolled_back: bool
    up_to_date: bool
    slug: str
    previous_generation: str | None
    generation: str | None
    merkle_root: str | None
    schema_migrated: bool
    packs_refreshed: tuple[str, ...]
    packs_states_preserved: dict[str, str]
    shims_refreshed: tuple[str, ...]
    planned_actions: tuple[str, ...]
    adapt_counts: dict[str, int]
    agy_validation: dict[str, Any]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize update result into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "dry_run": self.dry_run,
            "check_only": self.check_only,
            "mutated": self.mutated,
            "rolled_back": self.rolled_back,
            "up_to_date": self.up_to_date,
            "slug": self.slug,
            "previous_generation": self.previous_generation,
            "generation": self.generation,
            "merkle_root": self.merkle_root,
            "schema_migrated": self.schema_migrated,
            "packs_refreshed": list(self.packs_refreshed),
            "packs_states_preserved": dict(self.packs_states_preserved),
            "shims_refreshed": list(self.shims_refreshed),
            "planned_actions": list(self.planned_actions),
            "adapt_counts": dict(self.adapt_counts),
            "agy_validation": dict(self.agy_validation),
            "error": self.error,
        }


def _read_existing_lock_entries(lock_path: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    if not lock_path.is_file():
        return {}, {}
    try:
        parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}, {}
    entries: dict[str, dict[str, Any]] = {}
    for key in ("packs", "pack"):
        raw = parsed.get(key)
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict):
                    name = str(item.get("name", "")).strip()
                    if name and name not in entries:
                        entries[name] = dict(item)
    return parsed, entries


def _iter_pack_manifests(config: TqrConfig) -> list[Path]:
    """Collect pack.toml manifests across search paths, maintenance repo, and plugins_dir."""
    roots: list[tuple[Path, Path | None]] = [(p, None) for p in config.packs_search_paths]
    if (config.maintenance_dir / "pack.toml").is_file():
        roots.append((config.maintenance_dir, None))
    if config.plugins_dir.is_dir():
        roots.append((config.plugins_dir, config.packs_dir))

    manifests: list[Path] = []
    seen: set[Path] = set()

    def _skip_projected_symlink(entry: Path, excluded_root: Path | None) -> bool:
        if excluded_root is None or not entry.is_symlink():
            return False
        try:
            return entry.resolve().is_relative_to(excluded_root.resolve())
        except OSError:
            return False

    for root, excl in roots:
        if not root.is_dir():
            continue
        direct = root / "pack.toml"
        if direct.is_file():
            resolved = direct.resolve()
            if resolved not in seen:
                seen.add(resolved)
                manifests.append(direct)
        for child in sorted(root.iterdir(), key=lambda p: p.name):
            if _skip_projected_symlink(child, excl):
                continue
            if child.is_dir():
                nested = child / "pack.toml"
                if nested.is_file():
                    resolved = nested.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        manifests.append(nested)
    return manifests


def _find_agy_binary(explicit: str | None = None, home: Path | None = None) -> str | None:
    if explicit:
        cand = Path(explicit).expanduser()
        if cand.is_file():
            return str(cand)
        return shutil.which(explicit)
    which_hit = shutil.which("agy")
    if which_hit:
        return which_hit
    local_bin = (home if home is not None else Path.home()) / ".local" / "bin" / "agy"
    if local_bin.is_file():
        return str(local_bin)
    return None


def _run_agy_strict_validate(plugin_dir: Path, *, agy_exe: str | None) -> dict[str, Any]:
    if not agy_exe:
        return {"checked": False, "skipped": True, "ok": True, "reason": "agy binary not found"}
    if not plugin_dir.is_dir():
        return {
            "checked": True,
            "skipped": False,
            "ok": False,
            "reason": f"Staged agy plugin directory missing: {plugin_dir}",
        }
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [agy_exe, "plugin", "validate", "--strict", str(plugin_dir)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"checked": True, "skipped": False, "ok": False, "reason": str(exc)}
    return {
        "checked": True,
        "skipped": False,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip()[:1200],
        "stderr": proc.stderr.strip()[:1200],
        "plugin_dir": str(plugin_dir),
    }


def _build_refreshed_lock_document(
    config: TqrConfig,
) -> tuple[dict[str, Any], bool, list[str], dict[str, str]]:
    """Discover packs & plugins and refresh packs.lock digests while preserving states."""
    lock_path = config.config_dir / "packs.lock"
    existing_doc, existing_entries = _read_existing_lock_entries(lock_path)

    expanded_protocols: list[str] = []
    for proto in config.identity.accepted_protocols:
        if proto not in expanded_protocols:
            expanded_protocols.append(proto)
        if proto.endswith("/v1") and f"{proto}.1" not in expanded_protocols:
            expanded_protocols.append(f"{proto}.1")

    refreshed_by_name: dict[str, dict[str, Any]] = {}
    refreshed_names: list[str] = []
    preserved_states: dict[str, str] = {}

    for manifest_path in _iter_pack_manifests(config):
        try:
            info = load_pack_manifest(manifest_path, accepted_protocols=expanded_protocols)
        except (OSError, tomllib.TOMLDecodeError, ValueError):
            continue
        prev = existing_entries.get(info.name, {})
        raw_state = str(prev.get("state", "active")).strip().lower()
        state = raw_state if raw_state in VALID_PACK_STATES else "active"
        preserved_states[info.name] = state
        fresh_sha = _sha256_file(manifest_path)

        record: dict[str, Any] = {
            "name": info.name,
            "version": info.version,
            "tier": info.tier,
            "protocol": info.protocol,
            "path": str(manifest_path.parent.resolve()),
            "manifest_sha256": fresh_sha,
            "state": state,
            "private_quarantined": info.private_quarantined,
            "allow_public_release": info.allow_public_release,
        }
        if prev.get("source"):
            record["source"] = str(prev["source"])
        refreshed_by_name[info.name] = record

        if (
            prev.get("manifest_sha256") != fresh_sha
            or prev.get("version") != info.version
            or info.name not in existing_entries
        ):
            refreshed_names.append(info.name)

    # Preserve previously locked external packs that live outside default search paths.
    for name, prev in sorted(existing_entries.items()):
        if name in refreshed_by_name:
            continue
        raw_state = str(prev.get("state", "active")).strip().lower()
        state = raw_state if raw_state in VALID_PACK_STATES else "active"
        preserved_states[name] = state
        entry_copy = dict(prev)
        entry_copy["state"] = state
        raw_path = str(prev.get("path", "")).strip()
        if raw_path:
            mf = Path(raw_path) / "pack.toml"
            if mf.is_file():
                fresh_sha = _sha256_file(mf)
                if entry_copy.get("manifest_sha256") != fresh_sha:
                    entry_copy["manifest_sha256"] = fresh_sha
                    refreshed_names.append(name)
        refreshed_by_name[name] = entry_copy

    ordered_packs = [refreshed_by_name[name] for name in sorted(refreshed_by_name)]
    lock_doc: dict[str, Any] = {
        "lock_version": int(existing_doc.get("lock_version", 1)),
        "schema_version": str(existing_doc.get("schema_version", "1.0")),
        "slug": config.identity.slug,
        "pack_protocol": config.identity.pack_protocol,
        "accepted_protocols": list(dict.fromkeys(expanded_protocols)),
        "generated_at": _utc_now_z(),
        "packs": ordered_packs,
    }
    lock_changed = (not lock_path.is_file()) or bool(refreshed_names) or (
        set(existing_entries.keys()) != set(refreshed_by_name.keys())
    )
    return lock_doc, lock_changed, sorted(set(refreshed_names)), preserved_states


def _inspect_rust_worker() -> dict[str, Any]:
    """Inspect tqr-core-rs stdio binary availability and env overrides (Track 2A compatible)."""
    from tqr import kernel as kernel_mod

    finder = getattr(kernel_mod, "find_rust_binary_path", None) or getattr(
        kernel_mod, "find_rust_library_path", None
    )
    bin_path: Path | None = finder() if callable(finder) else None
    return {
        "rust_binary_path": str(bin_path) if bin_path is not None else None,
        "rust_binary_present": bool(bin_path is not None and bin_path.is_file()),
        "env_rust_bin_path": os.environ.get("TQR_RUST_BIN_PATH", "").strip() or None,
    }


def _plan_config_migration(
    resolved_cfg: TqrConfig,
    cfg_root: Path,
    *,
    profile: str | None,
) -> tuple[bool, str | None, str | None, str | None]:
    config_toml_path = cfg_root / "config.toml"
    identity_toml_path = cfg_root / "identity.toml"
    schema_migrated = False
    migrated_cfg_toml: str | None = None
    migrated_id_toml: str | None = None
    profile_switched: str | None = None

    if config_toml_path.is_file():
        raw_cfg = tomllib.loads(config_toml_path.read_text(encoding="utf-8"))
        probe_input = dict(raw_cfg)
        probe_input["framework"] = resolved_cfg.identity.to_framework_dict()
        migrated_full = migrate_config_schema(probe_input)
        migrated_cfg = {k: v for k, v in migrated_full.items() if k != "framework"}
        if profile is not None:
            prof_tbl = migrated_cfg.setdefault("profile", {})
            if isinstance(prof_tbl, dict) and str(prof_tbl.get("active", "")) != profile:
                prof_tbl["active"] = profile
                avail = prof_tbl.get("available")
                if isinstance(avail, list) and profile not in avail:
                    avail.append(profile)
                profile_switched = profile
        if migrated_cfg != raw_cfg:
            schema_migrated = True
            migrated_cfg_toml = _dump_toml(migrated_cfg)

    if identity_toml_path.is_file():
        raw_id = tomllib.loads(identity_toml_path.read_text(encoding="utf-8"))
        migrated_id = migrate_config_schema(raw_id)
        if migrated_id != raw_id:
            schema_migrated = True
            migrated_id_toml = _dump_toml(migrated_id)

    return schema_migrated, migrated_cfg_toml, migrated_id_toml, profile_switched


def _plan_shim_refresh(
    resolved_cfg: TqrConfig,
    cfg_root: Path,
    resolved_bin_dir: Path,
) -> list[tuple[Path, str, str]]:
    slug = resolved_cfg.identity.slug
    core_src_dir = resolved_cfg.core_dir / "src"
    maint_src_dir = resolved_cfg.maintenance_dir / "src"
    shim_pypath = [p for p in (core_src_dir, maint_src_dir) if p.is_dir()] or None
    maint_pypath = [p for p in (maint_src_dir, core_src_dir) if p.is_dir()] or None
    shim_specs: tuple[tuple[str, str, list[Path] | None], ...] = (
        (resolved_cfg.identity.cli_binary, "tqr.cli.main", shim_pypath),
        (resolved_cfg.identity.mcp_server_name, "tqr.mcp.server", shim_pypath),
        (resolved_cfg.identity.hook_binary_name, "tqr.hooks.runner", shim_pypath),
        (f"{slug}-maintenance", "tqr_maintenance.cli", maint_pypath),
        (f"{slug}-agy", "tqr_maintenance.agy_launcher", maint_pypath),
    )
    shims_to_write: list[tuple[Path, str, str]] = []
    for binary_name, module_entry, py_entries in shim_specs:
        expected_shim = render_cli_shim(
            binary_name,
            slug,
            module_entry,
            cfg_root,
            pythonpath_entries=py_entries,
        )
        shim_path = resolved_bin_dir / binary_name
        existing_shim = shim_path.read_text(encoding="utf-8") if shim_path.is_file() else None
        if existing_shim != expected_shim:
            shims_to_write.append((shim_path, expected_shim, binary_name))
    return shims_to_write


def _ensure_pre_update_baseline(
    engine: TransactionEngine,
    *,
    prev_gen: str | None,
    config_toml_path: Path,
    slug: str,
    display_name: str,
    cfg_root: Path,
    state_root: Path,
) -> str | None:
    if prev_gen is not None or not config_toml_path.is_file():
        return prev_gen
    pre_plan = ExecutionPlan(
        operation="pre-update-checkpoint",
        slug=slug,
        display_name=display_name,
        config_dir=cfg_root,
        state_dir=state_root,
        metadata={"purpose": "baseline-before-update"},
    )
    pre_plan.add(
        PlanAction(
            kind="mkdir",
            target=state_root,
            mode=0o700,
            description="Ensure state_dir before baseline checkpoint",
        )
    )
    pre_res = engine.execute(pre_plan, dry_run=False, create_generation=True)
    return pre_res.generation if pre_res.committed and pre_res.generation is not None else None


def _build_update_execution_plan(
    *,
    slug: str,
    display_name: str,
    cfg_root: Path,
    state_root: Path,
    schema_migrated: bool,
    migrated_cfg_toml: str | None,
    migrated_id_toml: str | None,
    lock_changed: bool,
    lock_doc: dict[str, Any],
    packs_refreshed: list[str],
    shims_to_write: list[tuple[Path, str, str]],
    with_live_hosts: bool,
) -> ExecutionPlan:
    plan = ExecutionPlan(
        operation="update",
        slug=slug,
        display_name=display_name,
        config_dir=cfg_root,
        state_dir=state_root,
        metadata={
            "schema_migrated": schema_migrated,
            "packs_refreshed": packs_refreshed,
            "with_live_hosts": with_live_hosts,
            "rust_worker": _inspect_rust_worker(),
        },
    )
    plan.add(
        PlanAction(
            kind="mkdir",
            target=state_root,
            mode=0o700,
            description="Ensure state_dir for update generation commit",
        )
    )
    plan.add(
        PlanAction(
            kind="mkdir",
            target=state_root / "observability",
            mode=0o700,
            description="Ensure 0700 observability state directory",
        )
    )
    if migrated_cfg_toml is not None:
        plan.add(
            PlanAction(
                kind="write_file",
                target=cfg_root / "config.toml",
                content=migrated_cfg_toml,
                mode=0o644,
                description="Apply forward-compatible config.toml schema migration",
            )
        )
    if migrated_id_toml is not None:
        plan.add(
            PlanAction(
                kind="write_file",
                target=cfg_root / "identity.toml",
                content=migrated_id_toml,
                mode=0o644,
                description="Apply forward-compatible identity.toml protocol migration",
            )
        )
    if lock_changed:
        plan.add(
            PlanAction(
                kind="write_file",
                target=cfg_root / "packs.lock",
                content=_dump_toml(lock_doc),
                mode=0o644,
                description="Refresh packs.lock SHA-256 digests preserving pack states",
            )
        )
    for shim_path, shim_content, binary_name in shims_to_write:
        plan.add(
            PlanAction(
                kind="write_file",
                target=shim_path,
                content=shim_content,
                mode=0o755,
                description=f"Refresh executable shim {binary_name}",
            )
        )
    return plan


def run_update(
    config: TqrConfig | None = None,
    *,
    config_dir: Path | None = None,
    profile: str | None = None,
    dry_run: bool = True,
    check_only: bool = False,
    with_live_hosts: bool = False,
    bin_dir: Path | None = None,
    host_root: Path | None = None,
    agy_binary: str | None = None,
    validate_agy: bool = True,
    inject_post_update_failure: bool = False,
    registry: PackRegistry | None = None,
) -> UpdateResult:
    """Execute transactional Day-2 update: schema migration, lock refresh, generation, adapt, shims."""
    if config is not None and profile is not None and profile != config.active_profile:
        resolved_cfg = load_config(config_dir=config.config_dir, profile=profile)
    elif config is not None:
        resolved_cfg = config
    else:
        resolved_cfg = load_config(config_dir=config_dir, profile=profile)
    slug = resolved_cfg.identity.slug
    display_name = resolved_cfg.identity.display_name
    cfg_root = Path(resolved_cfg.config_dir)
    state_root = Path(resolved_cfg.state_dir)
    resolved_home = cfg_root.parent.parent if cfg_root.parent.name == ".config" else Path.home()
    resolved_bin_dir = Path(bin_dir) if bin_dir is not None else (resolved_home / ".local" / "bin")

    config_toml_path = cfg_root / "config.toml"
    identity_toml_path = cfg_root / "identity.toml"
    schema_migrated, migrated_cfg_toml, migrated_id_toml, profile_switched = _plan_config_migration(
        resolved_cfg, cfg_root, profile=profile
    )
    lock_doc, lock_changed, packs_refreshed, states_preserved = _build_refreshed_lock_document(
        resolved_cfg
    )
    shims_to_write = _plan_shim_refresh(resolved_cfg, cfg_root, resolved_bin_dir)

    planned_actions: list[str] = []
    if profile_switched:
        planned_actions.append(f"switch_profile:{profile_switched}")
    if schema_migrated:
        planned_actions.append("migrate_config_schema")
    if lock_changed:
        planned_actions.append("refresh_packs_lock")
    planned_actions.extend(
        ["commit_generation", "adapt_workspace_live_hosts" if with_live_hosts else "adapt_workspace"]
    )
    if shims_to_write:
        planned_actions.append("refresh_shims")

    enabled_hosts = list(
        resolved_cfg.raw.get("host_adapters", {}).get("enabled", ["antigravity"])
    )
    agy_enabled = "antigravity" in enabled_hosts
    if validate_agy and agy_enabled:
        planned_actions.append("agy_plugin_validate_strict")

    prev_gen = get_current_generation(state_root)
    up_to_date = not (schema_migrated or lock_changed or bool(shims_to_write))

    if dry_run or check_only:
        return UpdateResult(
            ok=True,
            dry_run=True,
            check_only=check_only,
            mutated=False,
            rolled_back=False,
            up_to_date=up_to_date,
            slug=slug,
            previous_generation=prev_gen,
            generation=None,
            merkle_root=None,
            schema_migrated=schema_migrated,
            packs_refreshed=tuple(packs_refreshed),
            packs_states_preserved=states_preserved,
            shims_refreshed=tuple(name for _, _, name in shims_to_write),
            planned_actions=tuple(planned_actions),
            adapt_counts={},
            agy_validation={"checked": False, "skipped": True, "ok": True},
            error=None,
        )

    legacy_guards = [resolved_cfg.legacy_ai_path] if resolved_cfg.legacy_ai_path else []
    engine = TransactionEngine(
        state_dir=state_root,
        config_dir=cfg_root,
        slug=slug,
        display_name=display_name,
        legacy_guard_paths=legacy_guards,
    )
    rollback_target = _ensure_pre_update_baseline(
        engine,
        prev_gen=prev_gen,
        config_toml_path=config_toml_path,
        slug=slug,
        display_name=display_name,
        cfg_root=cfg_root,
        state_root=state_root,
    )
    plan = _build_update_execution_plan(
        slug=slug,
        display_name=display_name,
        cfg_root=cfg_root,
        state_root=state_root,
        schema_migrated=schema_migrated,
        migrated_cfg_toml=migrated_cfg_toml,
        migrated_id_toml=migrated_id_toml,
        lock_changed=lock_changed,
        lock_doc=lock_doc,
        packs_refreshed=packs_refreshed,
        shims_to_write=shims_to_write,
        with_live_hosts=with_live_hosts,
    )
    tx_res = engine.execute(plan, dry_run=False, create_generation=True)
    if not tx_res.committed:
        return UpdateResult(
            ok=False,
            dry_run=False,
            check_only=False,
            mutated=False,
            rolled_back=tx_res.rolled_back,
            up_to_date=False,
            slug=slug,
            previous_generation=rollback_target,
            generation=tx_res.generation,
            merkle_root=tx_res.merkle_root,
            schema_migrated=schema_migrated,
            packs_refreshed=tuple(packs_refreshed),
            packs_states_preserved=states_preserved,
            shims_refreshed=(),
            planned_actions=tuple(planned_actions),
            adapt_counts={},
            agy_validation={"checked": False, "skipped": True, "ok": False},
            error=tx_res.error or "Update transaction failed before commit.",
        )

    new_gen = tx_res.generation
    adapt_counts: dict[str, int] = {}
    agy_val: dict[str, Any] = {"checked": False, "skipped": True, "ok": True}
    post_errors: list[str] = []

    try:
        fresh_cfg = load_config(config_dir=cfg_root, profile=resolved_cfg.active_profile)
        can_reuse_registry = (
            registry is not None
            and not lock_changed
            and not schema_migrated
            and profile_switched is None
            and Path(registry.config.config_dir) == Path(fresh_cfg.config_dir)
            and registry.config.active_profile == fresh_cfg.active_profile
        )
        fresh_reg = registry if can_reuse_registry and registry is not None else PackRegistry.discover(fresh_cfg)
        if fresh_reg.load_errors:
            post_errors.extend(f"pack_load: {e}" for e in fresh_reg.load_errors)

        adapt_res = adapt_workspace(
            fresh_cfg,
            fresh_reg,
            host_root=host_root,
            apply_live_hosts=with_live_hosts,
            bin_dir=resolved_bin_dir,
            dry_run=False,
        )
        adapt_counts = {str(k): int(v) for k, v in adapt_res.get("counts", {}).items()}

        if identity_toml_path.is_file() and config_toml_path.is_file():
            schema_errs = validate_config_dir(cfg_root)
            post_errors.extend(f"schema: {e}" for e in schema_errs)

        if new_gen is not None:
            merkle_ok, merkle_detail = verify_generation_merkle(state_root / "generations" / new_gen)
            if not merkle_ok:
                post_errors.append(f"merkle: {merkle_detail}")

        if validate_agy and agy_enabled:
            staged_agy = fresh_cfg.data_dir / "host-adapters" / "agy-plugin" / slug
            agy_exe = _find_agy_binary(explicit=agy_binary, home=resolved_home)
            agy_val = _run_agy_strict_validate(staged_agy, agy_exe=agy_exe)
            if agy_val.get("checked") and not agy_val.get("ok"):
                post_errors.append(
                    f"agy_plugin_validate: rc={agy_val.get('returncode')} "
                    f"{agy_val.get('stderr') or agy_val.get('stdout') or agy_val.get('reason', '')}"
                )

        if inject_post_update_failure:
            post_errors.append("Injected post-update validation failure.")
    except Exception as exc:
        post_errors.append(f"post_update_exception: {exc}")

    if post_errors:
        rolled_back = False
        if rollback_target is not None:
            try:
                rollback_generation(
                    state_root,
                    target=rollback_target,
                    config_dir=cfg_root,
                    dry_run=False,
                )
                rolled_back = True
            except Exception as rb_exc:
                post_errors.append(f"rollback_failed: {rb_exc}")
        invalidate_hook_manifest_cache(state_root)
        return UpdateResult(
            ok=False,
            dry_run=False,
            check_only=False,
            mutated=False,
            rolled_back=rolled_back,
            up_to_date=False,
            slug=slug,
            previous_generation=rollback_target,
            generation=new_gen,
            merkle_root=tx_res.merkle_root,
            schema_migrated=schema_migrated,
            packs_refreshed=tuple(packs_refreshed),
            packs_states_preserved=states_preserved,
            shims_refreshed=tuple(name for _, _, name in shims_to_write),
            planned_actions=tuple(planned_actions),
            adapt_counts=adapt_counts,
            agy_validation=agy_val,
            error="; ".join(post_errors),
        )

    invalidate_hook_manifest_cache(state_root)
    return UpdateResult(
        ok=True,
        dry_run=False,
        check_only=False,
        mutated=True,
        rolled_back=False,
        up_to_date=True,
        slug=slug,
        previous_generation=rollback_target,
        generation=new_gen,
        merkle_root=tx_res.merkle_root,
        schema_migrated=schema_migrated,
        packs_refreshed=tuple(packs_refreshed),
        packs_states_preserved=states_preserved,
        shims_refreshed=tuple(name for _, _, name in shims_to_write),
        planned_actions=tuple(planned_actions),
        adapt_counts=adapt_counts,
        agy_validation=agy_val,
        error=None,
    )


__all__ = ["UpdateResult", "run_update"]
