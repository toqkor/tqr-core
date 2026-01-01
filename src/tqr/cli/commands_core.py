"""Core domain-agnostic CLI command handlers for the white-label microkernel."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any, TextIO

from tqr.config import (
    ALLOWED_LOOPBACK_HOSTS,
    DEFAULT_MAX_HOOK_CHARS,
    TqrConfig,
    validate_config_dir,
)
from tqr.config import (
    dump_toml_stdlib as _stdlib_dump_toml,
)
from tqr.config import (
    sha256_file as _sha256_file,
)
from tqr.config import (
    to_jsonable as _to_jsonable,
)
from tqr.config import (
    toml_scalar as _toml_scalar,  # noqa: F401
)
from tqr.config import (
    utc_now_z as _utc_now_z,
)
from tqr.identity import SUPPORTED_PACK_PROTOCOLS, validate_slug
from tqr.kernel import get_kernel_backend_name
from tqr.sdk.pack_manifest import load_pack_manifest
from tqr.sdk.pack_manifest import (
    read_packs_lock as _read_packs_lock,
)
from tqr.sdk.registry import PackRegistry

_LAZY_CORE_EXPORTS: dict[str, tuple[str, str | None]] = {
    "hook_runner": ("tqr.hooks.runner", None),
    "mcp_server_mod": ("tqr.mcp.server", None),
    "scan_text": ("tqr.protocols.gate0", "scan_text"),
    "validate_ofs_document": ("tqr.protocols.ofs", "validate_ofs_document"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_CORE_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    val = mod if attr_name is None else getattr(mod, attr_name)
    globals()[name] = val
    return val

_DEFAULT_HOST_ADAPTERS: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "cursor",
    "windsurf",
    "codex",
    "kilo",
)


def _emit(
    payload: Any,
    *,
    as_json: bool,
    stdout: TextIO,
    human_lines: list[str] | None = None,
) -> None:
    if as_json or human_lines is None:
        stdout.write(json.dumps(_to_jsonable(payload), ensure_ascii=True, indent=2) + "\n")
    else:
        stdout.write("\n".join(human_lines) + "\n")


def _dump_toml(document: dict[str, Any]) -> str:
    """Serialize a nested dict to TOML using tomli_w or a deterministic stdlib fallback."""
    try:
        import tomli_w

        return tomli_w.dumps(document)
    except ImportError:
        return _stdlib_dump_toml(document)


def _atomic_write_text(path: Path, content: str) -> None:
    """Write a text file atomically via sibling temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(f"{path.suffix}.tmp.{os.getpid()}")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def _public_batteries(config: TqrConfig | None = None) -> tuple[str, ...]:
    from tqr.installer.presets import discover_battery_catalog

    return discover_battery_catalog(config=config)[0]


def _kernel_backend_name() -> str:
    return get_kernel_backend_name()


def _inspect_rust_runtime() -> dict[str, Any]:
    """Inspect tqr-core-rs worker binary path and env overrides with legacy fallback."""
    from tqr import kernel as kernel_mod

    finder = getattr(kernel_mod, "find_rust_binary_path", None) or getattr(
        kernel_mod, "find_rust_library_path", None
    )
    bin_path: Path | None = finder() if callable(finder) else None
    env_bin = os.environ.get("TQR_RUST_BIN_PATH", "").strip()
    env_lib = os.environ.get("TQR_RUST_LIB_PATH", "").strip()
    return {
        "rust_binary_path": str(bin_path) if bin_path is not None else None,
        "rust_binary_present": bool(bin_path is not None and bin_path.is_file()),
        "env_rust_bin_path": env_bin or None,
        "env_rust_lib_path": env_lib or None,
    }


def _commit_config_file_transaction(
    config: TqrConfig,
    *,
    operation: str,
    target_file: Path,
    content: str,
    description: str,
    validate_schema: bool = False,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Commit a config/lockfile mutation via TransactionEngine + WAL + optional schema check."""
    from tqr.lifecycle import ExecutionPlan, PlanAction, TransactionEngine

    plan = ExecutionPlan(
        operation=operation,
        slug=config.identity.slug,
        display_name=config.identity.display_name,
        config_dir=config.config_dir,
        state_dir=config.state_dir,
        metadata=dict(metadata or {}),
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=target_file,
            content=content,
            mode=0o644,
            description=description,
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

    def _check_schema() -> list[str]:
        return validate_config_dir(config.config_dir)

    doctor_cb = (
        _check_schema
        if validate_schema and (config.config_dir / "identity.toml").is_file()
        else None
    )

    res = engine.execute(
        plan,
        dry_run=False,
        create_generation=True,
        doctor_check=doctor_cb,
    )
    return {
        "committed": bool(res.committed),
        "rolled_back": bool(res.rolled_back),
        "generation": res.generation,
        "merkle_root": res.merkle_root,
        "error": res.error,
    }


def _parse_typed_value(raw: str) -> Any:
    trimmed = raw.strip()
    if trimmed.lower() == "true":
        return True
    if trimmed.lower() == "false":
        return False
    try:
        return json.loads(trimmed)
    except json.JSONDecodeError:
        return raw


def _read_config_toml(config: TqrConfig) -> dict[str, Any]:
    config_file = config.config_dir / "config.toml"
    if config_file.is_file():
        return tomllib.loads(config_file.read_text(encoding="utf-8"))
    stripped = {k: v for k, v in config.raw.items() if k != "framework"}
    return stripped


def _current_generation(state_dir: Path) -> str | None:
    current_link = state_dir / "current"
    if not current_link.exists() and not current_link.is_symlink():
        return None
    try:
        return current_link.resolve().name
    except OSError:
        return None


def cmd_doctor(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Run comprehensive flat-XDG, schema, dual-kernel, hook, pack, and optional service diagnostics."""
    include_services = bool(getattr(args, "services", False))
    repair_flag = bool(getattr(args, "repair", False))
    dry_run_flag = bool(getattr(args, "dry_run", False))
    color_mode = str(getattr(args, "color", "auto") or "auto")

    if include_services or repair_flag:
        from tqr.observability.formatter import format_service_table_ansi, should_use_color
        from tqr.observability.services import run_deep_doctor

        report = run_deep_doctor(
            config,
            registry,
            include_services=True,
            repair=repair_flag,
            dry_run=dry_run_flag,
        )
        overall_ok = bool(report["ok"])
        use_color = should_use_color(color_mode, stream=stdout)
        human = [
            f"{config.identity.display_name} Deep Doctor: {'PASS' if overall_ok else 'FAIL'} "
            f"(slug={config.identity.slug}, profile={config.active_profile})",
            *[
                f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['check']}"
                for c in report["checks"]
            ],
        ]
        svc_block = report.get("services")
        if isinstance(svc_block, dict):
            human.append(
                format_service_table_ansi(
                    svc_block.get("services", []),
                    color=use_color,
                    counts_by_state=svc_block.get("counts_by_state"),
                )
            )
        _emit(report, as_json=bool(args.json), stdout=stdout, human_lines=human)
        return 0 if overall_ok else 1

    checks: list[dict[str, Any]] = []

    cfg_exists = config.config_dir.is_dir()
    checks.append(
        {
            "check": "flat_xdg_config_dir",
            "ok": True,
            "status": "present" if cfg_exists else "clean-room-defaults",
            "path": str(config.config_dir),
        }
    )

    schema_errors: list[str] = []
    if cfg_exists and (config.config_dir / "config.toml").is_file():
        schema_errors = validate_config_dir(config.config_dir)
    checks.append(
        {
            "check": "config_schema_validation",
            "ok": len(schema_errors) == 0,
            "errors": schema_errors,
        }
    )

    rust_info = _inspect_rust_runtime()
    checks.append(
        {
            "check": "dual_kernel",
            "ok": True,
            "backend": _kernel_backend_name(),
            **rust_info,
        }
    )

    checks.append(
        {
            "check": "wire_protocol",
            "ok": config.identity.pack_protocol in SUPPORTED_PACK_PROTOCOLS,
            "pack_protocol": config.identity.pack_protocol,
            "accepted_protocols": list(config.identity.accepted_protocols),
        }
    )

    checks.append(
        {
            "check": "hook_budget_ceiling",
            "ok": config.max_hook_chars <= DEFAULT_MAX_HOOK_CHARS,
            "max_hook_chars": config.max_hook_chars,
        }
    )

    checks.append(
        {
            "check": "legacy_ai_preservation",
            "ok": bool(config.preserve_legacy_ai),
            "preserve_legacy_ai": config.preserve_legacy_ai,
            "legacy_ai_path": str(config.legacy_ai_path),
        }
    )

    packs = registry.list_packs()
    checks.append(
        {
            "check": "packs_discovery",
            "ok": len(registry.load_errors) == 0,
            "packs_count": len(packs),
            "load_errors": list(registry.load_errors),
        }
    )

    overall_ok = all(item["ok"] for item in checks)
    current_gen = _current_generation(config.state_dir)
    warnings: list[str] = []
    if not cfg_exists:
        warnings.append(
            f"XDG config_dir ({config.config_dir}) is not initialized yet; "
            f"running clean-room defaults (run `{config.identity.cli_binary} configure` to materialize)."
        )
    if current_gen is None:
        warnings.append(
            f"No active state generation symlink (`{config.state_dir / 'current'}`) materialized yet."
        )
    report = {
        "ok": overall_ok,
        "slug": config.identity.slug,
        "display_name": config.identity.display_name,
        "active_profile": config.active_profile,
        "current_generation": current_gen,
        "warnings": warnings,
        "checks": checks,
    }
    human = [
        f"{config.identity.display_name} Doctor: {'PASS' if overall_ok else 'FAIL'} "
        f"(slug={config.identity.slug}, profile={config.active_profile})",
        *[
            f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['check']}"
            for c in checks
        ],
        *[f"  [WARN] {w}" for w in warnings],
    ]
    _emit(report, as_json=bool(args.json), stdout=stdout, human_lines=human)
    return 0 if overall_ok else 1


def cmd_configure(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Delegate to the 7-step cross-platform installer wizard."""
    passthrough = list(getattr(args, "wizard_args", []) or [])
    dry_run = bool(getattr(args, "dry_run", False))
    try:
        from tqr.installer import wizard as wizard_mod

        if hasattr(wizard_mod, "run_configure"):
            cfg_override = None if "--config-dir" in passthrough else config.config_dir
            return int(
                wizard_mod.run_configure(
                    config_dir=cfg_override,
                    dry_run=dry_run,
                    argv=passthrough,
                )
            )
        if dry_run and "--dry-run" not in passthrough:
            passthrough.append("--dry-run")
        if hasattr(wizard_mod, "main"):
            return int(wizard_mod.main(passthrough))
    except ImportError as exc:
        _emit(
            {"ok": False, "error": f"Installer wizard module unavailable: {exc}"},
            as_json=True,
            stdout=stdout,
        )
        return 1
    _emit(
        {"ok": False, "error": "Installer wizard entrypoint not found."},
        as_json=True,
        stdout=stdout,
    )
    return 1


def cmd_install(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """First-class `tqr install` delegating to the 7-step cross-platform installer wizard."""
    passthrough = list(getattr(args, "wizard_args", []) or [])
    profile_arg = getattr(args, "profile", None)
    if profile_arg and "--profile" not in passthrough:
        passthrough.extend(["--profile", str(profile_arg)])
    if bool(getattr(args, "dry_run", False)) and "--dry-run" not in passthrough:
        passthrough.append("--dry-run")
    if bool(getattr(args, "json", False)) and "--json" not in passthrough:
        passthrough.append("--json")
    if (
        "--dry-run" in passthrough
        and "--json" in passthrough
        and "--non-interactive" not in passthrough
    ):
        passthrough.append("--non-interactive")

    explicit_cfg_dir = getattr(args, "config_dir", None)
    home_override: Path | None = None
    if explicit_cfg_dir is not None:
        cfg_path = Path(explicit_cfg_dir).expanduser()
        if "--config-dir" not in passthrough:
            passthrough.extend(["--config-dir", str(cfg_path)])
        if cfg_path.parent.name == ".config":
            home_override = cfg_path.parent.parent
    elif config.config_dir.parent.name == ".config" and "--config-dir" not in passthrough:
        home_override = config.config_dir.parent.parent

    try:
        from tqr.installer import wizard as wizard_mod

        if hasattr(wizard_mod, "run_installer"):
            def _emit_line(line: str) -> None:
                stdout.write(f"{line}\n")

            return int(
                wizard_mod.run_installer(
                    passthrough,
                    output_fn=_emit_line,
                    home_override=home_override,
                )
            )
        if hasattr(wizard_mod, "main"):
            return int(wizard_mod.main(passthrough))
    except ImportError as exc:
        _emit(
            {"ok": False, "error": f"Installer wizard module unavailable: {exc}"},
            as_json=True,
            stdout=stdout,
        )
        return 1
    _emit(
        {"ok": False, "error": "Installer wizard entrypoint not found."},
        as_json=True,
        stdout=stdout,
    )
    return 1


def cmd_update(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """First-class `tqr update` (--dry-run default, --apply, --check, --with-live-hosts, --json)."""
    as_json = bool(getattr(args, "json", False))
    apply_flag = bool(getattr(args, "apply", False))
    check_only = bool(getattr(args, "check", False))
    dry_run = bool(getattr(args, "dry_run", False)) or (not apply_flag) or check_only
    with_live_hosts = bool(getattr(args, "with_live_hosts", False))
    validate_agy = not bool(getattr(args, "no_agy_validate", False))
    profile_arg = getattr(args, "profile", None) or config.active_profile

    try:
        from tqr.installer.updater import run_update

        result = run_update(
            config,
            profile=str(profile_arg) if profile_arg else None,
            dry_run=dry_run,
            check_only=check_only,
            with_live_hosts=with_live_hosts,
            validate_agy=validate_agy,
            registry=registry,
        )
    except Exception as exc:
        _emit(
            {"ok": False, "dry_run": dry_run, "mutated": False, "error": str(exc)},
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Update failed: {exc}"],
        )
        return 1

    payload = result.to_dict()
    status_label = (
        "UP_TO_DATE"
        if (result.ok and result.up_to_date and result.dry_run)
        else ("DRY_RUN" if result.dry_run else ("UPDATED" if result.ok else "ROLLED_BACK"))
    )
    human = [
        f"{config.identity.display_name} Update [{status_label}] (slug={result.slug}, "
        f"generation={result.generation or result.previous_generation})",
        f"  schema_migrated={result.schema_migrated} packs_refreshed={len(result.packs_refreshed)} "
        f"shims_refreshed={len(result.shims_refreshed)}",
        f"  planned_actions={', '.join(result.planned_actions)}",
    ]
    if result.error:
        human.append(f"  error={result.error}")
    _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
    return 0 if result.ok else 1


def cmd_config(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `config {show, get, set, validate}`."""
    action = args.config_action
    as_json = bool(getattr(args, "json", False))

    if action == "show":
        data = config.to_dict()
        human = [
            f"{config.identity.display_name} Effective Config (profile={config.active_profile}):",
            f"  config_dir: {config.config_dir}",
            f"  data_dir:   {config.data_dir}",
            f"  state_dir:  {config.state_dir}",
            f"  server:     port={config.server_port}",
            f"  batteries:  {len(config.enabled_batteries)} enabled",
        ]
        _emit(data, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "get":
        key_path = str(args.key)
        cursor: Any = config.raw
        found = True
        for part in key_path.split("."):
            if isinstance(cursor, dict) and part in cursor:
                cursor = cursor[part]
            else:
                found = False
                cursor = None
                break
        if not found:
            _emit(
                {"key": key_path, "found": False, "value": None},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Key not found: {key_path}"],
            )
            return 1
        _emit(
            {"key": key_path, "found": True, "value": cursor},
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"{key_path} = {cursor}"],
        )
        return 0

    if action == "set":
        key_path = str(args.key)
        parts = [p for p in key_path.split(".") if p]
        if not parts:
            _emit({"ok": False, "error": "Empty key path."}, as_json=True, stdout=stdout)
            return 1
        new_value = _parse_typed_value(str(args.value))
        doc = _read_config_toml(config)
        cursor = doc
        for part in parts[:-1]:
            nxt = cursor.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cursor[part] = nxt
            cursor = nxt
        old_value = cursor.get(parts[-1])
        cursor[parts[-1]] = new_value

        if args.dry_run:
            _emit(
                {
                    "dry_run": True,
                    "mutated": False,
                    "key": key_path,
                    "old_value": old_value,
                    "new_value": new_value,
                },
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"[dry-run] {key_path}: {old_value!r} -> {new_value!r}"],
            )
            return 0

        config_file = config.config_dir / "config.toml"
        tx = _commit_config_file_transaction(
            config,
            operation="config-set",
            target_file=config_file,
            content=_dump_toml(doc),
            description=f"Set {key_path} in config.toml",
            validate_schema=True,
            metadata={"key": key_path},
        )
        if not tx["committed"]:
            _emit(
                {
                    "ok": False,
                    "dry_run": False,
                    "mutated": False,
                    "rolled_back": tx["rolled_back"],
                    "key": key_path,
                    "error": tx["error"] or "Config validation failed; transaction rolled back.",
                },
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Rejected {key_path}: {tx['error']}"],
            )
            return 1

        _emit(
            {
                "dry_run": False,
                "mutated": True,
                "key": key_path,
                "old_value": old_value,
                "new_value": new_value,
                "path": str(config_file),
                "generation": tx["generation"],
                "merkle_root": tx["merkle_root"],
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Updated {key_path} = {new_value!r} in {config_file}"],
        )
        return 0

    if action == "validate":
        errors = validate_config_dir(config.config_dir)
        valid = len(errors) == 0
        payload = {
            "valid": valid,
            "config_dir": str(config.config_dir),
            "errors": errors,
        }
        human = (
            [f"Config valid: {config.config_dir}"]
            if valid
            else [f"Config invalid ({len(errors)} error(s)):", *[f"  - {e}" for e in errors]]
        )
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0 if valid else 1

    return 1


def cmd_pack(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `pack {list, add, link, unlink, update}`."""
    action = args.pack_action
    as_json = bool(getattr(args, "json", False))

    if action == "list":
        pack_states = registry.list_pack_states()
        packs = []
        for p in registry.list_packs():
            item = p.to_dict()
            item["state"] = pack_states.get(p.name, "active")
            packs.append(item)
        payload = {
            "pack_protocol": config.identity.pack_protocol,
            "accepted_protocols": list(config.identity.accepted_protocols),
            "packs": packs,
            "pack_states": pack_states,
            "total": len(packs),
        }
        human = [f"Discovered packs ({len(packs)}):"] + [
            f"  - {p['name']} ({p['version']}, tier={p['tier']}, state={p['state']}, protocol={p['protocol']})"
            for p in packs
        ]
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action in {"add", "link"}:
        source_path = Path(str(args.source)).expanduser().resolve()
        manifest_path = source_path / "pack.toml" if source_path.is_dir() else source_path
        try:
            info = load_pack_manifest(
                manifest_path,
                accepted_protocols=registry.accepted_protocols,
            )
        except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
            _emit(
                {"ok": False, "error": str(exc)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Pack validation failed: {exc}"],
            )
            return 1

        lock_doc = _read_packs_lock(config)
        existing_state = "active"
        for item in lock_doc.get("packs", []):
            if isinstance(item, dict) and item.get("name") == info.name:
                existing_state = str(item.get("state") or "active")
                break
        entries = [
            item
            for item in lock_doc.get("packs", [])
            if isinstance(item, dict) and item.get("name") != info.name
        ]
        record = {
            "name": info.name,
            "version": info.version,
            "tier": info.tier,
            "protocol": info.protocol,
            "path": str(info.path),
            "manifest_sha256": _sha256_file(manifest_path),
            "state": existing_state,
            "private_quarantined": info.private_quarantined,
            "allow_public_release": info.allow_public_release,
        }
        entries.append(record)
        lock_doc["packs"] = entries
        lock_doc["generated_at"] = _utc_now_z()

        if args.dry_run:
            _emit(
                {"dry_run": True, "mutated": False, "action": action, "pack": record},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"[dry-run] {action} pack {info.name} ({info.version})"],
            )
            return 0

        lock_file = config.config_dir / "packs.lock"
        tx = _commit_config_file_transaction(
            config,
            operation=f"pack-{action}",
            target_file=lock_file,
            content=_dump_toml(lock_doc),
            description=f"{action} pack {info.name} in packs.lock",
            validate_schema=False,
            metadata={"pack": info.name, "action": action},
        )
        if not tx["committed"]:
            _emit(
                {"ok": False, "mutated": False, "error": tx["error"]},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Failed to {action} pack {info.name}: {tx['error']}"],
            )
            return 1

        _emit(
            {
                "dry_run": False,
                "mutated": True,
                "action": action,
                "pack": record,
                "lockfile": str(lock_file),
                "generation": tx["generation"],
                "merkle_root": tx["merkle_root"],
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Registered pack {info.name} ({info.version}) in {lock_file}"],
        )
        return 0

    if action == "unlink":
        target_name = str(args.name)
        lock_doc = _read_packs_lock(config)
        before = [item for item in lock_doc.get("packs", []) if isinstance(item, dict)]
        after = [item for item in before if item.get("name") != target_name]
        removed = len(before) - len(after)
        lock_doc["packs"] = after
        lock_doc["generated_at"] = _utc_now_z()

        if args.dry_run:
            _emit(
                {"dry_run": True, "mutated": False, "name": target_name, "would_remove": removed},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"[dry-run] unlink pack {target_name} (matches={removed})"],
            )
            return 0

        lock_file = config.config_dir / "packs.lock"
        tx = _commit_config_file_transaction(
            config,
            operation="pack-unlink",
            target_file=lock_file,
            content=_dump_toml(lock_doc),
            description=f"Unlink pack {target_name} from packs.lock",
            validate_schema=False,
            metadata={"pack": target_name, "removed": removed},
        )
        if not tx["committed"]:
            _emit(
                {"ok": False, "mutated": False, "error": tx["error"]},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Failed to unlink pack {target_name}: {tx['error']}"],
            )
            return 1

        _emit(
            {
                "dry_run": False,
                "mutated": removed > 0,
                "name": target_name,
                "removed": removed,
                "generation": tx["generation"],
                "merkle_root": tx["merkle_root"],
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Unlinked pack {target_name} (removed={removed})"],
        )
        return 0

    if action == "update":
        lock_doc = _read_packs_lock(config)
        updated: list[str] = []
        target_filter = getattr(args, "name", None)
        for item in lock_doc.get("packs", []):
            if not isinstance(item, dict):
                continue
            if target_filter and item.get("name") != target_filter:
                continue
            pack_dir = Path(str(item.get("path", "")))
            manifest = pack_dir / "pack.toml"
            if manifest.is_file():
                item["manifest_sha256"] = _sha256_file(manifest)
                updated.append(str(item.get("name")))
        lock_doc["generated_at"] = _utc_now_z()

        if args.dry_run:
            _emit(
                {"dry_run": True, "mutated": False, "would_update": updated},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"[dry-run] update {len(updated)} pack lock digest(s)"],
            )
            return 0

        lock_file = config.config_dir / "packs.lock"
        tx = _commit_config_file_transaction(
            config,
            operation="pack-update",
            target_file=lock_file,
            content=_dump_toml(lock_doc),
            description=f"Update {len(updated)} pack manifest digest(s) in packs.lock",
            validate_schema=False,
            metadata={"updated": updated},
        )
        if not tx["committed"]:
            _emit(
                {"ok": False, "mutated": False, "error": tx["error"]},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Failed to update packs.lock: {tx['error']}"],
            )
            return 1

        _emit(
            {
                "dry_run": False,
                "mutated": True,
                "updated": updated,
                "generation": tx["generation"],
                "merkle_root": tx["merkle_root"],
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Updated {len(updated)} pack lock digest(s)"],
        )
        return 0

    return 1


def cmd_plugin(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `plugin {list, catalog, search, install, activate, deactivate, update, uninstall}`."""
    from tqr.plugins.manager import (
        activate_plugin,
        deactivate_plugin,
        discover_catalog,
        install_plugin,
        list_plugins,
        search_catalog,
        uninstall_plugin,
        update_plugin,
    )

    action = str(args.plugin_action)
    as_json = bool(getattr(args, "json", False))
    dry_run = bool(getattr(args, "dry_run", False)) and not bool(getattr(args, "apply", False))
    with_live_hosts = bool(getattr(args, "with_live_hosts", False))

    if action == "list":
        payload = list_plugins(config, registry=registry)
        human = [
            f"Plugins ({payload['active_count']} active / {payload['installed_count']} installed / {payload['total']} total):"
        ] + [
            f"  [{item['status']:<13}] {item['name']} ({item['version']}, {item['tier']})"
            for item in payload["plugins"]
        ]
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "catalog":
        tier_filter = getattr(args, "tier", None)
        if tier_filter:
            payload = search_catalog(config, query="", tier=tier_filter)
            items = payload["results"]
        else:
            payload = discover_catalog(config)
            items = payload["plugins"]
        human = [f"Catalog Plugins ({len(items)}):"] + [
            f"  - {item['name']} ({item['version']}, {item['tier']}): {item['description']}"
            for item in items
        ]
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "search":
        payload = search_catalog(
            config,
            query=str(getattr(args, "query", "") or ""),
            tier=getattr(args, "tier", None),
        )
        human = [f"Search Results ({payload['total']}):"] + [
            f"  - {item['name']} ({item['version']}, {item['tier']}): {item['description']}"
            for item in payload["results"]
        ]
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "install":
        res = install_plugin(
            config,
            str(args.source),
            version=getattr(args, "version", None),
            ref=getattr(args, "ref", None),
            expected_sha256=getattr(args, "sha256", None),
            link=bool(getattr(args, "link", False)),
            activate=not bool(getattr(args, "no_activate", False)),
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
        )
        _emit(
            res,
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Plugin install ({args.source}): {'OK' if res.get('ok') else 'FAILED'}"
                + (f" — {res.get('error')}" if res.get("error") else "")
            ],
        )
        return 0 if res.get("ok") else 1

    if action == "activate":
        res = activate_plugin(
            config,
            str(args.name),
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
        )
        _emit(
            res,
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Plugin activate ({args.name}): {'OK' if res.get('ok') else 'FAILED'}"
                + (f" — {res.get('error')}" if res.get("error") else "")
            ],
        )
        return 0 if res.get("ok") else 1

    if action == "deactivate":
        res = deactivate_plugin(
            config,
            str(args.name),
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
        )
        _emit(
            res,
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Plugin deactivate ({args.name}): {'OK' if res.get('ok') else 'FAILED'}"
                + (f" — {res.get('error')}" if res.get("error") else "")
            ],
        )
        return 0 if res.get("ok") else 1

    if action == "update":
        res = update_plugin(
            config,
            name=getattr(args, "name", None),
            all_plugins=bool(getattr(args, "all_plugins", False)),
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
        )
        _emit(
            res,
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Plugin update: {'OK' if res.get('ok') else 'FAILED'}"
                + (f" — {res.get('error')}" if res.get("error") else "")
            ],
        )
        return 0 if res.get("ok") else 1

    if action == "uninstall":
        res = uninstall_plugin(
            config,
            str(args.name),
            purge_state=bool(getattr(args, "purge_state", False)),
            with_live_hosts=with_live_hosts,
            dry_run=dry_run,
        )
        _emit(
            res,
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Plugin uninstall ({args.name}): {'OK' if res.get('ok') else 'FAILED'}"
                + (f" — {res.get('error')}" if res.get("error") else "")
            ],
        )
        return 0 if res.get("ok") else 1

    return 1


def cmd_battery(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `battery {list, enable, disable}` over dynamically discovered starter batteries."""
    from tqr.installer.presets import BATTERY_ID_RE

    action = args.battery_action
    as_json = bool(getattr(args, "json", False))
    catalog = _public_batteries(config)
    enabled = list(config.enabled_batteries)

    if action == "list":
        enabled_set = set(enabled)
        items = [{"id": bid, "enabled": bid in enabled_set} for bid in catalog]
        payload = {
            "batteries": items,
            "total": len(items),
            "enabled_count": sum(1 for item in items if item["enabled"]),
        }
        human = [f"Starter Batteries ({payload['enabled_count']}/{payload['total']} enabled):"] + [
            f"  [{'x' if item['enabled'] else ' '}] {item['id']}" for item in items
        ]
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    battery_id = str(args.battery_id)
    if not BATTERY_ID_RE.fullmatch(battery_id) or (catalog and battery_id not in set(catalog)):
        _emit(
            {
                "ok": False,
                "error": f"Rejected unknown or non-public battery id: {battery_id}",
                "allowed": list(catalog),
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Rejected battery id {battery_id!r}: not in public starter catalog."],
        )
        return 1

    doc = _read_config_toml(config)
    batteries_tbl = doc.setdefault("batteries", {})
    current_enabled = [str(item) for item in batteries_tbl.get("enabled", enabled)]

    if action == "enable":
        if battery_id not in current_enabled:
            current_enabled.append(battery_id)
    elif action == "disable":
        current_enabled = [item for item in current_enabled if item != battery_id]

    batteries_tbl["enabled"] = current_enabled
    if args.dry_run:
        _emit(
            {
                "dry_run": True,
                "mutated": False,
                "action": action,
                "battery_id": battery_id,
                "resulting_enabled": current_enabled,
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"[dry-run] battery {action} {battery_id}"],
        )
        return 0

    config_file = config.config_dir / "config.toml"
    tx = _commit_config_file_transaction(
        config,
        operation=f"battery-{action}",
        target_file=config_file,
        content=_dump_toml(doc),
        description=f"{action} battery {battery_id} in config.toml",
        validate_schema=True,
        metadata={"battery_id": battery_id, "action": action},
    )
    if not tx["committed"]:
        _emit(
            {
                "ok": False,
                "dry_run": False,
                "mutated": False,
                "rolled_back": tx["rolled_back"],
                "action": action,
                "battery_id": battery_id,
                "error": tx["error"] or "Battery update failed schema validation.",
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Battery {action} {battery_id} rejected: {tx['error']}"],
        )
        return 1

    _emit(
        {
            "dry_run": False,
            "mutated": True,
            "action": action,
            "battery_id": battery_id,
            "enabled": current_enabled,
            "generation": tx["generation"],
            "merkle_root": tx["merkle_root"],
        },
        as_json=as_json,
        stdout=stdout,
        human_lines=[f"Battery {battery_id} {action}d in {config_file}"],
    )
    return 0


def cmd_paths(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `paths {show, relocate}`."""
    action = args.paths_action
    as_json = bool(getattr(args, "json", False))

    if action == "show":
        paths_map = {
            "umbrella_src_dir": str(config.umbrella_src_dir),
            "core_dir": str(config.core_dir),
            "genesis_dir": str(config.genesis_dir),
            "packs_dir": str(config.packs_dir),
            "config_dir": str(config.config_dir),
            "data_dir": str(config.data_dir),
            "state_dir": str(config.state_dir),
            "cache_dir": str(config.cache_dir),
            "workflows_dir": str(config.workflows_dir),
            "vaults_dir": str(config.vaults_dir),
            "packs_search_paths": [str(p) for p in config.packs_search_paths],
            "legacy_ai_path": str(config.legacy_ai_path),
        }
        human = [f"{k}: {v}" for k, v in paths_map.items()]
        _emit(paths_map, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "relocate":
        key = str(args.key)
        dest = Path(str(args.destination)).expanduser()
        try:
            from tqr.lifecycle import relocate_paths

            result = relocate_paths(
                config.config_dir,
                key,
                dest,
                dry_run=bool(args.dry_run),
            )
            _emit(
                {"ok": True, "dry_run": bool(args.dry_run), "result": _to_jsonable(result)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Relocate {key} -> {dest} (dry_run={args.dry_run})"],
            )
            return 0
        except ImportError as exc:
            _emit(
                {"ok": False, "error": f"Lifecycle relocate engine unavailable: {exc}"},
                as_json=as_json,
                stdout=stdout,
            )
            return 1
        except Exception as exc:
            _emit(
                {"ok": False, "error": str(exc)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Path relocation failed: {exc}"],
            )
            return 1

    return 1


def cmd_rebrand(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `rebrand --to <slug> [--dry-run]`."""
    as_json = bool(getattr(args, "json", False))
    try:
        target_slug = validate_slug(str(args.to))
    except ValueError as exc:
        _emit(
            {"ok": False, "error": str(exc)},
            as_json=as_json,
            stdout=stdout,
            human_lines=[str(exc)],
        )
        return 1

    try:
        from tqr.lifecycle import rebrand

        result = rebrand(
            config.config_dir,
            target_slug,
            new_display_name=getattr(args, "display_name", None),
            dry_run=bool(args.dry_run),
        )
        _emit(
            {
                "ok": True,
                "from_slug": config.identity.slug,
                "to_slug": target_slug,
                "dry_run": bool(args.dry_run),
                "result": _to_jsonable(result),
            },
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Rebrand {config.identity.slug} -> {target_slug} (dry_run={args.dry_run})"
            ],
        )
        return 0
    except ImportError as exc:
        _emit(
            {"ok": False, "error": f"Lifecycle rebrand engine unavailable: {exc}"},
            as_json=as_json,
            stdout=stdout,
        )
        return 1
    except Exception as exc:
        _emit(
            {"ok": False, "error": str(exc)},
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Rebrand failed: {exc}"],
        )
        return 1


def cmd_os(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `os {status, install, migrate, update, backup, rollback, switch-profile}`."""
    action = args.os_action
    as_json = bool(getattr(args, "json", False))
    dry_run = bool(getattr(args, "dry_run", False))

    if action == "status":
        status_doc = {
            "slug": config.identity.slug,
            "display_name": config.identity.display_name,
            "active_profile": config.active_profile,
            "current_generation": _current_generation(config.state_dir),
            "preserve_legacy_ai": config.preserve_legacy_ai,
            "legacy_ai_path": str(config.legacy_ai_path),
            "server_port": config.server_port,
            "kernel": _kernel_backend_name(),
        }
        human = [
            f"{config.identity.display_name} OS Status:",
            f"  profile:            {status_doc['active_profile']}",
            f"  current_generation: {status_doc['current_generation']}",
            f"  server_port:        {status_doc['server_port']}",
            f"  preserve_legacy_ai: {status_doc['preserve_legacy_ai']}",
        ]
        _emit(status_doc, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "switch-profile":
        profile_name = str(args.profile_name)
        try:
            from tqr.lifecycle import switch_profile

            outcome = switch_profile(
                config.config_dir,
                profile_name,
                state_dir=config.state_dir,
                dry_run=dry_run,
            )
            _emit(
                {
                    "ok": True,
                    "action": action,
                    "profile": profile_name,
                    "dry_run": dry_run,
                    "preserve_legacy_ai": True,
                    "result": _to_jsonable(outcome),
                },
                as_json=as_json,
                stdout=stdout,
                human_lines=[
                    f"Switched profile to {profile_name} (dry_run={dry_run}, preserve_legacy_ai=True)"
                ],
            )
            return 0
        except Exception as exc:
            _emit(
                {"ok": False, "action": action, "error": str(exc)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"Profile switch failed: {exc}"],
            )
            return 1

    if action == "backup":
        try:
            from tqr.lifecycle import create_backup_snapshot

            outcome = create_backup_snapshot(
                config.config_dir,
                config.state_dir,
                dry_run=dry_run,
            )
            _emit(
                {"ok": True, "action": action, "dry_run": dry_run, "result": _to_jsonable(outcome)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"os backup (dry_run={dry_run}): {outcome.get('backup_id')}"],
            )
            return 0
        except Exception as exc:
            _emit(
                {"ok": False, "action": action, "error": str(exc)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"os backup failed: {exc}"],
            )
            return 1

    if action == "rollback":
        try:
            from tqr.lifecycle import rollback_generation

            outcome = rollback_generation(
                config.state_dir,
                target=getattr(args, "to", None),
                dry_run=dry_run,
            )
            _emit(
                {"ok": True, "action": action, "dry_run": dry_run, "result": _to_jsonable(outcome)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[
                    f"os rollback (dry_run={dry_run}): -> {outcome.get('target_generation')}"
                ],
            )
            return 0
        except Exception as exc:
            if dry_run:
                _emit(
                    {
                        "ok": True,
                        "action": action,
                        "dry_run": True,
                        "mutated": False,
                        "note": str(exc),
                    },
                    as_json=as_json,
                    stdout=stdout,
                    human_lines=[f"[dry-run] os rollback preview: {exc}"],
                )
                return 0
            _emit(
                {"ok": False, "action": action, "error": str(exc)},
                as_json=as_json,
                stdout=stdout,
                human_lines=[f"os rollback failed: {exc}"],
            )
            return 1

    if dry_run:
        plan_preview = {
            "ok": True,
            "action": action,
            "dry_run": True,
            "mutated": False,
            "current_generation": _current_generation(config.state_dir),
            "state_dir": str(config.state_dir),
            "target": getattr(args, "to", None),
        }
        _emit(
            plan_preview,
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"[dry-run] os {action} planned (state_dir={config.state_dir}, mutated=False)"
            ],
        )
        return 0

    try:
        from tqr.lifecycle import ExecutionPlan, TransactionEngine

        plan = ExecutionPlan(
            operation=action,
            slug=config.identity.slug,
            display_name=config.identity.display_name,
            config_dir=config.config_dir,
            state_dir=config.state_dir,
            metadata={"profile": config.active_profile},
        )
        engine = TransactionEngine(
            state_dir=config.state_dir,
            config_dir=config.config_dir,
            slug=config.identity.slug,
            display_name=config.identity.display_name,
        )
        res = engine.execute(plan, dry_run=False, create_generation=True)
        _emit(
            {"ok": res.committed, "action": action, "dry_run": False, "result": _to_jsonable(res)},
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"os {action} completed (generation={res.generation})."],
        )
        return 0 if res.committed else 1
    except Exception as exc:
        _emit(
            {"ok": False, "action": action, "error": str(exc)},
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"os {action} failed: {exc}"],
        )
        return 1


def cmd_adapt(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Transactionally project active packs' assets, skills-lock.json, MCP, and hooks."""
    as_json = bool(getattr(args, "json", False))
    dry_run = bool(getattr(args, "dry_run", False))
    requested_host = getattr(args, "host", None)
    apply_live_hosts = bool(getattr(args, "apply_live_hosts", False))
    host_root_override = getattr(args, "host_root", None)

    enabled_hosts = list(
        config.raw.get("host_adapters", {}).get("enabled", ["antigravity", "claude-code", "cursor"])
    )
    targets = [requested_host] if requested_host else enabled_hosts
    valid_targets = [h for h in targets if h in _DEFAULT_HOST_ADAPTERS]

    pack_assets = [
        item for item in registry.pm.hook.register_host_assets() if isinstance(item, dict)
    ]

    try:
        from tqr.installer.planner import adapt_workspace

        adapt_result = adapt_workspace(
            config,
            registry,
            hosts=valid_targets,
            host_root=host_root_override,
            apply_live_hosts=apply_live_hosts,
            dry_run=dry_run,
        )
    except Exception as exc:
        _emit(
            {"ok": False, "dry_run": dry_run, "mutated": False, "error": str(exc)},
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Host adapter update failed: {exc}"],
        )
        return 1

    mutated = bool(adapt_result.get("mutated", False))
    plan_items = list(adapt_result.get("hosts", []))
    counts = dict(adapt_result.get("counts", {}))
    payload: dict[str, Any] = {
        "ok": True,
        "dry_run": dry_run,
        "mutated": mutated,
        "hosts": plan_items,
        "host_root": adapt_result.get("host_root"),
        "data_dir": adapt_result.get("data_dir"),
        "skills_lock_path": adapt_result.get("skills_lock_path"),
        "mcp_config_path": adapt_result.get("mcp_config_path"),
        "hooks_json_path": adapt_result.get("hooks_json_path"),
        "agy_plugin_dir": adapt_result.get("agy_plugin_dir"),
        "agy_staged_plugin_dir": adapt_result.get("agy_staged_plugin_dir"),
        "kilo_modes_path": adapt_result.get("kilo_modes_path"),
        "projected": adapt_result.get("projected", {}),
        "counts": counts,
        "pack_assets_count": len(pack_assets),
        "result": adapt_result,
    }
    human = [
        f"Host Adapter Plan ({len(plan_items)} host(s), dry_run={dry_run}, mutated={mutated}):",
        f"  projected: skills={counts.get('skills', 0)}, rules={counts.get('rules', 0)}, "
        f"agents={counts.get('agents', 0)}, workflows={counts.get('workflows', 0)}",
        *[
            f"  - {item['host']}: ns={item['plugin_namespace']} mcp={item['mcp_server']}"
            for item in plan_items
        ],
    ]
    _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
    return 0


def cmd_gate0(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Scan text or file(s) against Gate-0 core invariants and dynamic pack rules."""
    from tqr.hooks import runner as hook_runner
    from tqr.hooks.middleware import (
        _is_code_only_violation,
        _is_doc_or_test_target,
        _rule_applies_to_hook_context,
        _targets_public_publish_asset,
    )
    from tqr.protocols.gate0 import scan_files_batch, scan_text

    as_json = bool(getattr(args, "json", False))
    allow_loopback = bool(getattr(args, "allow_loopback", False))
    extra_rules = [
        rule
        for rule in hook_runner.collect_dynamic_gate0_rules(registry)
        if not callable(rule)
    ]

    violations_by_source: list[dict[str, Any]] = []
    if getattr(args, "text", None) is not None:
        hits = scan_text(
            str(args.text),
            allow_loopback=allow_loopback,
            extra_rules=extra_rules or None,
        )
        for hit in hits:
            violations_by_source.append({"source": "<text>", **_to_jsonable(hit)})
    else:
        target = Path(str(args.target or ".")).expanduser()
        files: list[Path] = []
        allowed_exts = {".py", ".md", ".toml", ".yaml", ".yml", ".json", ".js", ".html"}
        if target.is_file():
            files = [target]
        elif target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target):
                dirnames[:] = [
                    d for d in sorted(dirnames) if d not in {".git", "__pycache__"}
                ]
                dir_p = Path(dirpath)
                for fname in sorted(filenames):
                    cand = dir_p / fname
                    if cand.suffix in allowed_exts and cand.is_file():
                        files.append(cand)
            files.sort()

        batch_items: list[tuple[Path, bool]] = []
        scoped_rules_list: list[list[Any] | None] = []
        path_meta: list[tuple[Path, str, bool]] = []
        for file_path in files:
            path_posix = file_path.as_posix()
            scoped_rules = [
                rule
                for rule in extra_rules
                if _rule_applies_to_hook_context(
                    rule,
                    event_name="PreToolUse",
                    tool_name="write_file",
                    target_paths=[path_posix],
                    command_text="",
                    mcp_tool_name="",
                )
            ]
            file_allow_loopback = (
                True
                if allow_loopback
                else (not _targets_public_publish_asset({"Path": path_posix}))
            )
            batch_items.append((file_path, file_allow_loopback))
            scoped_rules_list.append(scoped_rules or None)
            path_meta.append((file_path, path_posix, file_allow_loopback))

        batch_results = scan_files_batch(
            batch_items,
            extra_rules_per_file=scoped_rules_list,
        )
        for (file_path, path_posix, file_allow_loopback), (read_ok, hits) in zip(
            path_meta, batch_results, strict=True
        ):
            if not read_ok or not hits:
                continue
            is_doc_or_test = _is_doc_or_test_target([path_posix])
            for hit in hits:
                hit_dict = _to_jsonable(hit)
                if is_doc_or_test and _is_code_only_violation(hit_dict) and (
                    file_allow_loopback
                    or str(hit_dict.get("rule_id", "")).upper() != "RULE_13_NO_LOCALHOST"
                ):
                    continue
                violations_by_source.append({"source": str(file_path), **hit_dict})

    passed = len(violations_by_source) == 0
    payload = {
        "passed": passed,
        "violation_count": len(violations_by_source),
        "violations": violations_by_source,
    }
    human = (
        ["Gate-0 PASS (0 violations)"]
        if passed
        else [
            f"Gate-0 FAIL ({len(violations_by_source)} violation(s)):",
            *[
                f"  - {v['source']}: [{v.get('rule_id')}] {v.get('message')}"
                for v in violations_by_source[:50]
            ],
        ]
    )
    _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
    return 0 if passed else 1


def cmd_publish_audit(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Delegate to `tqr.lifecycle.run_publish_audit` 5-layer zero-leakage firewall."""
    as_json = bool(getattr(args, "json", False))
    target = Path(str(args.target or ".")).expanduser().resolve()
    strict = bool(getattr(args, "strict", False))
    require_allowlist = getattr(args, "require_allowlist", None)

    try:
        from tqr.lifecycle import run_publish_audit

        if require_allowlist is None:
            report = run_publish_audit(target, strict=strict)
        else:
            report = run_publish_audit(
                target, strict=strict, require_allowlist=bool(require_allowlist)
            )
    except ImportError as exc:
        _emit(
            {"passed": False, "error": f"publish_audit module unavailable: {exc}"},
            as_json=as_json,
            stdout=stdout,
        )
        return 1
    except Exception as exc:
        _emit(
            {"passed": False, "error": str(exc)},
            as_json=as_json,
            stdout=stdout,
        )
        return 1

    data = _to_jsonable(report)
    passed = bool(
        data.get("passed", False)
        if isinstance(data, dict)
        else getattr(report, "passed", False)
    )
    human = [
        f"Publish Audit ({target}): {'PASS' if passed else 'FAIL'} (strict={strict})",
    ]
    if isinstance(data, dict) and data.get("findings"):
        for finding in data["findings"][:30]:
            human.append(f"  - {finding}")
    _emit(data, as_json=as_json, stdout=stdout, human_lines=human)
    return 0 if passed else 1


def cmd_ofs_validate(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Validate an Open Factory Spec (`ofs/v1`) `factory.yaml` file."""
    from tqr.protocols.ofs import validate_ofs_document

    as_json = bool(getattr(args, "json", False))
    target = Path(str(getattr(args, "path", "factory.yaml"))).expanduser().resolve()
    report = validate_ofs_document(target)
    valid = bool(report.get("valid", False))
    human = [
        f"OFS Validate ({target}): {'PASS' if valid else 'FAIL'} "
        f"(format={report.get('schema_format')}, "
        f"private_quarantined={report.get('private_quarantined')}, "
        f"allow_public_release={report.get('allow_public_release')})",
        *[f"  - ERROR: {err}" for err in report.get("errors", [])],
        *[f"  - WARN: {warn}" for warn in report.get("warnings", [])],
    ]
    _emit(report, as_json=as_json, stdout=stdout, human_lines=human)
    return 0 if valid else 1


def cmd_mcp(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Delegate to `tqr.mcp.server:main`."""
    from tqr.mcp import server as mcp_server_mod

    mcp_args = list(getattr(args, "mcp_args", []) or [])
    return mcp_server_mod.main(mcp_args, stdout=stdout, config=config, registry=registry)


def cmd_hook(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Delegate to `tqr.hooks.runner:main`."""
    from tqr.hooks import runner as hook_runner

    hook_args = list(getattr(args, "hook_args", []) or [])
    return hook_runner.main(hook_args, stdout=stdout, config=config, registry=registry)


def cmd_serve(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Launch white-labeled `<Display Name> OS` FastAPI server via uvicorn."""
    host = str(args.host or config.server_host)
    port = int(args.port if args.port is not None else config.server_port)

    if host not in ALLOWED_LOOPBACK_HOSTS and not bool(getattr(args, "allow_non_loopback", False)):
        _emit(
            {
                "ok": False,
                "error": (
                    f"Refusing non-loopback bind host {host!r} without --allow-non-loopback."
                ),
            },
            as_json=True,
            stdout=stdout,
        )
        return 1

    if getattr(args, "dry_run", False):
        _emit(
            {
                "ok": True,
                "dry_run": True,
                "service": f"{config.identity.display_name} Cognitive OS & Governance Server",
                "host": host,
                "port": port,
            },
            as_json=True,
            stdout=stdout,
        )
        return 0

    import uvicorn

    from tqr.server.app import create_app

    app = create_app(config=config, registry=registry)
    uvicorn.run(app, host=host, port=port, log_level=str(args.log_level))
    return 0


def cmd_logs(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `logs {tail, search, stats, export, record, prune}`."""
    from tqr.observability.exporter import export_records
    from tqr.observability.formatter import format_log_line_ansi, format_logs_ansi, should_use_color
    from tqr.observability.store import ObservabilityStore

    action = str(args.logs_action)
    as_json = bool(getattr(args, "json", False))
    color_mode = str(getattr(args, "color", "auto") or "auto")
    use_color = should_use_color(color_mode, stream=stdout)
    store = ObservabilityStore(config.state_dir)

    if action == "tail":
        entries = store.query_logs(
            level=getattr(args, "level", None),
            service=getattr(args, "service", None),
            component=getattr(args, "component", None),
            trace_id=getattr(args, "trace_id", None),
            since=getattr(args, "since", None),
            limit=int(getattr(args, "limit", 50)),
        )
        payload = {"total": len(entries), "logs": entries}
        _emit(
            payload,
            as_json=as_json,
            stdout=stdout,
            human_lines=[format_logs_ansi(entries, color=use_color)],
        )
        return 0

    if action == "search":
        q = getattr(args, "query", None) or getattr(args, "query_pos", None) or ""
        entries = store.query_logs(
            query=str(q) if q else None,
            level=getattr(args, "level", None),
            service=getattr(args, "service", None),
            trace_id=getattr(args, "trace_id", None),
            since=getattr(args, "since", None),
            limit=int(getattr(args, "limit", 50)),
        )
        payload = {"query": str(q), "total": len(entries), "logs": entries}
        _emit(
            payload,
            as_json=as_json,
            stdout=stdout,
            human_lines=[format_logs_ansi(entries, color=use_color)],
        )
        return 0

    if action == "stats":
        stats = store.log_stats()
        human = [
            f"Log Statistics: total={stats['total']} size={stats['db_size_bytes']}B "
            f"wal={stats['journal_mode']} fts5={stats['fts5_enabled']}",
            f"  by_level:   {stats['by_level']}",
            f"  by_service: {stats['by_service']}",
        ]
        _emit(stats, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "export":
        entries = store.query_logs(
            query=getattr(args, "query", None),
            level=getattr(args, "level", None),
            service=getattr(args, "service", None),
            trace_id=getattr(args, "trace_id", None),
            since=getattr(args, "since", None),
            limit=int(getattr(args, "limit", 500)),
        )
        exported = export_records(
            entries,
            fmt=str(getattr(args, "format", "json")),
            kind="logs",
            output_path=getattr(args, "output", None),
            metadata={"slug": config.identity.slug},
        )
        if as_json:
            _emit(exported, as_json=True, stdout=stdout)
        elif exported["output_path"]:
            stdout.write(
                f"Exported {exported['count']} log record(s) as {exported['format']} -> "
                f"{exported['output_path']} (sha256={exported['sha256'][:12]})\n"
            )
        else:
            stdout.write(str(exported["content"]))
        return 0

    if action == "record":
        ctx_raw = getattr(args, "context", None)
        ctx_dict: dict[str, Any] = {}
        if ctx_raw:
            try:
                parsed = json.loads(str(ctx_raw))
                ctx_dict = parsed if isinstance(parsed, dict) else {"value": parsed}
            except json.JSONDecodeError:
                ctx_dict = {"raw": str(ctx_raw)}
        rec = store.log_event(
            str(args.message),
            level=str(getattr(args, "level", "INFO")),
            service=str(getattr(args, "service", "core")),
            component=str(getattr(args, "component", "cli")),
            trace_id=str(getattr(args, "trace_id", "")),
            event_code=str(getattr(args, "event_code", "")),
            duration_ms=getattr(args, "duration_ms", None),
            context=ctx_dict,
        )
        _emit(
            {"ok": True, "record": rec},
            as_json=as_json,
            stdout=stdout,
            human_lines=[format_log_line_ansi(rec, color=use_color)],
        )
        return 0

    if action == "prune":
        res = store.prune_logs(
            max_rows=int(getattr(args, "max_rows", 100000)),
            max_age_days=int(getattr(args, "max_age_days", 30)),
        )
        _emit(
            {"ok": True, **res},
            as_json=as_json,
            stdout=stdout,
            human_lines=[
                f"Pruned {res['pruned_total']} log entries (remaining={res['remaining']})."
            ],
        )
        return 0

    return 1


def cmd_services(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `services {list, status, check, repair, enable, disable}`."""
    from tqr.observability.formatter import format_service_table_ansi, should_use_color
    from tqr.observability.services import check_all_services, repair_services
    from tqr.plugins.manager import activate_plugin, deactivate_plugin

    action = str(args.services_action)
    as_json = bool(getattr(args, "json", False))
    color_mode = str(getattr(args, "color", "auto") or "auto")
    use_color = should_use_color(color_mode, stream=stdout)

    if action in {"list", "status", "check"}:
        report = check_all_services(
            config,
            registry,
            state_filter=getattr(args, "state", None),
            persist=True,
        )
        svc_filter = getattr(args, "service", None)
        if svc_filter:
            filtered = [s for s in report["services"] if s["service_id"] == svc_filter]
            report["services"] = filtered
            report["total"] = len(filtered)
        table = format_service_table_ansi(
            report["services"],
            color=use_color,
            counts_by_state=report["counts_by_state"],
        )
        _emit(report, as_json=as_json, stdout=stdout, human_lines=[table])
        return 0 if report["ok"] else 1

    if action == "repair":
        dry_run = bool(getattr(args, "dry_run", False)) or not bool(getattr(args, "apply", False))
        res = repair_services(
            config,
            registry,
            service_id=getattr(args, "service", None),
            repair_all=bool(getattr(args, "repair_all", False)) or not bool(getattr(args, "service", None)),
            dry_run=dry_run,
        )
        human = [
            f"Service Repair (dry_run={dry_run}): attempted={res['attempted']} "
            f"repaired={len(res['repaired'])} failed={len(res['failed'])}",
            *[
                f"  - {item['service_id']}: {item['strategy']} -> {'OK' if item['success'] else 'FAIL'}"
                for item in res["results"]
            ],
        ]
        _emit(res, as_json=as_json, stdout=stdout, human_lines=human)
        return 0 if res["ok"] else 1

    if action in {"enable", "disable"}:
        sid = str(getattr(args, "service", None) or getattr(args, "service_pos", None) or "").strip()
        if not sid:
            _emit(
                {"ok": False, "error": "Provide a service id (for example: plugin:<name>)."},
                as_json=as_json,
                stdout=stdout,
                human_lines=["Missing service id."],
            )
            return 1
        plugin_name = sid.split(":", 1)[1] if sid.startswith("plugin:") else sid
        dry_run = bool(getattr(args, "dry_run", False)) or not bool(getattr(args, "apply", False))
        res = (
            activate_plugin(config, plugin_name, dry_run=dry_run)
            if action == "enable"
            else deactivate_plugin(config, plugin_name, dry_run=dry_run)
        )
        _emit(
            res,
            as_json=as_json,
            stdout=stdout,
            human_lines=[f"Service {action} ({sid}): {'OK' if res.get('ok') else 'FAILED'}"],
        )
        return 0 if res.get("ok") else 1

    return 1


def cmd_audit_log(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `audit-log {list, verify, export}`."""
    from tqr.observability.exporter import export_records
    from tqr.observability.formatter import format_audit_ansi, should_use_color
    from tqr.observability.store import ObservabilityStore

    action = str(args.audit_action)
    as_json = bool(getattr(args, "json", False))
    color_mode = str(getattr(args, "color", "auto") or "auto")
    use_color = should_use_color(color_mode, stream=stdout)
    store = ObservabilityStore(config.state_dir)

    if action == "list":
        entries = store.query_audit(
            actor=getattr(args, "actor", None),
            action=getattr(args, "action", None),
            category=getattr(args, "category", None),
            outcome=getattr(args, "outcome", None),
            limit=int(getattr(args, "limit", 50)),
        )
        _emit(
            {"total": len(entries), "records": entries},
            as_json=as_json,
            stdout=stdout,
            human_lines=[format_audit_ansi(entries, color=use_color)],
        )
        return 0

    if action == "verify":
        res = store.verify_audit_chain()
        human = [
            f"Audit Chain Verification: {'VALID' if res['valid'] else 'TAMPERED'} "
            f"(total={res['total']}, tip={str(res['tip_hash'])[:16]})",
            *[f"  - {err}" for err in res["errors"]],
        ]
        _emit(res, as_json=as_json, stdout=stdout, human_lines=human)
        return 0 if res["valid"] else 1

    if action == "export":
        entries = store.query_audit(
            actor=getattr(args, "actor", None),
            action=getattr(args, "action", None),
            category=getattr(args, "category", None),
            limit=int(getattr(args, "limit", 500)),
            ascending=True,
        )
        exported = export_records(
            entries,
            fmt=str(getattr(args, "format", "json")),
            kind="audit",
            output_path=getattr(args, "output", None),
            metadata={"slug": config.identity.slug},
        )
        if as_json:
            _emit(exported, as_json=True, stdout=stdout)
        elif exported["output_path"]:
            stdout.write(
                f"Exported {exported['count']} audit record(s) as {exported['format']} -> "
                f"{exported['output_path']} (sha256={exported['sha256'][:12]})\n"
            )
        else:
            stdout.write(str(exported["content"]))
        return 0

    return 1


def cmd_heal(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `heal [--service ID] [--dry-run] [--apply] [--json]`."""
    from tqr.observability.services import repair_services

    as_json = bool(getattr(args, "json", False))
    dry_run = bool(getattr(args, "dry_run", False)) or not bool(getattr(args, "apply", False))
    svc_id = getattr(args, "service", None)
    res = repair_services(
        config,
        registry,
        service_id=svc_id,
        repair_all=svc_id is None,
        dry_run=dry_run,
    )
    human = [
        f"Self-Heal (dry_run={dry_run}): attempted={res['attempted']} "
        f"repaired={len(res['repaired'])} failed={len(res['failed'])}",
        *[
            f"  - {item['service_id']}: {item['strategy']} -> {'OK' if item['success'] else 'FAIL'}"
            for item in res["results"]
        ],
    ]
    _emit(res, as_json=as_json, stdout=stdout, human_lines=human)
    return 0 if res["ok"] else 1


def cmd_evolve(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `evolve {status, simulate, epistasis, tinbergen, lineage, export}`."""
    from tqr.evolution.homeostasis import (
        EvolutionStore,
        evaluate_homeostasis,
        export_evolution_report,
        format_homeostasis_ansi,
        inspect_tinbergen,
        simulate_candidate_evolution,
    )
    from tqr.observability.formatter import should_use_color

    action = str(args.evolve_action)
    as_json = bool(getattr(args, "json", False))
    no_color = bool(getattr(args, "no_color", False))
    color_mode = "never" if no_color else str(getattr(args, "color", "auto") or "auto")
    use_color = should_use_color(color_mode, stream=stdout)

    if action == "status":
        persist = not bool(getattr(args, "no_persist", False))
        report = evaluate_homeostasis(config, registry, persist=persist)
        _emit(
            report,
            as_json=as_json,
            stdout=stdout,
            human_lines=[format_homeostasis_ansi(report, color=use_color)],
        )
        return 0 if report.get("ok") else 1

    if action == "simulate":
        target = str(getattr(args, "target", "") or "")
        max_shock = float(getattr(args, "max_shock", 0.25))
        allow_salt = bool(getattr(args, "allow_saltation", False))
        sim = simulate_candidate_evolution(
            target,
            config,
            registry=registry,
            max_shock_index=max_shock,
            allow_saltation=allow_salt,
        )
        mut = sim.get("mutation", {})
        ep = sim.get("epistasis", {})
        human = [
            f"Evolution Simulation ({sim.get('candidate_id', target)}): "
            f"{'ALLOWED' if sim.get('allowed') else 'BLOCKED'}",
            f"  mutation_class={mut.get('mutation_class', 'N/A')} "
            f"shock_index={mut.get('shock_index', 0.0)} "
            f"fisher_survival_prob={mut.get('fisher_survival_prob', 0.0)}",
            f"  epistasis_passed={ep.get('passed', False)} "
            f"synthetic_lethal={ep.get('synthetic_lethal_count', 0)} "
            f"conflicts={ep.get('conflict_count', 0)}",
        ]
        if sim.get("blocked_reason"):
            human.append(f"  blocked_reason: {sim['blocked_reason']}")
        for recipe in sim.get("canalization_recipes", []):
            human.append(f"  recipe: {recipe}")
        _emit(sim, as_json=as_json, stdout=stdout, human_lines=human)
        return 0 if sim.get("allowed") else 1

    if action == "epistasis":
        report = evaluate_homeostasis(config, registry, persist=False)
        ep = report["epistasis"]
        human = [
            f"Epistasis & Worker Policing: {'PASS' if ep['passed'] else 'FAIL'} "
            f"(symbionts={ep['symbiont_count']}, pairs={ep['matrix_pairs_checked']}, "
            f"lethal={ep['synthetic_lethal_count']}, conflicts={ep['conflict_count']}, "
            f"policing={ep['policing_violation_count']})",
            *[f"  - [POLICING] {v.get('kind')}: {v.get('detail')}" for v in ep["policing_violations"]],
            *[f"  - [CONFLICT] {c.get('kind')}: {c.get('detail')}" for c in ep["epistatic_conflicts"]],
        ]
        _emit(ep, as_json=as_json, stdout=stdout, human_lines=human)
        return 0 if ep.get("passed") else 1

    if action == "tinbergen":
        target = str(getattr(args, "target", "core") or "core")
        res = inspect_tinbergen(target, config, registry)
        if not res.get("found"):
            _emit(res, as_json=as_json, stdout=stdout, human_lines=[f"Component not found: {target}"])
            return 1
        mech = res["mechanism"]
        onto = res["ontogeny"]
        adap = res["adaptive_value"]
        phylo = res["phylogeny"]
        human = [
            f"Tinbergen 4Q Analysis ({res['target']}):",
            f"  1. Mechanism:      v{mech.get('version')} ({mech.get('pack_protocol')}), "
            f"hooks={len(mech.get('hookimpls', []))}, tools={len(mech.get('mcp_tools', []))}, "
            f"cli={len(mech.get('cli_commands', []))}",
            f"  2. Ontogeny:       mode={onto.get('install_mode')}, status={onto.get('status')}, "
            f"canalization={onto.get('canalization_score')}",
            f"  3. Adaptive Value: caste={adap.get('caste')}, symbiosis={adap.get('symbiosis')}, "
            f"pleiotropy={adap.get('pleiotropy_index')}",
            f"  4. Phylogeny:      sha256={str(phylo.get('current_genotype_sha256', ''))[:16]}, "
            f"lineage_entries={phylo.get('lineage_count', 0)}",
        ]
        _emit(res, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "lineage":
        comp = getattr(args, "component", None)
        limit = int(getattr(args, "limit", 50))
        store = EvolutionStore(config.state_dir)
        lineage_rows = store.list_lineage(component_id=comp, limit=limit)
        ep_rows = store.list_epistasis_events(limit=limit, candidate_id=comp)
        payload = {
            "component_id": comp,
            "lineage": lineage_rows,
            "epistasis_events": ep_rows,
            "total": len(lineage_rows),
            "stats": store.stats(),
        }
        human = [
            f"Phylogenetic Lineage ({len(lineage_rows)} record(s), {len(ep_rows)} epistasis event(s)):"
        ] + [
            f"  #{r['id']} {r['component_id']} v{r['version']} [{r['mutation_class']}] "
            f"shock={r['shock_index']} sha={r['genotype_sha256'][:12]}"
            for r in lineage_rows
        ]
        _emit(payload, as_json=as_json, stdout=stdout, human_lines=human)
        return 0

    if action == "export":
        fmt = str(getattr(args, "format", "json") or "json")
        try:
            content, content_type, ext = export_evolution_report(config, fmt=fmt, registry=registry)
        except ValueError as exc:
            _emit({"ok": False, "error": str(exc)}, as_json=as_json, stdout=stdout, human_lines=[str(exc)])
            return 1
        out_path = getattr(args, "output", None)
        written_path: str | None = None
        if out_path:
            dest = Path(str(out_path)).expanduser()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            written_path = str(dest.resolve())
        if as_json:
            _emit(
                {
                    "ok": True,
                    "format": fmt,
                    "content_type": content_type,
                    "extension": ext,
                    "output_path": written_path,
                    "content": content,
                },
                as_json=True,
                stdout=stdout,
            )
        elif written_path:
            stdout.write(f"Exported evolution report ({ext}) -> {written_path}\n")
        else:
            stdout.write(content)
        return 0

    return 1


def default_stdout(stdout: TextIO | None) -> TextIO:
    """Return provided stdout stream or sys.stdout."""
    return stdout if stdout is not None else sys.stdout
