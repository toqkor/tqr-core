"""Day-2 path relocation and white-label rebranding with transactional guarantees."""

from __future__ import annotations

import re
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any

from tqr.installer.preflight import (
    PlatformInfo,
    detect_platform,
    preflight_check,
)
from tqr.installer.presets import SLUG_RE, default_paths_for_slug
from tqr.lifecycle.transactions import (
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
)

RELOCATABLE_PATH_KEYS: tuple[str, ...] = (
    "umbrella_src_dir",
    "core_dir",
    "genesis_dir",
    "packs_dir",
    "data_dir",
    "state_dir",
    "cache_dir",
    "plugins_dir",
    "skills_dir",
    "rules_dir",
    "workflows_dir",
    "indexes_dir",
    "vaults_dir",
    "data_vault_dir",
    "default_pack_install_dir",
    "logs_dir",
)


def _replace_toml_string_key(raw_toml: str, section: str, key: str, value: str) -> str:
    """Replace or insert a quoted string key inside the requested TOML section."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    key_re = re.compile(rf"^{re.escape(key)}\s*=")
    lines = raw_toml.splitlines()
    out: list[str] = []
    in_section = False
    replaced = False

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_section and not replaced:
                out.append(f'{key} = "{escaped}"')
                replaced = True
            in_section = stripped == f"[{section}]"
            out.append(line)
            continue
        if in_section and key_re.match(stripped):
            out.append(f'{key} = "{escaped}"')
            replaced = True
            continue
        out.append(line)

    if in_section and not replaced:
        out.append(f'{key} = "{escaped}"')
        replaced = True
    if not replaced:
        out.extend(["", f"[{section}]", f'{key} = "{escaped}"'])
    return "\n".join(out) + "\n"


def _rewrite_path_prefixes(raw_text: str, replacements: list[tuple[str, str]]) -> str:
    """Apply longest-prefix-first string replacements to TOML text."""
    updated = raw_text
    for old_prefix, new_prefix in sorted(replacements, key=lambda pair: len(pair[0]), reverse=True):
        if old_prefix and old_prefix != new_prefix:
            updated = updated.replace(old_prefix, new_prefix)
    return updated


def relocate_paths(
    config_dir: Path,
    key: str,
    destination: Path | str,
    *,
    state_dir: Path | None = None,
    platform: PlatformInfo | None = None,
    move_existing: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Relocate one configured path key transactionally while enforcing platform guards."""
    if key not in RELOCATABLE_PATH_KEYS:
        raise ValueError(
            f"Unsupported path key '{key}'. Allowed keys: {', '.join(RELOCATABLE_PATH_KEYS)}"
        )

    cfg_root = Path(config_dir)
    config_toml_path = cfg_root / "config.toml"
    if not config_toml_path.exists():
        raise FileNotFoundError(f"config.toml not found in {cfg_root}")

    raw_text = config_toml_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(raw_text)
    paths_cfg = dict(parsed.get("paths", {}))
    profile_cfg = parsed.get("profile", {})

    dest_str = str(destination)
    candidate_paths = dict(paths_cfg)
    candidate_paths[key] = dest_str

    active_platform = platform or detect_platform()
    slug = "tqr"
    display_name = "TQR"
    identity_path = cfg_root / "identity.toml"
    if identity_path.exists():
        ident = tomllib.loads(identity_path.read_text(encoding="utf-8")).get("framework", {})
        slug = str(ident.get("slug", slug))
        display_name = str(ident.get("display_name", display_name))

    preflight_errors = preflight_check(active_platform, candidate_paths, slug=slug)
    if preflight_errors:
        raise ValueError("Relocation preflight failed: " + "; ".join(preflight_errors))

    legacy_guard_paths: list[Path] = []
    legacy_ai_str = profile_cfg.get("legacy_ai_path")
    if isinstance(legacy_ai_str, str) and legacy_ai_str:
        legacy_guard_paths.append(Path(legacy_ai_str))

    old_value = str(paths_cfg.get(key, ""))
    dest_path = Path(dest_str)
    resolved_state_dir = (
        Path(state_dir)
        if state_dir is not None
        else Path(paths_cfg.get("state_dir", str(cfg_root.parent / "state")))
    )

    updated_toml = _replace_toml_string_key(raw_text, "paths", key, dest_str)
    tomllib.loads(updated_toml)

    plan = ExecutionPlan(
        operation="relocate",
        slug=slug,
        display_name=display_name,
        config_dir=cfg_root,
        state_dir=resolved_state_dir,
        metadata={"key": key, "old_path": old_value, "new_path": dest_str},
    )

    if move_existing and old_value and Path(old_value).exists() and old_value != dest_str:
        plan.add(
            PlanAction(
                kind="move_path",
                target=dest_path,
                source=Path(old_value),
                description=f"Move existing {key} directory from {old_value} to {dest_str}",
            )
        )
    else:
        plan.add(
            PlanAction(
                kind="mkdir",
                target=dest_path,
                mode=0o700 if key in ("state_dir", "logs_dir") else 0o755,
                description=f"Ensure relocated destination directory exists for {key}",
            )
        )

    plan.add(
        PlanAction(
            kind="write_file",
            target=config_toml_path,
            content=updated_toml,
            mode=0o644,
            description=f"Update paths.{key} in config.toml to {dest_str}",
        )
    )

    engine = TransactionEngine(
        state_dir=resolved_state_dir,
        config_dir=cfg_root,
        slug=slug,
        display_name=display_name,
        legacy_guard_paths=legacy_guard_paths,
    )
    tx_result = engine.execute(plan, dry_run=dry_run, create_generation=True)
    if not dry_run and not tx_result.committed:
        raise RuntimeError(f"Path relocation failed and rolled back: {tx_result.error}")

    return {
        "operation": "relocate",
        "key": key,
        "old_path": old_value,
        "new_path": dest_str,
        "dry_run": dry_run,
        "committed": tx_result.committed,
        "generation": tx_result.generation,
        "merkle_root": tx_result.merkle_root,
        "preview": tx_result.preview,
    }


def _render_cli_shim(binary_name: str, slug: str, module_entry: str, config_dir: Path) -> str:
    """Render a portable venv-aware POSIX shell wrapper for a white-label CLI, MCP, or hook binary."""
    _ = binary_name
    env_prefix = slug.upper().replace("-", "_")
    py_bin = sys.executable or "python3"
    return (
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        "export PYTHONDONTWRITEBYTECODE=1\n"
        f'export {env_prefix}_CONFIG_DIR="${{{env_prefix}_CONFIG_DIR:-{config_dir}}}"\n'
        f'TQR_PY="{py_bin}"\n'
        'if [ ! -x "$TQR_PY" ]; then\n'
        '  TQR_PY="python3"\n'
        "fi\n"
        f'exec "$TQR_PY" -m {module_entry} "$@"\n'
    )


def rebrand(
    config_dir: Path,
    new_slug: str,
    *,
    new_display_name: str | None = None,
    home: Path | None = None,
    bin_dir: Path | None = None,
    platform: PlatformInfo | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Transactionally migrate identity, flat XDG roots, shims, and receipt to new_slug.

    Preserves all enabled batteries and all harness-pack/v1 packs recorded in packs.lock.
    """
    if not SLUG_RE.match(new_slug):
        raise ValueError(
            f"Invalid target slug '{new_slug}'. Must match ^[a-z][a-z0-9-]{{1,23}}$."
        )

    old_cfg_dir = Path(config_dir)
    identity_path = old_cfg_dir / "identity.toml"
    config_toml_path = old_cfg_dir / "config.toml"
    if not identity_path.exists() or not config_toml_path.exists():
        raise FileNotFoundError(
            f"Both identity.toml and config.toml are required in {old_cfg_dir}"
        )

    old_ident = tomllib.loads(identity_path.read_text(encoding="utf-8")).get("framework", {})
    old_slug = str(old_ident.get("slug", old_cfg_dir.name))
    if new_slug == old_slug:
        raise ValueError(f"Target slug '{new_slug}' is identical to current slug '{old_slug}'.")

    old_cfg_raw = config_toml_path.read_text(encoding="utf-8")
    old_cfg = tomllib.loads(old_cfg_raw)
    old_paths = old_cfg.get("paths", {})
    profile_cfg = old_cfg.get("profile", {})

    if profile_cfg.get("preserve_legacy_ai") is False:
        raise LegacyImmutabilityError("preserve_legacy_ai must remain true during rebrand.")

    legacy_guard_paths: list[Path] = []
    legacy_ai_str = profile_cfg.get("legacy_ai_path")
    if isinstance(legacy_ai_str, str) and legacy_ai_str:
        legacy_guard_paths.append(Path(legacy_ai_str))

    resolved_home = Path(home) if home is not None else old_cfg_dir.parent.parent
    new_paths = default_paths_for_slug(new_slug, home=resolved_home)
    new_cfg_dir = Path(str(new_paths["config_dir"]))
    new_data_dir = Path(str(new_paths["data_dir"]))
    new_state_dir = Path(str(new_paths["state_dir"]))
    new_cache_dir = Path(str(new_paths["cache_dir"]))
    resolved_bin_dir = Path(bin_dir) if bin_dir is not None else (resolved_home / ".local" / "bin")

    active_platform = platform or detect_platform()
    preflight_errors = preflight_check(active_platform, new_paths, slug=new_slug)
    if preflight_errors:
        raise ValueError("Rebrand preflight failed: " + "; ".join(preflight_errors))

    display_name = new_display_name or new_slug.upper()
    env_prefix = new_slug.upper().replace("-", "_")
    accepted_protocols = ["harness-pack/v1", f"{new_slug}-pack/v1"]

    new_identity_toml = (
        'schema_version = "1.0"\n\n'
        "[framework]\n"
        f'slug = "{new_slug}"\n'
        f'display_name = "{display_name}"\n'
        f'cli_binary = "{new_slug}"\n'
        f'env_prefix = "{env_prefix}"\n'
        f'mode = "{old_ident.get("mode", "independent-fork")}"\n'
        'pack_protocol = "harness-pack/v1"\n'
        f'accepted_protocols = ["{accepted_protocols[0]}", "{accepted_protocols[1]}"]\n'
        f'mcp_server_name = "{new_slug}-mcp"\n'
        f'hook_binary_name = "{new_slug}-hook"\n'
        f'plugin_namespace = "{new_slug}"\n'
        f'upstream_origin = "{old_ident.get("upstream_origin", "none")}"\n'
    )

    replacements: list[tuple[str, str]] = [
        (str(old_paths.get("config_dir", old_cfg_dir)), str(new_cfg_dir)),
        (str(old_paths.get("data_dir", "")), str(new_data_dir)),
        (str(old_paths.get("state_dir", "")), str(new_state_dir)),
        (str(old_paths.get("cache_dir", "")), str(new_cache_dir)),
    ]
    new_cfg_raw = _rewrite_path_prefixes(old_cfg_raw, replacements)
    # Verify updated config parses cleanly and keeps all batteries intact.
    reparsed_new_cfg = tomllib.loads(new_cfg_raw)

    plan = ExecutionPlan(
        operation="rebrand",
        slug=new_slug,
        display_name=display_name,
        config_dir=new_cfg_dir,
        state_dir=new_state_dir,
        metadata={
            "old_slug": old_slug,
            "new_slug": new_slug,
            "accepted_protocols": accepted_protocols,
        },
    )

    # Create flat single-level XDG directories for new_slug.
    for dpath, mode in (
        (new_cfg_dir, 0o700),
        (new_cfg_dir / "conf.d", 0o700),
        (new_cfg_dir / "profiles", 0o700),
        (new_cfg_dir / "secrets", 0o700),
        (new_data_dir, 0o755),
        (new_data_dir / "plugins", 0o755),
        (new_data_dir / "skills", 0o755),
        (new_data_dir / "rules", 0o755),
        (new_data_dir / "workflows", 0o755),
        (new_data_dir / "indexes", 0o755),
        (new_data_dir / "vaults", 0o755),
        (new_state_dir, 0o700),
        (new_state_dir / "generations", 0o700),
        (new_state_dir / "logs", 0o700),
        (new_state_dir / "observability", 0o700),
        (new_cache_dir, 0o755),
        (resolved_bin_dir, 0o755),
    ):
        plan.add(PlanAction(kind="mkdir", target=dpath, mode=mode, description=f"Create {dpath}"))

    plan.add(
        PlanAction(
            kind="write_file",
            target=new_cfg_dir / "identity.toml",
            content=new_identity_toml,
            mode=0o644,
            description=f"Write rebranded identity.toml for slug={new_slug}",
        )
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=new_cfg_dir / "config.toml",
            content=new_cfg_raw,
            mode=0o644,
            description=f"Write migrated flat-XDG config.toml for slug={new_slug}",
        )
    )

    # Migrate config.schema.json, packs.lock, conf.d/*, profiles/*, and 0600 secrets/*.
    packs_lock_path = old_cfg_dir / "packs.lock"
    if packs_lock_path.exists():
        old_lock_text = packs_lock_path.read_text(encoding="utf-8")
        new_lock_text = re.sub(
            r'accepted_protocols\s*=\s*\[[^\]]*\]',
            f'accepted_protocols = ["{accepted_protocols[0]}", "{accepted_protocols[1]}"]',
            old_lock_text,
        )
        plan.add(
            PlanAction(
                kind="write_file",
                target=new_cfg_dir / "packs.lock",
                content=new_lock_text,
                mode=0o644,
                description="Migrate packs.lock preserving all harness-pack/v1 entries",
            )
        )

    schema_path = old_cfg_dir / "config.schema.json"
    if schema_path.exists():
        plan.add(
            PlanAction(
                kind="copy_file",
                target=new_cfg_dir / "config.schema.json",
                source=schema_path,
                mode=0o644,
                description="Copy config.schema.json to rebranded config hub",
            )
        )

    for subdir in ("conf.d", "profiles", "secrets"):
        src_sub = old_cfg_dir / subdir
        if not src_sub.exists():
            continue
        is_secret_dir = subdir == "secrets"
        for child in sorted(src_sub.iterdir()):
            if not child.is_file():
                continue
            dst_file = new_cfg_dir / subdir / child.name
            mode = 0o600 if is_secret_dir else stat.S_IMODE(child.stat().st_mode)
            plan.add(
                PlanAction(
                    kind="copy_file",
                    target=dst_file,
                    source=child,
                    mode=mode,
                    is_secret=is_secret_dir,
                    description=f"Migrate {subdir}/{child.name} to rebranded config hub",
                )
            )

    # Emit white-label CLI, MCP, and hook shims in bin_dir.
    shims = (
        (new_slug, "tqr.cli.main"),
        (f"{new_slug}-mcp", "tqr.mcp.server"),
        (f"{new_slug}-hook", "tqr.hooks.runner"),
    )
    for binary_name, module_entry in shims:
        plan.add(
            PlanAction(
                kind="write_file",
                target=resolved_bin_dir / binary_name,
                content=_render_cli_shim(binary_name, new_slug, module_entry, new_cfg_dir),
                mode=0o755,
                description=f"Install white-label executable shim {binary_name}",
            )
        )

    engine = TransactionEngine(
        state_dir=new_state_dir,
        config_dir=new_cfg_dir,
        slug=new_slug,
        display_name=display_name,
        legacy_guard_paths=legacy_guard_paths,
    )
    tx_result = engine.execute(plan, dry_run=dry_run, create_generation=True)
    if not dry_run and not tx_result.committed:
        raise RuntimeError(f"Rebrand failed and rolled back: {tx_result.error}")

    preserved_batteries = list(reparsed_new_cfg.get("batteries", {}).get("enabled", []))
    return {
        "operation": "rebrand",
        "old_slug": old_slug,
        "new_slug": new_slug,
        "display_name": display_name,
        "accepted_protocols": accepted_protocols,
        "new_config_dir": str(new_cfg_dir),
        "new_state_dir": str(new_state_dir),
        "bin_dir": str(resolved_bin_dir),
        "preserved_batteries": preserved_batteries,
        "dry_run": dry_run,
        "committed": tx_result.committed,
        "generation": tx_result.generation,
        "merkle_root": tx_result.merkle_root,
        "receipt_path": str(tx_result.receipt_path) if tx_result.receipt_path else None,
        "preview": tx_result.preview,
    }
