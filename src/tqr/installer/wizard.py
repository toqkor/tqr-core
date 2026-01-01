"""7-step interactive TUI and headless --non-interactive cross-platform installer wizard."""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tomllib
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from tqr.installer.planner import build_install_plan
from tqr.installer.preflight import PlatformInfo, detect_platform, preflight_check
from tqr.installer.presets import (
    PRESET_NAMES,
    SUPPORTED_HOST_ADAPTERS,
    SUPPORTED_MODES,
    SUPPORTED_PROFILES,
    InstallerSelection,
    default_paths_for_slug,
    discover_battery_catalog,
    load_preset_file,
    resolve_preset,
    selection_from_mapping,
    validate_batteries,
    validate_host_adapters,
    validate_slug,
)
from tqr.lifecycle.transactions import TransactionEngine
from tqr.protocols.ofs import parse_fleet_repos_yaml


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tqr-installer",
        description="7-step cross-platform white-label harness installer (Linux, WSL2, macOS).",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run headlessly with 1:1 parity to the 7-step interactive wizard.",
    )
    parser.add_argument(
        "--preset",
        default=None,
        help="Path to declarative preset .toml file OR built-in battery preset (minimal, recommended, full-generic).",
    )
    parser.add_argument(
        "--preset-file",
        default=None,
        help="Explicit path to a declarative TOML preset file.",
    )
    parser.add_argument(
        "--battery-preset",
        choices=(*PRESET_NAMES, "custom"),
        default=None,
        help="Starter battery preset name.",
    )
    parser.add_argument(
        "--batteries",
        default=None,
        help="Comma-separated list of public-safe starter battery IDs.",
    )
    parser.add_argument("--slug", default=None, help="White-label brand slug (default: tqr).")
    parser.add_argument("--display-name", default=None, help="Human-facing brand display name.")
    parser.add_argument(
        "--mode",
        choices=SUPPORTED_MODES,
        default=None,
        help="Evolution mode: standard, independent-fork, or migrate-legacy.",
    )
    parser.add_argument(
        "--profile",
        choices=SUPPORTED_PROFILES,
        default=None,
        help="Multi-machine profile (default, minimal, legacy-ai, home-private, work-clean).",
    )
    parser.add_argument(
        "--hosts",
        default=None,
        help="Comma-separated host IDE adapters (antigravity,claude-code,cursor,windsurf,codex,kilo).",
    )
    parser.add_argument(
        "--external-pack",
        action="append",
        default=[],
        help="Optional local path or private Git URL attached solely to local config.toml and packs.lock.",
    )
    parser.add_argument("--umbrella-dir", default=None, help="Override ~/src/<slug> umbrella dir.")
    parser.add_argument("--config-dir", default=None, help="Override flat XDG config dir.")
    parser.add_argument("--data-dir", default=None, help="Override flat XDG data dir.")
    parser.add_argument("--state-dir", default=None, help="Override flat XDG state dir.")
    parser.add_argument("--cache-dir", default=None, help="Override flat XDG cache dir.")
    parser.add_argument("--vaults-dir", default=None, help="Override cold archive vaults dir.")
    parser.add_argument("--bin-dir", default=None, help="Override CLI shim installation dir.")
    parser.add_argument("--host-root", default=None, help="Override root directory for host IDE files.")
    parser.add_argument(
        "--apply-live-hosts",
        action="store_true",
        help="Write host IDE adapters directly into live home IDE folders instead of staging under data_dir/host-adapters.",
    )
    parser.add_argument(
        "--modify-path",
        action="store_true",
        help="Write marked PATH block into shell rc files (overridden by --no-modify-path).",
    )
    parser.add_argument(
        "--no-modify-path",
        action="store_true",
        help="Do not modify any shell profile files (also honors <SLUG>_NO_MODIFY_PATH=1).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compile and display granular execution plan with strict zero disk writes.",
    )
    parser.add_argument("--yes", action="store_true", help="Auto-confirm Step 7 commit.")
    parser.add_argument("--no", action="store_true", help="Decline Step 7 commit cleanly.")
    parser.add_argument(
        "--configure",
        action="store_true",
        help="Seed wizard values from an existing config.toml for Day-2 reconfiguration.",
    )
    parser.add_argument(
        "--rollback",
        action="store_true",
        help="Deterministically reverse installation using install-receipt.json.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def _parse_fleet_repos_stdlib(fleet_yaml: Path) -> list[str]:
    """Parse `metadata.repos` items from a packs-*-fleet.factory.yaml manifest using stdlib."""
    if not fleet_yaml.is_file():
        return []
    return parse_fleet_repos_yaml(fleet_yaml.read_text(encoding="utf-8"))


def discover_ecosystem_fleet(umbrella_dir: Path, *, slug: str = "tqr") -> dict[str, Any]:
    """Dynamically discover ecosystem repositories from WORKSPACE.toml and fleet manifests."""
    root = Path(umbrella_dir).expanduser()
    workspace_path = root / "WORKSPACE.toml"
    core_engines: list[str] = []
    workspace_present = workspace_path.is_file()
    if workspace_present:
        try:
            ws_doc = tomllib.loads(workspace_path.read_text(encoding="utf-8"))
            repos_tbl = ws_doc.get("repositories", {})
            if isinstance(repos_tbl, dict):
                for _key, entry in sorted(repos_tbl.items()):
                    if isinstance(entry, dict) and entry.get("path"):
                        core_engines.append(str(entry["path"]))
        except (OSError, tomllib.TOMLDecodeError):
            pass

    if not core_engines:
        for cand_name in (f"{slug}-core", f"{slug}-genesis", f"{slug}-maintenance"):
            if (root / cand_name).is_dir():
                core_engines.append(cand_name)

    packs_root = root / f"{slug}-packs"
    fleet_files = (
        sorted(packs_root.glob("packs-*-fleet.factory.yaml"))
        if packs_root.is_dir()
        else []
    )
    batteries: list[str] = []
    public_packs: list[str] = []
    private_packs: list[str] = []
    for fleet_file in fleet_files:
        repos = _parse_fleet_repos_stdlib(fleet_file)
        if "private" in fleet_file.name:
            for item in repos:
                if item not in private_packs:
                    private_packs.append(item)
        else:
            for item in repos:
                if item.startswith("battery-"):
                    if item not in batteries:
                        batteries.append(item)
                elif item not in public_packs:
                    public_packs.append(item)

    total_repos = len(core_engines) + len(batteries) + len(public_packs) + len(private_packs)
    return {
        "umbrella_dir": str(root),
        "workspace_present": workspace_present,
        "fleet_manifests": [f.name for f in fleet_files],
        "core_engines": core_engines,
        "batteries": batteries,
        "public_packs": public_packs,
        "private_packs": private_packs,
        "total_repos": total_repos,
    }


def migrate_config_schema(raw: dict[str, Any]) -> dict[str, Any]:
    """Forward-compatibly migrate legacy or partial config mappings to canonical schema."""
    migrated: dict[str, Any] = copy.deepcopy(raw)
    migrated.setdefault("schema_version", "1.0")

    # Migrate legacy [os_server] table to canonical [server] when absent.
    if "os_server" in migrated and "server" not in migrated:
        legacy_srv = migrated.pop("os_server")
        if isinstance(legacy_srv, dict):
            migrated["server"] = legacy_srv
    else:
        migrated.pop("os_server", None)

    # Ensure accepted_protocols keeps harness-pack/v1, harness-pack/v1.1, and <slug>-pack/v1(.1).
    framework = migrated.get("framework")
    if isinstance(framework, dict):
        slug = str(framework.get("slug", "tqr")).strip() or "tqr"
        accepted = list(framework.get("accepted_protocols", []))
        for proto in (
            "harness-pack/v1",
            "harness-pack/v1.1",
            f"{slug}-pack/v1",
            f"{slug}-pack/v1.1",
        ):
            if proto not in accepted:
                accepted.append(proto)
        framework["accepted_protocols"] = accepted

    # Ensure profile preserves immutable legacy workspace guards and v2.3.0 multi-machine profiles.
    profile = migrated.get("profile")
    if isinstance(profile, dict):
        profile["preserve_legacy_ai"] = True
        profile["legacy_ai_read_only_guard"] = True
        raw_avail = profile.get("available")
        avail_list: list[str] = (
            [str(item) for item in raw_avail if isinstance(item, str) and item.strip()]
            if isinstance(raw_avail, list)
            else []
        )
        for req_prof in ("default", "minimal", "legacy-ai", "home-private", "work-clean"):
            if req_prof not in avail_list:
                avail_list.append(req_prof)
        profile["available"] = avail_list

    # Backfill dependent flat-XDG path keys derived from data_dir and umbrella_src_dir.
    paths = migrated.get("paths")
    if isinstance(paths, dict):
        data_val = paths.get("data_dir")
        if isinstance(data_val, str) and data_val:
            data_root = Path(data_val)
            for sub in ("plugins", "skills", "rules", "workflows", "indexes", "vaults"):
                paths.setdefault(f"{sub}_dir", str(data_root / sub))
        umbrella_val = paths.get("umbrella_src_dir")
        if isinstance(umbrella_val, str) and umbrella_val:
            slug = str(
                framework.get("slug", "tqr") if isinstance(framework, dict) else "tqr"
            )
            umb = Path(umbrella_val)
            paths.setdefault("core_dir", str(umb / f"{slug}-core"))
            paths.setdefault("genesis_dir", str(umb / f"{slug}-genesis"))
            paths.setdefault("packs_dir", str(umb / f"{slug}-packs"))

    # Clamp host_adapters.max_hook_chars to hard 8000-char ceiling.
    adapters = migrated.get("host_adapters")
    if isinstance(adapters, dict):
        raw_max = int(adapters.get("max_hook_chars", 8000))
        adapters["max_hook_chars"] = max(256, min(raw_max, 8000))
        adapters.setdefault("modify_shell_path", False)

    return migrated


def _env_blocks_path_modification(slug: str) -> bool:
    env_prefix = slug.upper().replace("-", "_")
    for key in (f"{env_prefix}_NO_MODIFY_PATH", "HARNESS_NO_MODIFY_PATH"):
        val = os.environ.get(key, "").strip().lower()
        if val in ("1", "true", "yes"):
            return True
    return False


def _prompt(
    label: str,
    default: str,
    *,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> str:
    output_fn(f"{label} [{default}]: ")
    raw = input_fn("").strip()
    return raw if raw else default


def _load_seed_mapping(
    args: argparse.Namespace,
    *,
    home: Path,
) -> dict[str, Any]:
    """Load initial seed values from --preset <file.toml>, --preset-file, or --configure."""
    seed: dict[str, Any] = {}

    preset_file_path: Path | None = None
    battery_preset_from_flag: str | None = args.battery_preset

    if args.preset_file:
        preset_file_path = Path(args.preset_file)
    elif args.preset:
        cand = Path(args.preset)
        if args.preset.endswith(".toml") or cand.is_file():
            preset_file_path = cand
        else:
            battery_preset_from_flag = args.preset

    if preset_file_path is not None:
        seed = load_preset_file(preset_file_path)
    elif args.configure:
        seed_slug = args.slug or "tqr"
        cfg_dir = Path(args.config_dir) if args.config_dir else (home / ".config" / seed_slug)
        if (cfg_dir / "identity.toml").exists():
            seed.update(tomllib.loads((cfg_dir / "identity.toml").read_text(encoding="utf-8")))
        if (cfg_dir / "config.toml").exists():
            seed.update(tomllib.loads((cfg_dir / "config.toml").read_text(encoding="utf-8")))
        seed = migrate_config_schema(seed)

    fw = dict(seed.get("framework", {}))
    if args.slug is not None:
        fw["slug"] = args.slug
    if args.display_name is not None:
        fw["display_name"] = args.display_name
    if args.mode is not None:
        fw["mode"] = args.mode
    if fw:
        seed["framework"] = fw

    prof_cfg = dict(seed.get("profile", {}))
    if getattr(args, "profile", None) is not None:
        prof_cfg["active"] = args.profile
    if prof_cfg:
        seed["profile"] = prof_cfg

    bat = dict(seed.get("batteries", {}))
    if battery_preset_from_flag is not None:
        bat["preset"] = battery_preset_from_flag
        bat.pop("enabled", None)
    if args.batteries is not None:
        bat["preset"] = "custom"
        bat["enabled"] = [item.strip() for item in args.batteries.split(",") if item.strip()]
    if bat:
        seed["batteries"] = bat

    hosts_cfg = dict(seed.get("host_adapters", {}))
    if args.hosts is not None:
        hosts_cfg["enabled"] = [h.strip() for h in args.hosts.split(",") if h.strip()]
    if args.modify_path:
        hosts_cfg["modify_shell_path"] = True
    if args.no_modify_path:
        hosts_cfg["modify_shell_path"] = False
    if hosts_cfg:
        seed["host_adapters"] = hosts_cfg

    paths_cfg = dict(seed.get("paths", {}))
    for arg_name, key_name in (
        ("umbrella_dir", "umbrella_src_dir"),
        ("config_dir", "config_dir"),
        ("data_dir", "data_dir"),
        ("state_dir", "state_dir"),
        ("cache_dir", "cache_dir"),
        ("vaults_dir", "vaults_dir"),
    ):
        override = getattr(args, arg_name, None)
        if override is not None:
            paths_cfg[key_name] = override
    if paths_cfg:
        seed["paths"] = paths_cfg

    if args.external_pack:
        existing_ext = list(seed.get("external_packs", []))
        existing_ext.extend(args.external_pack)
        seed["external_packs"] = existing_ext

    return seed


def _run_interactive_steps(
    base: InstallerSelection,
    platform: PlatformInfo,
    *,
    home: Path,
    no_modify_path_flag: bool,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> tuple[InstallerSelection, bool]:
    """Execute interactive prompts for Steps 2..7 with 1:1 parity to headless selection."""
    # Step 2: Brand slug, evolvable protocol, and evolution mode
    output_fn("\n[Step 2/7] White-Label Brand Identity & Evolution Mode")
    slug = validate_slug(
        _prompt("Brand slug", base.slug, input_fn=input_fn, output_fn=output_fn)
    )
    default_display = slug.upper() if slug != base.slug else base.display_name
    display_name = _prompt(
        "Display name", default_display, input_fn=input_fn, output_fn=output_fn
    )
    mode = _prompt(
        f"Mode ({'/'.join(SUPPORTED_MODES)})",
        base.mode,
        input_fn=input_fn,
        output_fn=output_fn,
    )
    if mode not in SUPPORTED_MODES:
        raise ValueError(f"Unsupported mode '{mode}'.")
    accepted_protocols = ("harness-pack/v1", f"{slug}-pack/v1")

    # Step 3: Flexible Umbrella Source & Flat XDG Path Mapping (7 path groups)
    output_fn("\n[Step 3/7] Source Umbrella & Flat XDG Path Mapping")
    base_paths = default_paths_for_slug(slug, home=home) if slug != base.slug else dict(base.paths)
    umbrella_src = _prompt(
        "1. Source umbrella root",
        str(base_paths["umbrella_src_dir"]),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    config_dir = _prompt(
        "2. Flat XDG config dir",
        str(base_paths["config_dir"]),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    data_dir = _prompt(
        "3. Flat XDG data dir",
        str(base_paths["data_dir"]),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    state_dir = _prompt(
        "4. Flat XDG state dir",
        str(base_paths["state_dir"]),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    cache_dir = _prompt(
        "5. Flat XDG cache dir",
        str(base_paths["cache_dir"]),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    workflows_dir = _prompt(
        "6. Workflows registry dir",
        str(Path(data_dir) / "workflows"),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    vaults_dir = _prompt(
        "7. Cold archive vaults dir",
        str(Path(data_dir) / "vaults"),
        input_fn=input_fn,
        output_fn=output_fn,
    )

    packs_dir = str(Path(umbrella_src) / f"{slug}-packs")
    paths = {
        "umbrella_src_dir": umbrella_src,
        "core_dir": str(Path(umbrella_src) / f"{slug}-core"),
        "genesis_dir": str(Path(umbrella_src) / f"{slug}-genesis"),
        "packs_dir": packs_dir,
        "config_dir": config_dir,
        "data_dir": data_dir,
        "state_dir": state_dir,
        "cache_dir": cache_dir,
        "plugins_dir": str(Path(data_dir) / "plugins"),
        "skills_dir": str(Path(data_dir) / "skills"),
        "rules_dir": str(Path(data_dir) / "rules"),
        "workflows_dir": workflows_dir,
        "indexes_dir": str(Path(data_dir) / "indexes"),
        "vaults_dir": vaults_dir,
        "logs_dir": str(Path(state_dir) / "logs"),
        "packs_search_paths": [
            str(Path(packs_dir) / "batteries"),
            str(Path(packs_dir) / "public"),
            str(Path(packs_dir) / "private"),
        ],
        "default_pack_install_dir": str(Path(packs_dir) / "public"),
    }

    # Step 4: Generic Starter Batteries Selector (public-safe catalog)
    discovered_bats, discovered_descs, _ = discover_battery_catalog(
        search_paths=paths.get("packs_search_paths"),
        catalog_path=Path(str(paths["packs_dir"])) / "catalog.toml"
        if (Path(str(paths["packs_dir"])) / "catalog.toml").is_file()
        else None,
    )
    output_fn(f"\n[Step 4/7] Generic Starter Batteries ({len(discovered_bats)} public-safe modules)")
    for b_id in discovered_bats:
        output_fn(f"  - {b_id}: {discovered_descs.get(b_id, b_id)}")
    preset_choice = _prompt(
        "Battery preset (minimal/recommended/full-generic/custom)",
        base.preset,
        input_fn=input_fn,
        output_fn=output_fn,
    )
    if preset_choice == "custom":
        raw_bats = _prompt(
            "Comma-separated starter battery IDs",
            ",".join(base.batteries),
            input_fn=input_fn,
            output_fn=output_fn,
        )
        batteries = validate_batteries(raw_bats.split(","))
    else:
        batteries = resolve_preset(preset_choice)

    # Step 5: Optional External/Private Pack Attachment (written strictly to local config & packs.lock)
    output_fn("\n[Step 5/7] Optional External / Private Pack Attachment (local packs.lock only)")
    ext_raw = _prompt(
        "Comma-separated local pack paths or Git URLs (blank for none)",
        ",".join(p.get("source", "") for p in base.external_packs),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    ext_packs: list[dict[str, str]] = []
    for item in ext_raw.split(","):
        cleaned = item.strip()
        if cleaned:
            p_name = Path(cleaned.rstrip("/")).name or "external-pack"
            ext_packs.append({"name": p_name, "source": cleaned, "tier": "local"})

    # Step 6: Host AI Agent Adapters & Shell Integration
    output_fn("\n[Step 6/7] Host IDE Adapters & Shell PATH Integration")
    hosts_raw = _prompt(
        f"Host adapters ({','.join(SUPPORTED_HOST_ADAPTERS)})",
        ",".join(base.host_adapters),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    host_adapters = validate_host_adapters(hosts_raw.split(","))
    if no_modify_path_flag or _env_blocks_path_modification(slug):
        modify_shell_path = False
    else:
        path_ans = _prompt(
            "Add managed PATH block to shell rc? (yes/no)",
            "yes" if base.modify_shell_path else "no",
            input_fn=input_fn,
            output_fn=output_fn,
        )
        modify_shell_path = path_ans.lower() in ("y", "yes", "true", "1")

    selection = InstallerSelection(
        slug=slug,
        display_name=display_name,
        mode=mode,
        pack_protocol="harness-pack/v1",
        accepted_protocols=accepted_protocols,
        upstream_origin="none" if mode == "independent-fork" else "local-forge",
        preset=preset_choice,
        batteries=batteries,
        external_packs=tuple(ext_packs),
        host_adapters=host_adapters,
        modify_shell_path=modify_shell_path,
        server_port=base.server_port,
        active_profile=base.active_profile,
        preserve_legacy_ai=True,
        legacy_ai_path=base.legacy_ai_path,
        secrets_backend=platform.secrets_backend,
        paths=paths,
    )

    # Step 7 confirmation prompt
    output_fn("\n[Step 7/7] Review Plan & Confirm Commit")
    confirm_raw = _prompt(
        "Proceed with transactional commit? (yes/no)",
        "yes",
        input_fn=input_fn,
        output_fn=output_fn,
    )
    confirmed = confirm_raw.lower() in ("y", "yes", "true", "1")
    return selection, confirmed


def run_installer(
    argv: Sequence[str] | None = None,
    *,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], None] | None = None,
    home_override: Path | None = None,
    platform_override: PlatformInfo | None = None,
    shell_rc_paths: Sequence[Path] | None = None,
) -> int:
    """Run the 7-step cross-platform installer in interactive or --non-interactive mode."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    emit = output_fn or print
    prompt_in = input_fn or input
    home = Path(home_override) if home_override is not None else Path.home()

    # Step 1: OS/Arch Detection
    platform = platform_override or detect_platform()
    if not args.json:
        emit(
            f"[Step 1/7] Platform={platform.os_name}/{platform.arch} "
            f"python={'.'.join(str(x) for x in platform.python_version)} "
            f"kernel={platform.kernel_mode} secrets={platform.secrets_backend}"
        )

    # Handle receipt-based rollback mode directly.
    if args.rollback:
        slug = validate_slug(args.slug or "tqr")
        default_paths = default_paths_for_slug(slug, home=home)
        cfg_dir = Path(args.config_dir or str(default_paths["config_dir"]))
        st_dir = Path(args.state_dir or str(default_paths["state_dir"]))
        engine = TransactionEngine(
            state_dir=st_dir,
            config_dir=cfg_dir,
            slug=slug,
            legacy_guard_paths=[home / ".ai"],
        )
        res = engine.rollback_from_receipt(dry_run=args.dry_run)
        if args.json:
            emit(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        else:
            emit(res.preview)
        return 0

    try:
        seed = _load_seed_mapping(args, home=home)
        selection = selection_from_mapping(
            seed,
            home=home,
            default_secrets_backend=platform.secrets_backend,
        )
    except (ValueError, FileNotFoundError, tomllib.TOMLDecodeError) as err:
        if args.json:
            emit(json.dumps({"ok": False, "error": str(err)}, indent=2))
        else:
            emit(f"[ERROR] Invalid installer configuration: {err}")
        return 2

    interactive = (not args.non_interactive) and (input_fn is not None or sys.stdin.isatty())
    confirmed = not args.no
    if interactive:
        try:
            selection, confirmed = _run_interactive_steps(
                selection,
                platform,
                home=home,
                no_modify_path_flag=args.no_modify_path,
                input_fn=prompt_in,
                output_fn=emit,
            )
        except ValueError as err:
            if args.json:
                emit(json.dumps({"ok": False, "error": str(err)}, indent=2))
            else:
                emit(f"[ERROR] Interactive validation failed: {err}")
            return 2

    # Enforce --no-modify-path and <SLUG>_NO_MODIFY_PATH=1 globally across both modes.
    if args.no_modify_path or _env_blocks_path_modification(selection.slug):
        selection = InstallerSelection(
            slug=selection.slug,
            display_name=selection.display_name,
            mode=selection.mode,
            pack_protocol=selection.pack_protocol,
            accepted_protocols=selection.accepted_protocols,
            upstream_origin=selection.upstream_origin,
            preset=selection.preset,
            batteries=selection.batteries,
            external_packs=selection.external_packs,
            host_adapters=selection.host_adapters,
            modify_shell_path=False,
            server_port=selection.server_port,
            legacy_coexistence_port=selection.legacy_coexistence_port,
            active_profile=selection.active_profile,
            preserve_legacy_ai=True,
            legacy_ai_path=selection.legacy_ai_path,
            secrets_backend=selection.secrets_backend,
            paths=dict(selection.paths),
        )

    # Pre-flight validation BEFORE any filesystem writes (WSL2 /mnt/c, macOS APFS, flat XDG)
    preflight_errors = preflight_check(platform, selection.paths, slug=selection.slug)
    if preflight_errors:
        if args.json:
            emit(
                json.dumps(
                    {
                        "ok": False,
                        "stage": "preflight",
                        "platform": platform.to_dict(),
                        "errors": preflight_errors,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            emit("[PREFLIGHT BLOCKED] Zero filesystem mutations performed:")
            for item in preflight_errors:
                emit(f"  - {item}")
        return 1

    bin_dir = Path(args.bin_dir) if args.bin_dir else (home / ".local" / "bin")
    host_root = Path(args.host_root) if args.host_root else None
    fleet_summary = discover_ecosystem_fleet(
        Path(str(selection.paths["umbrella_src_dir"])),
        slug=selection.slug,
    )

    plan = build_install_plan(
        selection,
        platform,
        bin_dir=bin_dir,
        host_root=host_root,
        apply_live_hosts=bool(args.apply_live_hosts),
        shell_rc_paths=shell_rc_paths,
    )

    if args.dry_run or not confirmed:
        engine = TransactionEngine(
            state_dir=plan.state_dir,
            config_dir=plan.config_dir,
            slug=selection.slug,
            display_name=selection.display_name,
            legacy_guard_paths=[Path(selection.legacy_ai_path)] if selection.legacy_ai_path else [],
        )
        res = engine.execute(plan, dry_run=True, create_generation=True)
        payload = {
            "ok": True,
            "dry_run": True,
            "aborted_by_user": not confirmed and not args.dry_run,
            "platform": platform.to_dict(),
            "fleet": fleet_summary,
            "selection": selection.to_dict(),
            "plan": plan.to_dict(),
            "result": res.to_dict(),
        }
        if args.json:
            emit(json.dumps(payload, indent=2, sort_keys=True))
        else:
            emit(res.preview)
            if args.dry_run:
                emit("[DRY-RUN] Zero filesystem mutations performed.")
            else:
                emit("[CANCELLED] Installation declined; zero filesystem mutations performed.")
        return 0

    legacy_guards = [Path(selection.legacy_ai_path)] if selection.legacy_ai_path else []
    engine = TransactionEngine(
        state_dir=plan.state_dir,
        config_dir=plan.config_dir,
        slug=selection.slug,
        display_name=selection.display_name,
        legacy_guard_paths=legacy_guards,
    )

    def _post_stage_doctor() -> list[str]:
        errs: list[str] = []
        for req in ("identity.toml", "config.toml", "config.schema.json", "packs.lock"):
            if not (plan.config_dir / req).exists():
                errs.append(f"Missing expected config file: {req}")
        return errs

    res = engine.execute(
        plan,
        dry_run=False,
        create_generation=True,
        doctor_check=_post_stage_doctor,
    )
    if not res.committed:
        if args.json:
            emit(json.dumps({"ok": False, "result": res.to_dict()}, indent=2, sort_keys=True))
        else:
            emit(f"[ROLLED BACK] Installation failed cleanly: {res.error}")
        return 1

    try:
        from tqr.hooks.runner import invalidate_hook_manifest_cache

        invalidate_hook_manifest_cache(plan.state_dir)
    except Exception:
        pass

    if args.json:
        emit(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": False,
                    "platform": platform.to_dict(),
                    "fleet": fleet_summary,
                    "selection": selection.to_dict(),
                    "result": res.to_dict(),
                    "rollback_command": f"{selection.cli_binary} os rollback",
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        emit(res.preview)
        emit(
            f"[COMMITTED] generation={res.generation} merkle_root={res.merkle_root} "
            f"receipt={res.receipt_path}"
        )
        emit(f"Rollback command: {selection.cli_binary} os rollback")
    return 0


def run_configure(
    config_dir: Path | None = None,
    *,
    dry_run: bool = False,
    argv: Sequence[str] | None = None,
) -> int:
    """Convenience entrypoint for Day-2 `<slug> configure` CLI command."""
    forwarded = ["--configure"]
    if config_dir is not None:
        forwarded.extend(["--config-dir", str(config_dir)])
    if dry_run:
        forwarded.append("--dry-run")
    if argv:
        forwarded.extend(argv)
    return run_installer(forwarded)


def main(argv: Sequence[str] | None = None) -> int:
    """Console script entrypoint for `tqr-installer`."""
    return run_installer(argv)


if __name__ == "__main__":
    raise SystemExit(main())
