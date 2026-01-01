"""White-labeled domain-agnostic CLI microkernel with dynamic pack mounting."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TextIO

from tqr import __version__
from tqr.cli import commands_core as core
from tqr.cli import commands_extended as ext
from tqr.config import TqrConfig, load_config
from tqr.sdk.registry import LazyPackRegistry, PackRegistry

CORE_COMMANDS: tuple[str, ...] = (
    "doctor",
    "configure",
    "config",
    "pack",
    "plugin",
    "battery",
    "paths",
    "rebrand",
    "os",
    "adapt",
    "gate0",
    "publish-audit",
    "ofs-validate",
    "mcp",
    "hook",
    "serve",
    "logs",
    "services",
    "audit-log",
    "heal",
    "evolve",
    "advise",
    "agent",
    "ai-lexicon",
    "audit",
    "bench",
    "bridge",
    "catalog",
    "colab",
    "commands",
    "compute",
    "concurrency",
    "container",
    "cortex",
    "dashboard",
    "domain",
    "drive",
    "enterprise",
    "exec-compact",
    "fsm",
    "fleet",
    "convoy",
    "harness",
    "info",
    "init",
    "install",
    "it-lexicon",
    "lexicon",
    "maintain",
    "mcp-resources",
    "migrate",
    "palace",
    "pause-effect",
    "qloom",
    "quipu",
    "quota",
    "resources",
    "rollback",
    "roster",
    "search",
    "secgate",
    "security-gate",
    "server",
    "skill",
    "skill-chain",
    "status",
    "switch-profile",
    "team",
    "teams",
    "test",
    "triad",
    "update",
    "vault",
    "version",
    "workflow",
    "wsl",
)

_CORE_COMMAND_SET: frozenset[str] = frozenset(CORE_COMMANDS)


def _can_use_lazy_registry(raw_argv: list[str]) -> bool:
    """Return True when raw_argv selects --version or a built-in CORE_COMMANDS subcommand."""
    idx = 0
    total = len(raw_argv)
    while idx < total:
        tok = raw_argv[idx]
        if tok in ("-h", "--help"):
            return False
        if tok == "--version":
            return True
        if tok in ("--config-dir", "--profile"):
            idx += 2
            continue
        if tok.startswith(("--config-dir=", "--profile=")):
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok in _CORE_COMMAND_SET
    return False


def _extract_pre_flags(argv: list[str]) -> tuple[Path | None, str | None]:
    """Pre-scan global --config-dir and --profile before pack discovery."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config-dir", type=Path, default=None)
    pre.add_argument("--profile", type=str, default=None)
    known, _unknown = pre.parse_known_args(argv)
    return known.config_dir, known.profile


def build_parser(
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
) -> tuple[argparse.ArgumentParser, TqrConfig, PackRegistry]:
    """Construct the white-labeled root parser and mount dynamic pack CLI commands."""
    resolved_config = config if config is not None else load_config()
    resolved_registry = (
        registry if registry is not None else PackRegistry.discover(resolved_config)
    )
    identity = resolved_config.identity

    parser = argparse.ArgumentParser(
        prog=identity.cli_binary,
        description=(
            f"{identity.display_name} Zero-Domain CLI Microkernel "
            f"(protocol: {identity.pack_protocol})"
        ),
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="Override flat XDG configuration directory.",
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="Override active profile (default | minimal | legacy-ai | home-private | work-clean).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{identity.display_name} {__version__} ({identity.pack_protocol})",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # 1. doctor
    p_doctor = subparsers.add_parser("doctor", help="Run flat-XDG, schema, kernel, pack, and service checks.")
    p_doctor.add_argument("--services", action="store_true", help="Include 6-state service matrix & observability DB checks.")
    p_doctor.add_argument("--repair", action="store_true", help="Run transactional self-healing on broken services.")
    p_doctor.add_argument("--dry-run", action="store_true", help="Preview doctor repairs without mutating disk.")
    p_doctor.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON diagnostic output.")
    p_doctor.set_defaults(_handler=core.cmd_doctor)

    # 2. configure
    p_configure = subparsers.add_parser("configure", help="Launch the 7-step installer wizard.")
    p_configure.add_argument("--dry-run", action="store_true", help="Preview without mutating disk.")
    p_configure.add_argument("wizard_args", nargs=argparse.REMAINDER)
    p_configure.set_defaults(_handler=core.cmd_configure)

    # 3. config {show, get, set, validate}
    p_config = subparsers.add_parser("config", help="Inspect, update, or validate configuration.")
    cfg_sub = p_config.add_subparsers(dest="config_action", required=True)

    p_cfg_show = cfg_sub.add_parser("show", help="Display effective merged configuration.")
    p_cfg_show.add_argument("--json", action="store_true")

    p_cfg_get = cfg_sub.add_parser("get", help="Read a dotted configuration key.")
    p_cfg_get.add_argument("key", help="Dotted key path (for example: server.port).")
    p_cfg_get.add_argument("--json", action="store_true")

    p_cfg_set = cfg_sub.add_parser("set", help="Set a dotted key in config.toml.")
    p_cfg_set.add_argument("key", help="Dotted key path.")
    p_cfg_set.add_argument("value", help="Value (JSON-parsed when valid, otherwise string).")
    p_cfg_set.add_argument("--dry-run", action="store_true")
    p_cfg_set.add_argument("--json", action="store_true")

    p_cfg_val = cfg_sub.add_parser("validate", help="Validate config directory against schema.")
    p_cfg_val.add_argument("--json", action="store_true")
    p_config.set_defaults(_handler=core.cmd_config)

    # 4. pack {list, add, link, unlink, update}
    p_pack = subparsers.add_parser("pack", help="Manage harness-pack/v1 packs.")
    pack_sub = p_pack.add_subparsers(dest="pack_action", required=True)

    p_pack_list = pack_sub.add_parser("list", help="List discovered packs.")
    p_pack_list.add_argument("--json", action="store_true")

    p_pack_add = pack_sub.add_parser("add", help="Register a pack into packs.lock.")
    p_pack_add.add_argument("source", help="Path to pack directory or pack.toml.")
    p_pack_add.add_argument("--dry-run", action="store_true")
    p_pack_add.add_argument("--json", action="store_true")

    p_pack_link = pack_sub.add_parser("link", help="Link a local pack directory.")
    p_pack_link.add_argument("source", help="Path to local pack directory.")
    p_pack_link.add_argument("--dry-run", action="store_true")
    p_pack_link.add_argument("--json", action="store_true")

    p_pack_unlink = pack_sub.add_parser("unlink", help="Remove a pack entry from packs.lock.")
    p_pack_unlink.add_argument("name", help="Pack name to unlink.")
    p_pack_unlink.add_argument("--dry-run", action="store_true")
    p_pack_unlink.add_argument("--json", action="store_true")

    p_pack_update = pack_sub.add_parser("update", help="Refresh manifest SHA-256 digests.")
    p_pack_update.add_argument("name", nargs="?", default=None, help="Optional single pack name.")
    p_pack_update.add_argument("--dry-run", action="store_true")
    p_pack_update.add_argument("--json", action="store_true")
    p_pack.set_defaults(_handler=core.cmd_pack)

    # 4b. plugin {list, catalog, search, install, activate, deactivate, update, uninstall}
    p_plugin = subparsers.add_parser(
        "plugin",
        help="Core plugin manager: discover, install, activate, deactivate, update, and uninstall packs.",
    )
    plugin_sub = p_plugin.add_subparsers(dest="plugin_action", required=True)

    p_pl_list = plugin_sub.add_parser("list", help="List installed and catalog plugins with status.")
    p_pl_list.add_argument("--json", action="store_true")

    p_pl_cat = plugin_sub.add_parser("catalog", help="List public plugin catalog entries.")
    p_pl_cat.add_argument("--tier", default=None, help="Filter by tier (battery | public | private).")
    p_pl_cat.add_argument("--json", action="store_true")

    p_pl_search = plugin_sub.add_parser("search", help="Search the plugin catalog by keyword.")
    p_pl_search.add_argument("query", nargs="?", default="", help="Search query substring.")
    p_pl_search.add_argument("--tier", default=None, help="Filter by tier (battery | public | private).")
    p_pl_search.add_argument("--json", action="store_true")

    p_pl_inst = plugin_sub.add_parser("install", help="Install a plugin from catalog, dir, archive, or Git.")
    p_pl_inst.add_argument("source", help="Catalog slug, local dir, archive (.tar.gz/.whl/.zip), or Git URL.")
    p_pl_inst.add_argument("--version", default=None, help="Expected plugin SemVer version.")
    p_pl_inst.add_argument("--ref", default=None, help="Git branch, tag, or commit SHA.")
    p_pl_inst.add_argument("--sha256", default=None, help="Expected SHA-256 hex digest.")
    p_pl_inst.add_argument("--link", action="store_true", help="Record editable local link without copying.")
    p_pl_inst.add_argument("--no-activate", action="store_true", help="Install in suspended state.")
    p_pl_inst.add_argument("--with-live-hosts", action="store_true", help="Adapt live home IDE folders.")
    p_pl_inst.add_argument("--dry-run", action="store_true")
    p_pl_inst.add_argument("--apply", action="store_true")
    p_pl_inst.add_argument("--json", action="store_true")

    p_pl_act = plugin_sub.add_parser("activate", help="Activate an installed plugin.")
    p_pl_act.add_argument("name", help="Installed plugin name.")
    p_pl_act.add_argument("--with-live-hosts", action="store_true")
    p_pl_act.add_argument("--dry-run", action="store_true")
    p_pl_act.add_argument("--apply", action="store_true")
    p_pl_act.add_argument("--json", action="store_true")

    p_pl_deact = plugin_sub.add_parser("deactivate", help="Deactivate (suspend) an installed plugin.")
    p_pl_deact.add_argument("name", help="Installed plugin name.")
    p_pl_deact.add_argument("--with-live-hosts", action="store_true")
    p_pl_deact.add_argument("--dry-run", action="store_true")
    p_pl_deact.add_argument("--apply", action="store_true")
    p_pl_deact.add_argument("--json", action="store_true")

    p_pl_upd = plugin_sub.add_parser("update", help="Update one or all installed plugins with rollback.")
    p_pl_upd.add_argument("name", nargs="?", default=None, help="Installed plugin name.")
    p_pl_upd.add_argument("--all", dest="all_plugins", action="store_true", help="Update all locked plugins.")
    p_pl_upd.add_argument("--with-live-hosts", action="store_true")
    p_pl_upd.add_argument("--dry-run", action="store_true")
    p_pl_upd.add_argument("--apply", action="store_true")
    p_pl_upd.add_argument("--json", action="store_true")

    p_pl_uninst = plugin_sub.add_parser("uninstall", help="Uninstall a plugin (preserves state by default).")
    p_pl_uninst.add_argument("name", help="Plugin name to uninstall.")
    p_pl_uninst.add_argument("--purge-state", action="store_true", help="Also delete state_dir/<name>.")
    p_pl_uninst.add_argument("--with-live-hosts", action="store_true")
    p_pl_uninst.add_argument("--dry-run", action="store_true")
    p_pl_uninst.add_argument("--apply", action="store_true")
    p_pl_uninst.add_argument("--json", action="store_true")
    p_plugin.set_defaults(_handler=core.cmd_plugin)

    # 5. battery {list, enable, disable}
    p_bat = subparsers.add_parser("battery", help="Manage generic public-safe starter batteries.")
    bat_sub = p_bat.add_subparsers(dest="battery_action", required=True)

    p_bat_list = bat_sub.add_parser("list", help="List discovered public-safe starter batteries.")
    p_bat_list.add_argument("--json", action="store_true")

    p_bat_en = bat_sub.add_parser("enable", help="Enable a public-safe starter battery.")
    p_bat_en.add_argument("battery_id", help="Battery identifier (battery-*).")
    p_bat_en.add_argument("--dry-run", action="store_true")
    p_bat_en.add_argument("--json", action="store_true")

    p_bat_dis = bat_sub.add_parser("disable", help="Disable a starter battery.")
    p_bat_dis.add_argument("battery_id", help="Battery identifier (battery-*).")
    p_bat_dis.add_argument("--dry-run", action="store_true")
    p_bat_dis.add_argument("--json", action="store_true")
    p_bat.set_defaults(_handler=core.cmd_battery)

    # 6. paths {show, relocate}
    p_paths = subparsers.add_parser("paths", help="Inspect or relocate flat-XDG and source paths.")
    paths_sub = p_paths.add_subparsers(dest="paths_action", required=True)

    p_paths_show = paths_sub.add_parser("show", help="Show resolved paths.")
    p_paths_show.add_argument("--json", action="store_true")

    p_paths_rel = paths_sub.add_parser("relocate", help="Relocate a managed path key safely.")
    p_paths_rel.add_argument("key", help="Path key (for example: vaults_dir).")
    p_paths_rel.add_argument("destination", help="New target path.")
    p_paths_rel.add_argument("--dry-run", action="store_true")
    p_paths_rel.add_argument("--json", action="store_true")
    p_paths.set_defaults(_handler=core.cmd_paths)

    # 7. rebrand
    p_rebrand = subparsers.add_parser("rebrand", help="Rebrand white-label slug transactionally.")
    p_rebrand.add_argument("--to", required=True, help="Target white-label slug.")
    p_rebrand.add_argument("--display-name", default=None, help="Optional target display name.")
    p_rebrand.add_argument("--dry-run", action="store_true")
    p_rebrand.add_argument("--json", action="store_true")
    p_rebrand.set_defaults(_handler=core.cmd_rebrand)

    # 8. os {status, install, migrate, update, backup, rollback, switch-profile}
    p_os = subparsers.add_parser("os", help="Transactional generation and profile lifecycle.")
    os_sub = p_os.add_subparsers(dest="os_action", required=True)

    for simple_os_cmd in ("status", "install", "migrate", "update", "backup"):
        sub_p = os_sub.add_parser(simple_os_cmd, help=f"Execute os {simple_os_cmd}.")
        sub_p.add_argument("--dry-run", action="store_true")
        sub_p.add_argument("--json", action="store_true")

    p_os_rb = os_sub.add_parser("rollback", help="Roll back to a prior committed generation.")
    p_os_rb.add_argument("--to", default=None, help="Target generation id (gen-NNNN).")
    p_os_rb.add_argument("--dry-run", action="store_true")
    p_os_rb.add_argument("--json", action="store_true")

    p_os_sp = os_sub.add_parser("switch-profile", help="Switch active profile preserving legacy AI.")
    p_os_sp.add_argument("profile_name", help="Target profile (default | minimal | legacy-ai).")
    p_os_sp.add_argument("--dry-run", action="store_true")
    p_os_sp.add_argument("--json", action="store_true")
    p_os.set_defaults(_handler=core.cmd_os)

    # 9. adapt
    p_adapt = subparsers.add_parser("adapt", help="Render non-destructive host IDE adapters.")
    p_adapt.add_argument("--host", default=None, help="Single host adapter name.")
    p_adapt.add_argument("--host-root", type=Path, default=None, help="Override host adapter root.")
    p_adapt.add_argument(
        "--apply-live-hosts",
        action="store_true",
        help="Apply directly to live home IDE folders instead of staging under data_dir/host-adapters.",
    )
    p_adapt.add_argument("--dry-run", action="store_true")
    p_adapt.add_argument("--json", action="store_true")
    p_adapt.set_defaults(_handler=core.cmd_adapt)

    # 10. gate0
    p_gate0 = subparsers.add_parser("gate0", help="Scan text or files with Gate-0 invariants.")
    p_gate0.add_argument("target", nargs="?", default=".", help="File or directory to scan.")
    p_gate0.add_argument("--text", default=None, help="Scan inline text instead of files.")
    p_gate0.add_argument("--allow-loopback", action="store_true")
    p_gate0.add_argument("--json", action="store_true")
    p_gate0.set_defaults(_handler=core.cmd_gate0)

    # 11. publish-audit
    p_pub = subparsers.add_parser("publish-audit", help="Run 5-layer zero-leakage publish audit.")
    p_pub.add_argument("target", nargs="?", default=".", help="Repository directory to audit.")
    p_pub.add_argument("--strict", action="store_true", help="Fail closed on all firewall layers.")
    p_pub.add_argument(
        "--require-allowlist",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require PUBLISH_ALLOWLIST.toml (defaults to true under --strict).",
    )
    p_pub.add_argument(
        "--require-receipt",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Require Rostra/Eloquence PUBLISH_RECEIPT.json verification.",
    )
    p_pub.add_argument("--json", action="store_true")
    p_pub.set_defaults(_handler=ext.cmd_publish_audit_compat)

    # 12. ofs-validate
    p_ofs = subparsers.add_parser(
        "ofs-validate", help="Validate an Open Factory Spec (ofs/v1) factory.yaml manifest."
    )
    p_ofs.add_argument(
        "path",
        nargs="?",
        default="factory.yaml",
        help="Path to factory.yaml file or repository directory containing factory.yaml.",
    )
    p_ofs.add_argument("--json", action="store_true")
    p_ofs.set_defaults(_handler=core.cmd_ofs_validate)

    # 12. mcp
    p_mcp = subparsers.add_parser("mcp", help="Run the composable JSON-RPC 2.0 MCP server.")
    p_mcp.add_argument("mcp_args", nargs=argparse.REMAINDER)
    p_mcp.set_defaults(_handler=core.cmd_mcp)

    # 13. hook
    p_hook = subparsers.add_parser("hook", help="Run the lifecycle hook evaluator (<= 8000 chars).")
    p_hook.add_argument("hook_args", nargs=argparse.REMAINDER)
    p_hook.set_defaults(_handler=core.cmd_hook)

    # 14. serve
    p_serve = subparsers.add_parser("serve", help="Run the white-labeled OS FastAPI server.")
    p_serve.add_argument("--host", default=None, help="Loopback bind host override.")
    p_serve.add_argument("--port", type=int, default=None, help="Bind port override (default 8010).")
    p_serve.add_argument("--log-level", default="info")
    p_serve.add_argument("--allow-non-loopback", action="store_true")
    p_serve.add_argument("--dry-run", action="store_true")
    p_serve.set_defaults(_handler=core.cmd_serve)

    # 15. install (first-class delegation to 7-step cross-platform installer wizard)
    p_install = subparsers.add_parser(
        "install",
        help="Run the 7-step cross-platform white-label installer wizard.",
    )
    p_install.add_argument(
        "--profile",
        default=None,
        help="Target machine profile (default | minimal | legacy-ai | home-private | work-clean).",
    )
    p_install.add_argument("--dry-run", action="store_true", help="Preview plan without mutating disk.")
    p_install.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_install.add_argument("wizard_args", nargs=argparse.REMAINDER)
    p_install.set_defaults(_handler=core.cmd_install)

    # 16. update (first-class Day-2 transactional schema/lock/generation/adapter/shim updater)
    p_update = subparsers.add_parser(
        "update",
        help="Upgrade schema, packs.lock digests, generation, host adapters, and shims (dry-run default).",
    )
    p_update.add_argument(
        "--profile",
        default=None,
        help="Target machine profile (default | minimal | legacy-ai | home-private | work-clean).",
    )
    p_update.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned updates without mutating disk (default unless --apply is set).",
    )
    p_update.add_argument(
        "--apply",
        action="store_true",
        help="Commit transactional update generation, host adapters, and shims.",
    )
    p_update.add_argument(
        "--check",
        action="store_true",
        help="Check whether schema, locks, or shims require updates (zero mutations).",
    )
    p_update.add_argument(
        "--with-live-hosts",
        action="store_true",
        help="Apply host adapters directly into live home IDE folders during --apply.",
    )
    p_update.add_argument(
        "--no-agy-validate",
        action="store_true",
        help="Skip optional post-update `agy plugin validate --strict` check.",
    )
    p_update.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_update.set_defaults(_handler=core.cmd_update)

    # 17. logs {tail, search, stats, export, record, prune}
    p_logs = subparsers.add_parser(
        "logs",
        help="Structured ANSI log viewer, FTS5 search, stats, multi-format export, and pruning.",
    )
    logs_sub = p_logs.add_subparsers(dest="logs_action", required=True)

    p_logs_tail = logs_sub.add_parser("tail", help="Display recent structured runtime logs.")
    p_logs_tail.add_argument("--level", default=None)
    p_logs_tail.add_argument("--service", default=None)
    p_logs_tail.add_argument("--component", default=None)
    p_logs_tail.add_argument("--trace-id", default=None)
    p_logs_tail.add_argument("--since", default=None)
    p_logs_tail.add_argument("--limit", type=int, default=50)
    p_logs_tail.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_logs_tail.add_argument("--json", action="store_true")

    p_logs_search = logs_sub.add_parser("search", help="Full-text FTS5 search across logs.")
    p_logs_search.add_argument("query_pos", nargs="?", default=None, help="Search query text.")
    p_logs_search.add_argument("--query", default=None, help="Search query text.")
    p_logs_search.add_argument("--level", default=None)
    p_logs_search.add_argument("--service", default=None)
    p_logs_search.add_argument("--trace-id", default=None)
    p_logs_search.add_argument("--since", default=None)
    p_logs_search.add_argument("--limit", type=int, default=50)
    p_logs_search.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_logs_search.add_argument("--json", action="store_true")

    p_logs_stats = logs_sub.add_parser("stats", help="Show log volume statistics by level and service.")
    p_logs_stats.add_argument("--json", action="store_true")

    p_logs_exp = logs_sub.add_parser("export", help="Export logs in 8 formats (json|jsonl|csv|tsv|txt|ansi|md|html).")
    p_logs_exp.add_argument(
        "--format",
        choices=("json", "jsonl", "ndjson", "csv", "tsv", "txt", "ansi", "md", "markdown", "html"),
        default="json",
    )
    p_logs_exp.add_argument("--output", default=None, help="Optional output file path.")
    p_logs_exp.add_argument("--level", default=None)
    p_logs_exp.add_argument("--service", default=None)
    p_logs_exp.add_argument("--query", default=None)
    p_logs_exp.add_argument("--trace-id", default=None)
    p_logs_exp.add_argument("--since", default=None)
    p_logs_exp.add_argument("--limit", type=int, default=500)
    p_logs_exp.add_argument("--json", action="store_true")

    p_logs_rec = logs_sub.add_parser("record", help="Record a structured log entry.")
    p_logs_rec.add_argument("message", help="Log message text.")
    p_logs_rec.add_argument("--level", default="INFO")
    p_logs_rec.add_argument("--service", default="core")
    p_logs_rec.add_argument("--component", default="cli")
    p_logs_rec.add_argument("--trace-id", default="")
    p_logs_rec.add_argument("--event-code", default="")
    p_logs_rec.add_argument("--duration-ms", type=float, default=None)
    p_logs_rec.add_argument("--context", default=None, help="Optional JSON object string.")
    p_logs_rec.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_logs_rec.add_argument("--json", action="store_true")

    p_logs_prune = logs_sub.add_parser("prune", help="Prune old or excess log entries.")
    p_logs_prune.add_argument("--max-rows", type=int, default=100000)
    p_logs_prune.add_argument("--max-age-days", type=int, default=30)
    p_logs_prune.add_argument("--json", action="store_true")
    p_logs.set_defaults(_handler=core.cmd_logs)

    # 18. services {list, status, check, repair, enable, disable}
    p_services = subparsers.add_parser(
        "services",
        help="6-state ecosystem service monitor and transactional self-healing.",
    )
    svc_sub = p_services.add_subparsers(dest="services_action", required=True)

    for svc_view_cmd in ("list", "status", "check"):
        p_sv = svc_sub.add_parser(svc_view_cmd, help=f"Execute services {svc_view_cmd}.")
        p_sv.add_argument("--state", default=None, help="Filter by state (active|enabled|available|deactivated|broken|repaired).")
        p_sv.add_argument("--service", default=None, help="Optional service_id filter.")
        p_sv.add_argument("--color", choices=("auto", "always", "never"), default="auto")
        p_sv.add_argument("--json", action="store_true")

    p_sv_rep = svc_sub.add_parser("repair", help="Repair broken services (dry-run by default unless --apply).")
    p_sv_rep.add_argument("--service", default=None, help="Target service_id to repair.")
    p_sv_rep.add_argument("--all", dest="repair_all", action="store_true", help="Repair all broken services.")
    p_sv_rep.add_argument("--dry-run", action="store_true")
    p_sv_rep.add_argument("--apply", action="store_true")
    p_sv_rep.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_sv_rep.add_argument("--json", action="store_true")

    for svc_toggle_cmd in ("enable", "disable"):
        p_st = svc_sub.add_parser(svc_toggle_cmd, help=f"{svc_toggle_cmd.title()} a plugin service.")
        p_st.add_argument("service_pos", nargs="?", default=None, help="Service id (e.g. plugin:<name>).")
        p_st.add_argument("--service", default=None, help="Service id (e.g. plugin:<name>).")
        p_st.add_argument("--dry-run", action="store_true")
        p_st.add_argument("--apply", action="store_true")
        p_st.add_argument("--json", action="store_true")
    p_services.set_defaults(_handler=core.cmd_services)

    # 19. audit-log {list, verify, export}
    p_audit = subparsers.add_parser(
        "audit-log",
        help="Cryptographic QUIPU SHA-256 hash-chained audit ledger inspection and export.",
    )
    audit_sub = p_audit.add_subparsers(dest="audit_action", required=True)

    p_aud_list = audit_sub.add_parser("list", help="List hash-chained audit records.")
    p_aud_list.add_argument("--actor", default=None)
    p_aud_list.add_argument("--action", default=None)
    p_aud_list.add_argument("--category", default=None)
    p_aud_list.add_argument("--outcome", default=None)
    p_aud_list.add_argument("--limit", type=int, default=50)
    p_aud_list.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_aud_list.add_argument("--json", action="store_true")

    p_aud_ver = audit_sub.add_parser("verify", help="Verify cryptographic hash chain integrity.")
    p_aud_ver.add_argument("--json", action="store_true")

    p_aud_exp = audit_sub.add_parser("export", help="Export audit ledger in 8 formats.")
    p_aud_exp.add_argument(
        "--format",
        choices=("json", "jsonl", "ndjson", "csv", "tsv", "txt", "ansi", "md", "markdown", "html"),
        default="json",
    )
    p_aud_exp.add_argument("--output", default=None)
    p_aud_exp.add_argument("--actor", default=None)
    p_aud_exp.add_argument("--action", default=None)
    p_aud_exp.add_argument("--category", default=None)
    p_aud_exp.add_argument("--limit", type=int, default=500)
    p_aud_exp.add_argument("--json", action="store_true")
    p_audit.set_defaults(_handler=core.cmd_audit_log)

    # 20. heal
    p_heal = subparsers.add_parser(
        "heal",
        help="Run transactional self-healing across broken services (dry-run by default unless --apply).",
    )
    p_heal.add_argument("--service", default=None, help="Optional service_id to heal.")
    p_heal.add_argument("--dry-run", action="store_true")
    p_heal.add_argument("--apply", action="store_true")
    p_heal.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_heal.add_argument("--json", action="store_true")
    p_heal.set_defaults(_handler=core.cmd_heal)

    # 21. evolve {status, simulate, epistasis, tinbergen, lineage, export}
    p_evolve = subparsers.add_parser(
        "evolve",
        help="Bio-cybernetic homeostasis, epistasis matrix, Tinbergen 4Q inspector, and mutation shock governor.",
    )
    evo_sub = p_evolve.add_subparsers(dest="evolve_action", required=True)

    p_evo_status = evo_sub.add_parser("status", help="Evaluate ecosystem physiological homeostasis.")
    p_evo_status.add_argument("--no-persist", action="store_true", help="Do not persist snapshot to evolution.sqlite3.")
    p_evo_status.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_evo_status.add_argument("--no-color", action="store_true")
    p_evo_status.add_argument("--json", action="store_true")

    p_evo_sim = evo_sub.add_parser("simulate", help="Simulate candidate pack mutation shock and epistasis.")
    p_evo_sim.add_argument("target", help="Candidate pack directory, archive, or catalog/installed slug.")
    p_evo_sim.add_argument("--max-shock", type=float, default=0.25, help="Maximum allowed shock index (default 0.25).")
    p_evo_sim.add_argument("--allow-saltation", action="store_true", help="Allow deleterious saltation if epistasis is clear.")
    p_evo_sim.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_evo_sim.add_argument("--no-color", action="store_true")
    p_evo_sim.add_argument("--json", action="store_true")

    p_evo_ep = evo_sub.add_parser("epistasis", help="Run pairwise epistasis and worker-policing audit.")
    p_evo_ep.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_evo_ep.add_argument("--no-color", action="store_true")
    p_evo_ep.add_argument("--json", action="store_true")

    p_evo_tin = evo_sub.add_parser("tinbergen", help="Inspect component via Tinbergen's 4 Questions.")
    p_evo_tin.add_argument("target", nargs="?", default="core", help="Component id ('core' or pack slug).")
    p_evo_tin.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_evo_tin.add_argument("--no-color", action="store_true")
    p_evo_tin.add_argument("--json", action="store_true")

    p_evo_lin = evo_sub.add_parser("lineage", help="Show phylogenetic genotype lineage and epistasis events.")
    p_evo_lin.add_argument("--component", default=None, help="Filter lineage by component_id.")
    p_evo_lin.add_argument("--limit", type=int, default=50)
    p_evo_lin.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_evo_lin.add_argument("--no-color", action="store_true")
    p_evo_lin.add_argument("--json", action="store_true")

    p_evo_exp = evo_sub.add_parser("export", help="Export homeostasis report in 8 formats.")
    p_evo_exp.add_argument(
        "--format",
        choices=("json", "jsonl", "ndjson", "csv", "tsv", "txt", "ansi", "md", "markdown", "html"),
        default="json",
    )
    p_evo_exp.add_argument("--output", default=None, help="Optional output file path.")
    p_evo_exp.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p_evo_exp.add_argument("--no-color", action="store_true")
    p_evo_exp.add_argument("--json", action="store_true")
    p_evolve.set_defaults(_handler=core.cmd_evolve)

    # Extended domain-agnostic generic CLI commands (53 commands, zero domain tokens).
    ext.register_extended_commands(subparsers)

    # Dynamic pack CLI command registration (ZERO hardcoded domain subcommands).
    if not getattr(resolved_registry, "_defer_cli_registration", False):
        resolved_registry.pm.hook.register_cli_commands(subparsers=subparsers)

    return parser, resolved_config, resolved_registry


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
) -> int:
    """Primary entrypoint for `<slug>` CLI microkernel."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    out_stream = core.default_stdout(stdout)

    if config is None:
        cfg_dir, profile = _extract_pre_flags(raw_argv)
        config = load_config(config_dir=cfg_dir, profile=profile)

    effective_registry = registry
    if effective_registry is None and _can_use_lazy_registry(raw_argv):
        effective_registry = LazyPackRegistry(config=config)

    parser, resolved_config, resolved_registry = build_parser(
        config=config,
        registry=effective_registry,
    )
    args = parser.parse_args(raw_argv)

    if not getattr(args, "command", None):
        parser.print_help(out_stream)
        return 0

    handler = getattr(args, "_handler", None)
    if callable(handler):
        return int(handler(args, resolved_config, resolved_registry, out_stream))

    pack_func = getattr(args, "func", None)
    if callable(pack_func):
        res = pack_func(args)
        return int(res) if isinstance(res, int) else 0

    parser.print_help(out_stream)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
