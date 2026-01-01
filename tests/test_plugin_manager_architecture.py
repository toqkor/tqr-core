"""Tests for modular zero-plugin-knowledge microkernel, audit extensions, and Plugin Manager."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any

from tqr.cli.main import CORE_COMMANDS
from tqr.cli.main import main as cli_main
from tqr.config import TqrConfig, load_config, validate_config_dir
from tqr.installer.planner import (
    render_config_schema_json,
    render_config_toml,
    render_identity_toml,
)
from tqr.installer.preflight import detect_platform
from tqr.installer.presets import (
    InstallerSelection,
    default_paths_for_slug,
    discover_battery_catalog,
    resolve_preset,
    validate_batteries,
)
from tqr.lifecycle.publish_audit import (
    BINARY_EXTENSIONS,
    PROHIBITED_BINARY_SUFFIXES,
    run_publish_audit,
)
from tqr.mcp.server import (
    CORE_TOOL_NAMES,
    MINIMAL_PROFILE_CORE_TOOLS,
    TRIAD_PROFILE_CORE_TOOLS,
    create_mcp_server,
)
from tqr.plugins.manager import (
    activate_plugin,
    discover_catalog,
    install_plugin,
    list_plugins,
    search_catalog,
    uninstall_plugin,
    update_plugin,
)
from tqr.sdk.bridges import (
    PackBridgeHub,
    collect_audit_extensions,
    collect_plugin_lifecycle,
    collect_workbench_assets,
)
from tqr.sdk.hookspecs import HarnessPackSpec, hookimpl
from tqr.sdk.registry import PackRegistry
from tqr.server.workbench_ui import collect_workbench_views, render_workbench_html

_CORE_SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "tqr"
_HARDCODED_BATTERY_LITERAL_RE = re.compile(r"^battery-[a-z0-9-]+$")


def _make_isolated_workspace(
    root: Path,
    *,
    slug: str = "tqr",
    display_name: str = "TQR",
    profile: str = "default",
    extra_config_toml: str = "",
) -> tuple[Path, TqrConfig]:
    """Create a fully isolated Flat-XDG workspace with valid schema and 0 plugins."""
    home = root / "home"
    paths = default_paths_for_slug(slug, home=home)
    cfg_dir = Path(paths["config_dir"])
    data_dir = Path(paths["data_dir"])
    state_dir = Path(paths["state_dir"])
    cache_dir = Path(paths["cache_dir"])
    packs_dir = Path(paths["packs_dir"])

    for d in (
        cfg_dir / "conf.d",
        cfg_dir / "profiles",
        cfg_dir / "secrets",
        data_dir / "workflows",
        data_dir / "vaults",
        state_dir / "generations",
        state_dir / "logs",
        cache_dir,
        Path(paths["core_dir"]),
        Path(paths["genesis_dir"]),
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        home / ".ai",
    ):
        d.mkdir(parents=True, exist_ok=True)

    selection = InstallerSelection(
        slug=slug,
        display_name=display_name,
        preset="custom",
        batteries=(),
        active_profile=profile,
        legacy_ai_path=str(home / ".ai"),
        paths=paths,
    )
    platform = detect_platform()
    (cfg_dir / "identity.toml").write_text(render_identity_toml(selection), encoding="utf-8")
    (cfg_dir / "config.schema.json").write_text(render_config_schema_json(), encoding="utf-8")
    cfg_text = render_config_toml(selection, platform)
    if extra_config_toml:
        cfg_text = cfg_text.rstrip() + "\n\n" + extra_config_toml.strip() + "\n"
    (cfg_dir / "config.toml").write_text(cfg_text, encoding="utf-8")
    (cfg_dir / "secrets" / "credentials.env").write_text("# empty\n", encoding="utf-8")
    return cfg_dir, load_config(config_dir=cfg_dir, profile=profile)


def _write_demo_plugin(
    target_dir: Path,
    *,
    name: str = "demo-widget",
    version: str = "1.0.0",
    tier: str = "public",
    requires_core: str | None = None,
    depends_on: list[str] | None = None,
    bad_ast: bool = False,
    oversized_hooks: bool = False,
    fail_on_update: bool = False,
    module_name: str | None = None,
) -> Path:
    """Create a complete synthetic HarnessPack plugin directory on disk."""
    target_dir.mkdir(parents=True, exist_ok=True)
    mod_name = module_name or f"{name.replace('-', '_')}_mod"
    lines = [
        'pack_protocol = "harness-pack/v1.1"',
        f'name = "{name}"',
        f'version = "{version}"',
        f'tier = "{tier}"',
        f'entry_module = "{mod_name}:DemoPlugin"',
        f'description = "Demo plugin {name} v{version}"',
    ]
    if tier == "private":
        lines.append("private_quarantined = true")
        lines.append("allow_public_release = false")
    else:
        lines.append("private_quarantined = false")
        lines.append("allow_public_release = true")
    if requires_core:
        lines.append(f'requires_core = "{requires_core}"')
    if depends_on:
        deps_str = ", ".join(json.dumps(d) for d in depends_on)
        lines.append(f"depends_on = [{deps_str}]")
    (target_dir / "pack.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    if bad_ast:
        plugin_py = (
            "import os\n"
            "def boom():\n"
            '    os.system("echo insecure")\n'
        )
    else:
        if fail_on_update:
            update_body = '                    raise RuntimeError("simulated v1.2.0 migration failure")'
        else:
            update_body = (
                "                    self._record(config, 'on_update', pack_info)\n"
                f'                    return {{"ok": True, "hook": "on_update", "version": "{version}"}}'
            )
        plugin_py = textwrap.dedent(
            f'''\
            from __future__ import annotations
            import json
            from pathlib import Path
            from typing import Any
            from tqr.sdk.hookspecs import hookimpl

            class DemoPlugin:
                def _record(self, config: Any, event: str, pack_info: Any) -> None:
                    if config is None:
                        return
                    state_dir = Path(config.state_dir) / "{name}"
                    state_dir.mkdir(parents=True, exist_ok=True)
                    log_file = state_dir / "lifecycle.jsonl"
                    rec = {{"event": event, "version": "{version}", "pack": getattr(pack_info, "name", "{name}")}}
                    with log_file.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(rec) + "\\n")

                @hookimpl
                def register_workbench_views(self) -> list[dict[str, Any]]:
                    return [
                        {{
                            "id": "{name}-view",
                            "label": "{name} v{version}",
                            "route": "#view={name}",
                            "endpoint": "/api/v1/packs",
                            "pack": "{name}",
                            "order": 35,
                        }}
                    ]

                @hookimpl
                def register_plugin_lifecycle(self) -> dict[str, Any]:
                    return {{
                        "pack": "{name}",
                        "on_install": self._on_install,
                        "on_activate": self._on_activate,
                        "on_update": self._on_update,
                        "on_deactivate": self._on_deactivate,
                        "on_uninstall": self._on_uninstall,
                    }}

                def _on_install(self, config: Any = None, pack_info: Any = None) -> dict[str, Any]:
                    self._record(config, "on_install", pack_info)
                    return {{"ok": True, "hook": "on_install", "version": "{version}"}}

                def _on_activate(self, config: Any = None, pack_info: Any = None) -> dict[str, Any]:
                    self._record(config, "on_activate", pack_info)
                    return {{"ok": True, "hook": "on_activate", "version": "{version}"}}

                def _on_update(self, config: Any = None, pack_info: Any = None) -> dict[str, Any]:
{update_body}

                def _on_deactivate(self, config: Any = None, pack_info: Any = None) -> dict[str, Any]:
                    self._record(config, "on_deactivate", pack_info)
                    return {{"ok": True, "hook": "on_deactivate", "version": "{version}"}}

                def _on_uninstall(self, config: Any = None, pack_info: Any = None) -> dict[str, Any]:
                    self._record(config, "on_uninstall", pack_info)
                    return {{"ok": True, "hook": "on_uninstall", "version": "{version}"}}
            '''
        )
    (target_dir / f"{mod_name}.py").write_text(plugin_py, encoding="utf-8")

    if oversized_hooks:
        (target_dir / "hooks.json").write_text('{"pad": "' + ("x" * 9000) + '"}', encoding="utf-8")

    return target_dir


class TestPluginManagerArchitecture(unittest.TestCase):
    """Comprehensive verification of the Zero-Plugin-Knowledge microkernel & Plugin Manager."""

    def test_ast_zero_hardcoded_battery_or_maintenance_route_literals(self) -> None:
        battery_hits: list[tuple[str, int, str]] = []
        maint_hits: list[tuple[str, int, str]] = []

        for py_file in sorted(_CORE_SRC_ROOT.rglob("*.py")):
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            rel = py_file.relative_to(_CORE_SRC_ROOT).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    val = node.value
                    if _HARDCODED_BATTERY_LITERAL_RE.fullmatch(val):
                        battery_hits.append((rel, getattr(node, "lineno", 0), val))
                    if "#tqr-maintenance" in val:
                        maint_hits.append((rel, getattr(node, "lineno", 0), val))

        self.assertEqual(battery_hits, [], f"Hardcoded battery literals found: {battery_hits}")
        self.assertEqual(maint_hits, [], f"Hardcoded #tqr-maintenance literals found: {maint_hits}")

    def test_22_hookspecs_and_configurable_audit_extensions(self) -> None:
        hook_methods = {name for name in dir(HarnessPackSpec) if name.startswith("register_")}
        self.assertEqual(len(hook_methods), 24)
        self.assertTrue(
            {
                "register_workbench_assets",
                "register_audit_extensions",
                "register_plugin_lifecycle",
                "register_monitored_services",
                "register_evolution_policies",
            }.issubset(hook_methods)
        )

        # Font extensions must NOT be hardcoded in BINARY_EXTENSIONS.
        for font_ext in (".ttf", ".otf", ".woff", ".woff2"):
            self.assertNotIn(font_ext, BINARY_EXTENSIONS)
        # Core prohibited binary suffixes must remain intact.
        for core_prohibited in (".db", ".sqlite", ".sqlite3", ".so"):
            self.assertIn(core_prohibited, PROHIBITED_BINARY_SUFFIXES)

        with tempfile.TemporaryDirectory(prefix="tqr-audit-ext-") as td:
            tmp = Path(td)
            repo = tmp / "sample_repo"
            repo.mkdir()
            (repo / "README.md").write_text("# Clean Sample Repo\n", encoding="utf-8")
            # Put a synthetic binary font file containing invalid UTF-8 bytes.
            (repo / "font.woff2").write_bytes(b"\x77\x4f\x46\x32\xff\xfe\x00\x01")
            (repo / "PUBLISH_ALLOWLIST.toml").write_text(
                textwrap.dedent(
                    """\
                    [allowlist]
                    paths = ["README.md", "font.woff2", "PUBLISH_ALLOWLIST.toml"]

                    [allowlist.extensions]
                    binary_extensions = [".woff2", ".ttf"]
                    """
                ),
                encoding="utf-8",
            )
            rep_allow = run_publish_audit(repo, strict=True, require_allowlist=True)
            self.assertTrue(rep_allow.passed, f"Expected pass with [allowlist.extensions]: {rep_allow.findings}")

            # Invalid extension in [allowlist.extensions] must fail closed.
            (repo / "PUBLISH_ALLOWLIST.toml").write_text(
                textwrap.dedent(
                    """\
                    [allowlist]
                    paths = ["README.md", "font.woff2", "PUBLISH_ALLOWLIST.toml"]

                    [allowlist.extensions]
                    binary_extensions = [".db"]
                    """
                ),
                encoding="utf-8",
            )
            rep_bad_ext = run_publish_audit(repo, strict=True, require_allowlist=True)
            self.assertFalse(rep_bad_ext.passed)
            self.assertTrue(any(f.rule_id == "ALLOW-EXT-001" for f in rep_bad_ext.findings))

            # Config [publish_audit] + prohibited_digests_files + schema validation.
            secret_word = "ultra_custom_forbidden_token_xyz"
            tok_digest = hashlib.sha256(secret_word.encode("utf-8")).hexdigest()
            custom_path = "/srv/restricted_vault"
            path_digest = hashlib.sha256(custom_path.encode("utf-8")).hexdigest()

            cfg_dir, _ = _make_isolated_workspace(
                tmp / "cfg_ws",
                extra_config_toml=textwrap.dedent(
                    """\
                    [publish_audit]
                    extra_binary_extensions = [".woff2", ".otf"]
                    extra_prohibited_suffixes = [".custombin"]
                    prohibited_digests_files = ["extra_digests.toml"]

                    [plugins]
                    catalogs = []
                    """
                ),
            )
            (cfg_dir / "extra_digests.toml").write_text(
                f'[token_digests]\n"{tok_digest}" = "custom_tok_01"\n\n'
                f'[path_digests]\n"{path_digest}" = "custom_path_01"\n',
                encoding="utf-8",
            )
            # Schema validation permits [publish_audit] and [plugins] cleanly.
            self.assertEqual(validate_config_dir(cfg_dir), [])
            cfg = load_config(config_dir=cfg_dir)

            repo2 = tmp / "repo2"
            repo2.mkdir()
            (repo2 / "notes.txt").write_text(
                f"Mentions {secret_word} and {custom_path}/file.dat\n",
                encoding="utf-8",
            )
            (repo2 / "artifact.custombin").write_bytes(b"binary")
            (repo2 / "core.sqlite3").write_bytes(b"sqlite")

            rep_cfg = run_publish_audit(repo2, strict=False, require_allowlist=False, config=cfg)
            self.assertFalse(rep_cfg.passed)
            rule_ids = {f.rule_id for f in rep_cfg.findings}
            self.assertIn("PRIV-TOKEN", rule_ids)
            self.assertIn("PRIV-PATH", rule_ids)
            self.assertIn("BIN-001", rule_ids)
            bin_paths = {f.path for f in rep_cfg.findings if f.rule_id == "BIN-001"}
            self.assertIn("artifact.custombin", bin_paths)
            self.assertIn("core.sqlite3", bin_paths)

            # Registry register_audit_extensions() hook works additively.
            reg_tok = "registry_forbidden_marker_999"
            reg_digest = hashlib.sha256(reg_tok.encode("utf-8")).hexdigest()

            class _AuditPlugin:
                name = "audit-ext-demo"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

                @hookimpl
                def register_audit_extensions(self) -> dict[str, Any]:
                    return {
                        "pack": "audit-ext-demo",
                        "binary_extensions": [".ttf", ".otf"],
                        "prohibited_suffixes": [".regbin"],
                        "prohibited_token_digests": {reg_digest: "reg_tok_01"},
                    }

            reg = PackRegistry(config=cfg)
            reg.register_plugin(_AuditPlugin())
            self.assertEqual(len(collect_audit_extensions(reg)), 1)

            repo3 = tmp / "repo3"
            repo3.mkdir()
            (repo3 / "leak.txt").write_text(f"Found {reg_tok}\n", encoding="utf-8")
            (repo3 / "blob.regbin").write_bytes(b"\x00\x01")
            rep_reg = run_publish_audit(repo3, strict=False, require_allowlist=False, registry=reg)
            self.assertFalse(rep_reg.passed)
            self.assertTrue(any(f.rule_id == "PRIV-TOKEN" for f in rep_reg.findings))
            self.assertTrue(any(f.rule_id == "BIN-001" and f.path == "blob.regbin" for f in rep_reg.findings))

    def test_bare_zero_plugin_kernel_boot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-bare-kernel-") as td:
            cfg_dir, cfg = _make_isolated_workspace(
                Path(td),
                slug="bareos",
                display_name="BareOS",
                extra_config_toml="[plugins]\ncatalogs = []\n",
            )
            bats, descs, presets = discover_battery_catalog(config=cfg)
            self.assertEqual(bats, ())
            self.assertEqual(descs, {})
            self.assertEqual(presets, {"minimal": (), "recommended": (), "full-generic": ()})
            self.assertEqual(resolve_preset("minimal", config=cfg), ())

            # validate_batteries still rejects non-battery patterns with PUBLIC_SAFE_BATTERIES error.
            with self.assertRaisesRegex(ValueError, "PUBLIC_SAFE_BATTERIES"):
                validate_batteries(["not-a-battery"], catalog=())

            # PackRegistry.discover boots with 0 packs and 0 load errors.
            reg = PackRegistry.discover(cfg)
            self.assertEqual(reg.list_packs(), [])
            self.assertEqual(reg.load_errors, [])

            # CLI `doctor --json` passes on 0-plugin bare kernel.
            out = io.StringIO()
            rc = cli_main(["--config-dir", str(cfg_dir), "doctor", "--json"], stdout=out)
            self.assertEqual(rc, 0)
            doc = json.loads(out.getvalue())
            self.assertTrue(doc["ok"])
            self.assertEqual(doc["slug"], "bareos")
            self.assertEqual(len(CORE_COMMANDS), 76)
            self.assertIn("plugin", CORE_COMMANDS)
            self.assertIn("logs", CORE_COMMANDS)
            self.assertIn("services", CORE_COMMANDS)
            self.assertIn("audit-log", CORE_COMMANDS)
            self.assertIn("heal", CORE_COMMANDS)
            self.assertIn("evolve", CORE_COMMANDS)

            # MCP server boots cleanly with 20 full tools (minimal unchanged).
            mcp_full = create_mcp_server(config=cfg, registry=reg, profile="full")
            self.assertEqual(len(CORE_TOOL_NAMES), 20)
            self.assertIn("plugin_manage", mcp_full.tool_names())
            self.assertIn("obs_monitor", mcp_full.tool_names())
            self.assertIn("evo_governor", mcp_full.tool_names())
            self.assertNotIn("plugin_manage", TRIAD_PROFILE_CORE_TOOLS)
            self.assertNotIn("plugin_manage", MINIMAL_PROFILE_CORE_TOOLS)

            # Workbench renders BareOS + built-in Plugins view + dynamic #bareos-maintenance route.
            views = collect_workbench_views(cfg, reg)
            self.assertTrue(any(v.id == "plugins" and v.order == 52 for v in views))
            html_out = render_workbench_html(cfg, reg)
            self.assertIn("BareOS OS", html_out)
            self.assertIn("#view=plugins", html_out)
            self.assertIn("#bareos-maintenance", html_out)
            self.assertNotIn("battery-os-dashboard", html_out)
            self.assertNotIn("#tqr-maintenance", html_out)

    def test_workbench_assets_priority_ordering_and_xss_cdn_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-wb-assets-") as td:
            _, cfg = _make_isolated_workspace(Path(td), extra_config_toml="[plugins]\ncatalogs = []\n")
            reg = PackRegistry(config=cfg)

            class _PackLate:
                name = "pack-late"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

                @hookimpl
                def register_workbench_assets(self) -> dict[str, Any]:
                    return {
                        "pack": "pack-late",
                        "stylesheets": [
                            {"href": "/api/v1/packs/pack-late/assets/late.css", "priority": 50},
                            {"href": "https://cdn.example.com/evil.css", "priority": 1},
                            {"href": "javascript:alert(1)", "priority": 1},
                            {"href": "/api/v1/packs/pack-early/assets/spoof.css", "priority": 1},
                            {"href": "/api/v1/packs/pack-late/../escape.css", "priority": 1},
                        ],
                        "module_scripts": [
                            {"src": "/api/v1/packs/pack-late/ui/late.js", "priority": 50},
                            {"src": "http://evil.local/pwn.js", "priority": 1},
                            {"src": "data:text/javascript,alert(1)", "priority": 1},
                        ],
                    }

            class _PackEarly:
                name = "pack-early"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

                @hookimpl
                def register_workbench_views(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "id": "enterprise-hub",
                            "label": "Enterprise Hub",
                            "route": "#view=enterprise-hub",
                            "endpoint": "/api/v1/os/overview",
                            "pack": "pack-early",
                            "order": 30,
                        }
                    ]

                @hookimpl
                def register_workbench_assets(self) -> dict[str, Any]:
                    return {
                        "pack": "pack-early",
                        "stylesheets": [
                            {"href": "/api/v1/packs/pack-early/assets/early.css", "priority": 10},
                        ],
                        "module_scripts": [
                            {"src": "/api/v1/packs/pack-early/ui/early.js", "priority": 10},
                        ],
                    }

            reg.register_plugin(_PackLate())
            reg.register_plugin(_PackEarly())

            hub = PackBridgeHub(reg)
            self.assertEqual(len(collect_workbench_assets(reg)), 2)
            self.assertEqual(len(hub.workbench_assets()), 2)

            # View order sorting: agy-bridge (20) < enterprise-hub (30) < factory (40) < framework (50) < plugins (52)
            views = collect_workbench_views(cfg, reg)
            view_ids = [v.id for v in views]
            self.assertLess(view_ids.index("agy-bridge"), view_ids.index("enterprise-hub"))
            self.assertLess(view_ids.index("enterprise-hub"), view_ids.index("factory"))
            self.assertLess(view_ids.index("framework"), view_ids.index("plugins"))

            html_out = render_workbench_html(cfg, reg)
            early_css = "/api/v1/packs/pack-early/assets/early.css"
            late_css = "/api/v1/packs/pack-late/assets/late.css"
            early_js = "/api/v1/packs/pack-early/ui/early.js"
            late_js = "/api/v1/packs/pack-late/ui/late.js"
            self.assertIn(early_css, html_out)
            self.assertIn(late_css, html_out)
            self.assertLess(html_out.index(early_css), html_out.index(late_css))
            self.assertIn(early_js, html_out)
            self.assertIn(late_js, html_out)
            self.assertLess(html_out.index(early_js), html_out.index(late_js))

            # Malicious / CDN / cross-pack / traversal URLs strictly rejected.
            for forbidden in (
                "cdn.example.com",
                "evil.local",
                "data:text/javascript",
                "spoof.css",
                "escape.css",
            ):
                self.assertNotIn(forbidden, html_out)
            self.assertIn('"enqueued_pack_sources": ["pack-early", "pack-late"]', html_out)

    def test_plugin_manager_e2e_sources_lifecycle_rollback_cli_and_mcp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-pm-e2e-") as td:
            tmp = Path(td)
            cfg_dir, cfg = _make_isolated_workspace(tmp / "ws")

            # Prepare a local catalog.toml with one battery plugin.
            packs_dir = cfg.packs_dir
            bat_src = _write_demo_plugin(
                packs_dir / "batteries" / "battery-demo-cat",
                name="battery-demo-cat",
                version="1.0.0",
                tier="battery",
                module_name="bat_demo_cat_mod",
            )
            (packs_dir / "catalog.toml").write_text(
                textwrap.dedent(
                    """\
                    [catalog]
                    schema_version = "1.0"

                    [presets]
                    minimal = ["battery-demo-cat"]
                    recommended = ["battery-demo-cat"]
                    "full-generic" = ["battery-demo-cat"]

                    [[plugins]]
                    name = "battery-demo-cat"
                    tier = "battery"
                    version = "1.0.0"
                    relative_path = "batteries/battery-demo-cat"
                    description = "Catalog demo starter battery"
                    presets = ["minimal", "recommended", "full-generic"]
                    allow_public_release = true
                    private_quarantined = false
                    """
                ),
                encoding="utf-8",
            )
            cfg = load_config(config_dir=cfg_dir)

            # 1. Catalog discovery & search
            cat = discover_catalog(cfg)
            self.assertEqual(cat["total"], 1)
            self.assertEqual(cat["plugins"][0]["name"], "battery-demo-cat")
            found = search_catalog(cfg, query="starter", tier="battery")
            self.assertEqual(found["total"], 1)

            # 2. Install from catalog slug via CLI (including lifecycle hooks + config.toml battery enablement)
            out = io.StringIO()
            rc = cli_main(
                ["--config-dir", str(cfg_dir), "plugin", "install", "battery-demo-cat", "--json"],
                stdout=out,
            )
            self.assertEqual(rc, 0, out.getvalue())
            inst_res = json.loads(out.getvalue())
            self.assertTrue(inst_res["ok"])
            self.assertTrue(inst_res["lifecycle"]["on_install"]["invoked"])
            self.assertTrue(inst_res["lifecycle"]["on_activate"]["invoked"])
            self.assertIn("battery-demo-cat", load_config(config_dir=cfg_dir).enabled_batteries)
            self.assertTrue((cfg.data_dir / "installed-packs" / "battery-demo-cat" / "current" / "pack.toml").is_file())
            self.assertTrue((cfg.state_dir / "battery-demo-cat" / "lifecycle.jsonl").is_file())

            # 3. Deactivate & activate via CLI
            out_deact = io.StringIO()
            self.assertEqual(
                cli_main(["--config-dir", str(cfg_dir), "plugin", "deactivate", "battery-demo-cat", "--json"], stdout=out_deact),
                0,
            )
            self.assertEqual(json.loads(out_deact.getvalue())["status"], "suspended")
            self.assertNotIn("battery-demo-cat", load_config(config_dir=cfg_dir).enabled_batteries)
            self.assertIsNone(PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("battery-demo-cat"))

            out_act = io.StringIO()
            self.assertEqual(
                cli_main(["--config-dir", str(cfg_dir), "plugin", "activate", "battery-demo-cat", "--json"], stdout=out_act),
                0,
            )
            self.assertEqual(json.loads(out_act.getvalue())["status"], "active")
            self.assertIsNotNone(PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("battery-demo-cat"))

            # 4. Update v1.0.0 -> v1.1.0, then verify auto-rollback on invalid v1.2.0!
            _write_demo_plugin(
                bat_src,
                name="battery-demo-cat",
                version="1.1.0",
                tier="battery",
                module_name="bat_demo_cat_mod",
            )
            upd_ok = update_plugin(load_config(config_dir=cfg_dir), "battery-demo-cat")
            self.assertTrue(upd_ok["ok"], upd_ok)
            self.assertEqual(upd_ok["from_version"], "1.0.0")
            self.assertEqual(upd_ok["to_version"], "1.1.0")
            self.assertTrue(upd_ok["lifecycle"]["invoked"])
            self.assertEqual(
                PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("battery-demo-cat").version,
                "1.1.0",
            )

            # Stage invalid v1.2.0 with CWE-78 AST violation -> must auto-rollback preserving v1.1.0!
            _write_demo_plugin(
                bat_src,
                name="battery-demo-cat",
                version="1.2.0",
                tier="battery",
                bad_ast=True,
                module_name="bat_demo_cat_mod",
            )
            upd_bad_ast = update_plugin(load_config(config_dir=cfg_dir), "battery-demo-cat")
            self.assertFalse(upd_bad_ast["ok"])
            self.assertTrue(upd_bad_ast["rolled_back"])
            self.assertEqual(
                PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("battery-demo-cat").version,
                "1.1.0",
            )

            # Stage v1.2.0 whose on_update hook raises -> post-commit rollback restores v1.1.0!
            _write_demo_plugin(
                bat_src,
                name="battery-demo-cat",
                version="1.2.0",
                tier="battery",
                fail_on_update=True,
                module_name="bat_demo_cat_mod",
            )
            upd_hook_fail = update_plugin(load_config(config_dir=cfg_dir), "battery-demo-cat")
            self.assertFalse(upd_hook_fail["ok"])
            self.assertTrue(upd_hook_fail["rolled_back"])
            self.assertEqual(
                PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("battery-demo-cat").version,
                "1.1.0",
            )

            # 5. Uninstall preserving state vs --purge-state
            uninst_keep = uninstall_plugin(load_config(config_dir=cfg_dir), "battery-demo-cat", purge_state=False)
            self.assertTrue(uninst_keep["ok"])
            self.assertTrue(uninst_keep["removed_managed_dir"])
            self.assertFalse(uninst_keep["state_purged"])
            self.assertTrue((cfg.state_dir / "battery-demo-cat" / "lifecycle.jsonl").is_file())
            self.assertFalse((cfg.data_dir / "installed-packs" / "battery-demo-cat").exists())
            # Source workspace dir untouched!
            self.assertTrue(bat_src.is_dir())

            # 6. Local directory editable --link install + uninstall with purge_state=True (never deletes linked dir!)
            linked_src = _write_demo_plugin(
                tmp / "local_linked_pack",
                name="linked-demo",
                version="1.0.0",
                tier="public",
                module_name="linked_demo_mod",
            )
            link_res = install_plugin(load_config(config_dir=cfg_dir), str(linked_src), link=True)
            self.assertTrue(link_res["ok"], link_res)
            self.assertEqual(link_res["plugin"]["install_mode"], "linked")
            self.assertIsNotNone(PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("linked-demo"))

            uninst_purge = uninstall_plugin(load_config(config_dir=cfg_dir), "linked-demo", purge_state=True)
            self.assertTrue(uninst_purge["ok"])
            self.assertFalse(uninst_purge["removed_managed_dir"])
            self.assertTrue(uninst_purge["state_purged"])
            self.assertFalse((cfg.state_dir / "linked-demo").exists())
            self.assertTrue(linked_src.is_dir())

            # 7. Archive (.tar.gz) install with SHA-256 verification + traversal rejection
            arch_src = _write_demo_plugin(
                tmp / "arch_src" / "tar-demo",
                name="tar-demo",
                version="1.0.0",
                tier="public",
                module_name="tar_demo_mod",
            )
            tar_path = tmp / "tar-demo-1.0.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                tf.add(arch_src, arcname="tar-demo")
            tar_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()

            bad_sha_res = install_plugin(
                load_config(config_dir=cfg_dir),
                str(tar_path),
                expected_sha256="0" * 64,
            )
            self.assertFalse(bad_sha_res["ok"])

            good_tar_res = install_plugin(
                load_config(config_dir=cfg_dir),
                str(tar_path),
                expected_sha256=tar_sha,
            )
            self.assertTrue(good_tar_res["ok"], good_tar_res)

            # Malicious path-traversal archive rejected cleanly.
            evil_tar = tmp / "evil.tar.gz"
            with tarfile.open(evil_tar, "w:gz") as tf:
                ti = tarfile.TarInfo(name="../escape.txt")
                payload = b"pwn"
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            evil_res = install_plugin(load_config(config_dir=cfg_dir), str(evil_tar))
            self.assertFalse(evil_res["ok"])

            # 8. Local temp Git repo install (with #subdirectory + arg-injection guard)
            if shutil.which("git"):
                git_repo = tmp / "demo_git_repo"
                sub_pkg = _write_demo_plugin(
                    git_repo / "packs" / "git-demo",
                    name="git-demo",
                    version="1.0.0",
                    tier="public",
                    module_name="git_demo_mod",
                )
                self.assertTrue((sub_pkg / "pack.toml").is_file())
                for cmd in (
                    ["git", "-C", str(git_repo), "init"],
                    ["git", "-C", str(git_repo), "config", "user.email", "test@example.com"],
                    ["git", "-C", str(git_repo), "config", "user.name", "Test"],
                    ["git", "-C", str(git_repo), "add", "-A"],
                    ["git", "-C", str(git_repo), "-c", "commit.gpgsign=false", "commit", "-m", "init"],
                ):
                    cp = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
                    self.assertEqual(cp.returncode, 0, cp.stderr)

                # Reject arg-injection URL or ref starting with '-'
                inj_res = install_plugin(load_config(config_dir=cfg_dir), "-u/tmp/evil")
                self.assertFalse(inj_res["ok"])
                inj_ref = install_plugin(
                    load_config(config_dir=cfg_dir),
                    f"git+file://{git_repo}#subdirectory=packs/git-demo",
                    ref="--upload-pack=evil",
                )
                self.assertFalse(inj_ref["ok"])

                git_res = install_plugin(
                    load_config(config_dir=cfg_dir),
                    f"git+file://{git_repo}#subdirectory=packs/git-demo",
                )
                self.assertTrue(git_res["ok"], git_res)
                self.assertEqual(git_res["plugin"]["name"], "git-demo")

            # 9. Pre-flight guards: requires_core, depends_on, >8000-char hook, work-clean private block
            req_bad = _write_demo_plugin(
                tmp / "req_bad",
                name="req-bad",
                requires_core=">=99.0.0",
                module_name="req_bad_mod",
            )
            self.assertFalse(install_plugin(load_config(config_dir=cfg_dir), str(req_bad))["ok"])

            dep_bad = _write_demo_plugin(
                tmp / "dep_bad",
                name="dep-bad",
                depends_on=["nonexistent-dep"],
                module_name="dep_bad_mod",
            )
            self.assertFalse(install_plugin(load_config(config_dir=cfg_dir), str(dep_bad))["ok"])

            hook_bad = _write_demo_plugin(
                tmp / "hook_bad",
                name="hook-bad",
                oversized_hooks=True,
                module_name="hook_bad_mod",
            )
            self.assertFalse(install_plugin(load_config(config_dir=cfg_dir), str(hook_bad))["ok"])

            priv_pack = _write_demo_plugin(
                tmp / "priv_pack",
                name="priv-secret",
                tier="private",
                module_name="priv_secret_mod",
            )
            work_clean_cfg = load_config(config_dir=cfg_dir, profile="work-clean")
            priv_res = install_plugin(work_clean_cfg, str(priv_pack))
            self.assertFalse(priv_res["ok"])
            self.assertIn("work-clean", priv_res["error"])

            # 10. MCP `plugin_manage` E2E
            mcp_srv = create_mcp_server(config=load_config(config_dir=cfg_dir), profile="full")
            mcp_list = asyncio.run(
                mcp_srv.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": "plugin_manage", "arguments": {"action": "list"}},
                    }
                )
            )
            self.assertIsInstance(mcp_list, dict)
            listed = mcp_list["result"]["structuredContent"]
            self.assertTrue(any(p["name"] == "tar-demo" for p in listed["plugins"]))

            mcp_deact = asyncio.run(
                mcp_srv.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "plugin_manage",
                            "arguments": {"action": "deactivate", "name": "tar-demo"},
                        },
                    }
                )
            )
            self.assertTrue(mcp_deact["result"]["structuredContent"]["ok"])
            self.assertEqual(mcp_deact["result"]["structuredContent"]["status"], "suspended")

            # Verify collect_plugin_lifecycle bridge returns hooks
            fresh_reg = PackRegistry.discover(load_config(config_dir=cfg_dir))
            activate_plugin(load_config(config_dir=cfg_dir), "tar-demo")
            fresh_reg = PackRegistry.discover(load_config(config_dir=cfg_dir))
            self.assertGreaterEqual(len(collect_plugin_lifecycle(fresh_reg)), 1)

    def test_fastapi_plugins_rest_endpoints_and_csrf_guard(self) -> None:
        try:
            from fastapi.testclient import TestClient

            from tqr.server.app import CORE_API_ROUTES, create_app
        except ImportError:
            self.skipTest("fastapi not installed in bare stdlib environment")
            return

        with tempfile.TemporaryDirectory(prefix="tqr-rest-pm-") as td:
            tmp = Path(td)
            cfg_dir, cfg = _make_isolated_workspace(tmp / "ws", extra_config_toml="[plugins]\ncatalogs = []\n")
            app = create_app(config=cfg)
            client = TestClient(app)

            self.assertEqual(len(CORE_API_ROUTES), 76)
            oas = client.get("/api/v1/openapi.json")
            self.assertEqual(oas.status_code, 200)
            self.assertEqual(set(client.get("/openapi.json").json()["paths"].keys()), CORE_API_ROUTES)

            # Cross-origin POST to /api/v1/plugins/* must be rejected by CSRF guard!
            csrf_block = client.post(
                "/api/v1/plugins/install",
                json={"source": "demo"},
                headers={"Origin": "https://evil.example.com"},
            )
            self.assertEqual(csrf_block.status_code, 403)

            csrf_act_block = client.post(
                "/api/v1/plugins/demo-rest/activate",
                json={},
                headers={"Origin": "https://evil.example.com"},
            )
            self.assertEqual(csrf_act_block.status_code, 403)

            # E2E REST install -> list -> deactivate -> activate -> update -> uninstall
            src_dir = _write_demo_plugin(
                tmp / "rest_src",
                name="rest-demo",
                version="1.0.0",
                module_name="rest_demo_mod",
            )
            r_inst = client.post("/api/v1/plugins/install", json={"source": str(src_dir)})
            self.assertEqual(r_inst.status_code, 200)
            self.assertTrue(r_inst.json()["ok"])

            r_list = client.get("/api/v1/plugins")
            self.assertEqual(r_list.status_code, 200)
            self.assertTrue(any(p["name"] == "rest-demo" and p["status"] == "active" for p in r_list.json()["plugins"]))

            r_cat = client.get("/api/v1/plugins/catalog")
            self.assertEqual(r_cat.status_code, 200)

            r_deact = client.post("/api/v1/plugins/rest-demo/deactivate", json={})
            self.assertEqual(r_deact.status_code, 200)
            self.assertEqual(r_deact.json()["status"], "suspended")

            r_act = client.post("/api/v1/plugins/rest-demo/activate", json={})
            self.assertEqual(r_act.status_code, 200)
            self.assertEqual(r_act.json()["status"], "active")

            _write_demo_plugin(
                src_dir,
                name="rest-demo",
                version="1.1.0",
                module_name="rest_demo_mod",
            )
            r_upd = client.post("/api/v1/plugins/update", json={"name": "rest-demo"})
            self.assertEqual(r_upd.status_code, 200)
            self.assertEqual(r_upd.json()["to_version"], "1.1.0")

            r_uninst = client.post("/api/v1/plugins/rest-demo/uninstall", json={"purge_state": True})
            self.assertEqual(r_uninst.status_code, 200)
            self.assertTrue(r_uninst.json()["ok"])
            self.assertTrue(r_uninst.json()["state_purged"])
            self.assertEqual(list_plugins(load_config(config_dir=cfg_dir))["installed_count"], 0)


if __name__ == "__main__":
    unittest.main()
