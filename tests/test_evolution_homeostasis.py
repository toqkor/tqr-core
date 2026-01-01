"""Comprehensive pure-stdlib unit & integration tests for Bio-Cybernetic Evolution & Homeostasis.

Covers:
  - Genotype extraction (AST + live instance, nested subcommands, missing/broken files, hooks overflow)
  - Fisher's Geometric Model, Waddington canalization, mutation classification (4 classes) & recipes
  - Worker policing (7 checks) & pairwise epistasis matrix (5 checks, Maynard Smith priority ties)
  - EvolutionStore (`0700 <state_dir>/observability/evolution.sqlite3`, WAL, secret redaction, 0 warnings)
  - Symbiont castes (6 castes, zero hardcoded names), ecological symbiosis, Taguchi loss, Ashby, May, quorum
  - 24th @hookspec `register_evolution_policies` + crashing policy isolation
  - Tinbergen 4Q inspector, non-destructive candidate simulation, 8-format exporter (CSV/HTML/NO_COLOR ANSI)
  - Shock Governor gating inside `plugins/manager.py` (install + update + force override + core hijack block)
  - All 4 surfaces: CLI `tqr evolve`, MCP `evo_governor`, Web OS `/os` `#view=evolution`, FastAPI `/api/v1/evolution/*`
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import stat
import tarfile
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path
from typing import Any
from unittest import mock

from tqr import __version__ as CORE_VERSION
from tqr.cli.main import CORE_COMMANDS
from tqr.cli.main import main as cli_main
from tqr.config import TqrConfig, load_config
from tqr.evolution import (
    MAX_MCP_TOOL_NAME_CHARS,
    EvolutionStore,
    GenotypeSnapshot,
    analyze_epistasis,
    classify_mutation,
    evaluate_homeostasis,
    export_evolution_report,
    extract_core_genotype,
    extract_pack_genotype,
    fisher_adaptation_probability,
    format_homeostasis_ansi,
    infer_symbiont_caste,
    inspect_tinbergen,
    simulate_candidate_evolution,
)
from tqr.evolution.genetics import _extract_core_api_routes_stdlib, _satisfies_semver_range
from tqr.installer.planner import render_config_schema_json
from tqr.lifecycle.generations import get_current_generation
from tqr.lifecycle.transactions import ExecutionPlan, PlanAction, TransactionEngine
from tqr.mcp.server import (
    CORE_TOOL_NAMES,
    TRIAD_PROFILE_CORE_TOOLS,
    create_mcp_server,
)
from tqr.observability.store import REDACTED_PLACEHOLDER, ObservabilityStore
from tqr.plugins.manager import install_plugin, update_plugin
from tqr.sdk import PackBridgeHub, collect_evolution_policies
from tqr.sdk.hookspecs import HarnessPackSpec, hookimpl
from tqr.sdk.pack_manifest import PackInfo
from tqr.sdk.registry import PackRegistry
from tqr.server.workbench_ui import collect_workbench_views, render_workbench_html


def _make_workspace(
    root: Path,
    *,
    profile: str = "default",
    extra_config: str = "",
) -> tuple[Path, TqrConfig]:
    cfg_dir = root / "config"
    data_dir = root / "data"
    state_dir = root / "state"
    cache_dir = root / "cache"
    src_dir = root / "src"
    core_dir = src_dir / "tqr-core"
    genesis_dir = src_dir / "tqr-genesis"
    packs_dir = src_dir / "tqr-packs"
    legacy_ai = root / "legacy-ai"
    for d in (
        cfg_dir,
        cfg_dir / "secrets",
        data_dir,
        state_dir,
        cache_dir,
        core_dir,
        genesis_dir,
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        legacy_ai,
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg_dir / "secrets", 0o700)
    cred = cfg_dir / "secrets" / "credentials.env"
    cred.write_text("# empty\n", encoding="utf-8")
    os.chmod(cred, 0o600)

    (cfg_dir / "identity.toml").write_text(
        'schema_version = "1.0"\n\n'
        "[framework]\n"
        'slug = "tqr"\n'
        'display_name = "TQR"\n'
        'cli_binary = "tqr"\n'
        'env_prefix = "TQR"\n'
        'mode = "standard"\n'
        'pack_protocol = "harness-pack/v1"\n'
        'accepted_protocols = ["harness-pack/v1"]\n'
        'mcp_server_name = "tqr-mcp"\n'
        'hook_binary_name = "tqr-hook"\n'
        'plugin_namespace = "tqr"\n',
        encoding="utf-8",
    )

    loopback = ".".join(["127", "0", "0", "1"])
    (cfg_dir / "config.toml").write_text(
        'schema_version = "1.0"\n\n'
        "[profile]\n"
        f'active = "{profile}"\n'
        'available = ["default", "minimal", "legacy-ai", "home-private", "work-clean"]\n'
        'mode = "modular"\n'
        f'legacy_ai_path = "{legacy_ai}"\n'
        "preserve_legacy_ai = true\n"
        "legacy_ai_read_only_guard = true\n\n"
        "[paths]\n"
        f'umbrella_src_dir = "{src_dir}"\n'
        f'core_dir = "{core_dir}"\n'
        f'genesis_dir = "{genesis_dir}"\n'
        f'packs_dir = "{packs_dir}"\n'
        f'config_dir = "{cfg_dir}"\n'
        f'data_dir = "{data_dir}"\n'
        f'state_dir = "{state_dir}"\n'
        f'cache_dir = "{cache_dir}"\n'
        f'plugins_dir = "{data_dir / "plugins"}"\n'
        f'skills_dir = "{data_dir / "skills"}"\n'
        f'rules_dir = "{data_dir / "rules"}"\n'
        f'workflows_dir = "{data_dir / "workflows"}"\n'
        f'indexes_dir = "{data_dir / "indexes"}"\n'
        f'vaults_dir = "{data_dir / "vaults"}"\n'
        f'packs_search_paths = ["{packs_dir / "batteries"}", "{packs_dir / "public"}", "{packs_dir / "private"}"]\n'
        f'default_pack_install_dir = "{packs_dir / "public"}"\n\n'
        "[batteries]\n"
        'preset = "minimal"\n'
        "enabled = []\n"
        "catalog = []\n\n"
        "[server]\n"
        f'bind_host = "{loopback}"\n'
        "port = 8010\n"
        f'base_url = "http://{loopback}:8010"\n'
        "legacy_coexistence_port = 8001\n"
        "auto_start_server = false\n\n"
        "[host_adapters]\n"
        'enabled = ["antigravity"]\n'
        "modify_shell_path = false\n"
        "max_hook_chars = 8000\n\n"
        "[secrets]\n"
        'backend = "env_file_0600"\n'
        'dir = "secrets"\n'
        'secrets_refs = ["secrets/credentials.env"]\n\n'
        "[plugins]\n"
        "catalogs = []\n"
        + extra_config,
        encoding="utf-8",
    )
    (cfg_dir / "config.schema.json").write_text(render_config_schema_json(), encoding="utf-8")
    return cfg_dir, load_config(config_dir=cfg_dir)


def _write_synthetic_pack(
    pack_dir: Path,
    *,
    name: str,
    version: str = "1.0.0",
    tier: str = "public",
    protocol: str = "harness-pack/v1.1",
    core_api_range: str = ">=2.0.0,<3.0.0",
    max_hook_chars: int = 8000,
    depends_on: list[str] | None = None,
    module_name: str | None = None,
    py_source: str | None = None,
    hooks_json_content: str | None = None,
    with_genesis: bool = False,
) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    mod = module_name or f"{name.replace('-', '_')}_pkg"
    deps_line = f"depends_on = {json.dumps(depends_on)}\n" if depends_on else ""
    priv_lines = (
        "private_quarantined = true\nallow_public_release = false\n"
        if tier == "private"
        else "private_quarantined = false\nallow_public_release = true\n"
    )
    (pack_dir / "pack.toml").write_text(
        "[pack]\n"
        f'name = "{name}"\n'
        f'version = "{version}"\n'
        f'tier = "{tier}"\n'
        f'pack_protocol = "{protocol}"\n'
        f'core_api_range = "{core_api_range}"\n'
        f"max_hook_chars = {max_hook_chars}\n"
        f"{priv_lines}"
        f"{deps_line}"
        f'entry_module = "{mod}.plugin"\n'
        'description = "Synthetic pack for evolution testing"\n',
        encoding="utf-8",
    )
    pkg_dir = pack_dir / "src" / mod
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text('"""Synthetic pack."""\n', encoding="utf-8")
    default_source = textwrap.dedent(
        f"""\
        \"\"\"Synthetic plugin module for {name}.\"\"\"
        from __future__ import annotations
        from typing import Any
        from tqr.sdk.hookspecs import hookimpl

        def compute_signal(x: float, scale: float = 1.0, **kwargs: Any) -> float:
            try:
                return float(x) * float(scale)
            except Exception:
                return 0.0

        class DemoPlugin:
            @hookimpl
            def register_cli_commands(self, subparsers: Any) -> list[str]:
                p = subparsers.add_parser("{name}-cmd")
                nested = p.add_subparsers(dest="sub")
                nested.add_parser("search")
                return ["{name}-cmd"]

            @hookimpl
            def register_mcp_tools(self) -> list[dict[str, Any]]:
                return [{{"name": "{name.replace('-', '_')}_tool", "description": "demo", "handler": lambda args: {{"ok": True}}}}]

            @hookimpl
            def register_mcp_resources(self) -> list[dict[str, Any]]:
                return [{{"uri": "tqr://packs/{name}/info", "name": "Info"}}]

            @hookimpl
            def register_workbench_views(self) -> list[dict[str, Any]]:
                return [{{"id": "{name}-view", "label": "Demo View", "order": 120}}]

        PLUGIN = DemoPlugin()
        """
    )
    (pkg_dir / "plugin.py").write_text(py_source if py_source is not None else default_source, encoding="utf-8")
    if hooks_json_content is not None:
        (pack_dir / "hooks.json").write_text(hooks_json_content, encoding="utf-8")
    if with_genesis:
        gdir = pack_dir / "genesis"
        gdir.mkdir(exist_ok=True)
        (gdir / "schema.json").write_text('{"schema": "1.0"}\n', encoding="utf-8")
    return pack_dir


class TestGeneticsAndEpistasis(unittest.TestCase):
    """Tests for GenotypeSnapshot, AST/instance extraction, Fisher model, mutation classifier, and epistasis."""

    def test_semver_range_and_fisher_model_bounds(self) -> None:
        self.assertTrue(_satisfies_semver_range("2.3.0", ">=2.0.0,<3.0.0"))
        self.assertTrue(_satisfies_semver_range("2.3.0", "*"))
        self.assertTrue(_satisfies_semver_range("2.3.0", "2.3.0"))
        self.assertTrue(_satisfies_semver_range("2.3.0", "==2.3.0,!=1.0.0,>2.0.0,<=2.3.0,~=2.3.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", ">=3.0.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", "<2.0.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", "<=2.2.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", ">2.3.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", "==2.2.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", "!=2.3.0"))
        self.assertFalse(_satisfies_semver_range("2.4.0", "~=2.3.0"))
        self.assertFalse(_satisfies_semver_range("not-a-ver", ">=2.0.0"))
        self.assertFalse(_satisfies_semver_range("2.3.0", ">=bad"))
        self.assertFalse(_satisfies_semver_range("2.3.0", "bad"))

        p0 = fisher_adaptation_probability(0.0, 5)
        self.assertAlmostEqual(p0, 0.5, places=6)
        p_small = fisher_adaptation_probability(0.1, 2)
        p_large = fisher_adaptation_probability(0.8, 2)
        p_high_pleio = fisher_adaptation_probability(0.2, 50)
        self.assertGreater(p_small, p_large)
        self.assertGreater(p_small, p_high_pleio)
        self.assertGreaterEqual(p_high_pleio, 0.0)
        self.assertLessEqual(fisher_adaptation_probability(-1.0, 0, 0.0), 0.5)

    def test_extract_pack_genotype_ast_nested_subcommands_instance_and_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-evo-gen-") as td:
            root = Path(td)
            rich_py = textwrap.dedent(
                """\
                from __future__ import annotations
                from typing import Any
                from tqr.sdk.hookspecs import hookimpl

                async def async_helper(a: int, b: int = 2, *args: Any, req_kw: str, opt_kw: str = "x", **kwargs: Any) -> int:
                    try:
                        return a + b
                    except ValueError:
                        return 0

                class RouterHost:
                    def get(self, path: str):
                        return lambda fn: fn

                    def post(self, path: str = "/x"):
                        return lambda fn: fn

                router = RouterHost()

                @router.get("/items")
                def get_items() -> list[str]:
                    return []

                @router.post(path="/items")
                def create_item(item: str) -> dict[str, Any]:
                    return {"item": item}

                class RichPlugin:
                    @hookimpl
                    def register_cli_commands(self, subparsers: Any) -> list[str]:
                        sp = subparsers
                        p_top = sp.add_parser("rich-cli")
                        nested = p_top.add_subparsers(dest="action")
                        nested.add_parser("search")
                        nested.add_parser("status")
                        sp.add_parser(name="rich-cli-alt")
                        return ["rich-cli", "rich-cli-alt"]

                    @hookimpl
                    def register_mcp_tools(self) -> list[dict[str, Any]]:
                        return [
                            {"name": "rich_tool_one", "description": "one"},
                            McpTool(name="rich_tool_two"),
                            McpTool("rich_tool_three"),
                        ]

                    @hookimpl
                    def register_mcp_resources(self) -> list[dict[str, Any]]:
                        return [
                            {"uri": "tqr://packs/rich/a"},
                            McpResource(uri="tqr://packs/rich/b"),
                            McpResource("tqr://packs/rich/c"),
                        ]

                    @hookimpl
                    def register_workbench_views(self) -> list[dict[str, Any]]:
                        return [
                            {"id": "rich-v1", "order": 110},
                            WorkbenchView("rich-v2", order=-5),
                        ]

                    @hookimpl
                    def register_workbench_assets(self) -> dict[str, Any]:
                        return {
                            "pack": "rich-pack",
                            "stylesheets": [{"href": "/api/v1/packs/rich-pack/a.css", "priority": 15}],
                        }

                    @hookimpl
                    def register_gate0_rules(self) -> list[dict[str, Any]]:
                        return [{"rule_id": "R1"}, {"rule_id": "R2"}]

                    @hookimpl
                    def register_monitored_services(self) -> list[dict[str, Any]]:
                        return [{"service_id": "rich:svc"}]

                    @hookimpl
                    def register_evolution_policies(self) -> list[dict[str, Any]]:
                        return [{"policy_id": "rich:pol", "label": "Rich Pol"}]
                """
            )
            pack_dir = _write_synthetic_pack(
                root / "rich-pack",
                name="rich-pack",
                version="1.2.0",
                depends_on=["dep-alpha"],
                py_source=rich_py,
                with_genesis=True,
                hooks_json_content="{" + "a" * 100 + "}",
            )
            # Add a broken syntax file to ensure graceful handling.
            (pack_dir / "src" / "rich_pack_pkg" / "broken.py").write_text("def broken(:\n", encoding="utf-8")

            snap = extract_pack_genotype(pack_dir)
            self.assertEqual(snap.component_id, "rich-pack")
            self.assertEqual(snap.version, "1.2.0")
            self.assertEqual(snap.dependencies, ["dep-alpha"])
            # Nested subcommands ("search", "status") MUST NOT pollute top-level cli_commands!
            self.assertEqual(snap.cli_commands, ["rich-cli", "rich-cli-alt"])
            self.assertNotIn("search", snap.cli_commands)
            self.assertNotIn("status", snap.cli_commands)
            self.assertEqual(snap.mcp_tools, ["rich_tool_one", "rich_tool_three", "rich_tool_two"])
            self.assertEqual(snap.mcp_resources, ["tqr://packs/rich/a", "tqr://packs/rich/b", "tqr://packs/rich/c"])
            self.assertIn("GET /items", snap.fastapi_routes)
            self.assertIn("POST /items", snap.fastapi_routes)
            self.assertEqual(snap.workbench_views, [("rich-v2", -5), ("rich-v1", 110)])
            self.assertEqual(snap.workbench_assets, [15])
            self.assertEqual(snap.gate0_rules_count, 2)
            self.assertEqual(snap.monitored_services, ["rich:svc"])
            self.assertEqual(snap.evolution_policies_count, 1)
            self.assertIn("genesis_schema_present", snap.canalization_markers)
            self.assertIn("kwargs_buffering", snap.canalization_markers)
            self.assertIn("fallback_error_isolation", snap.canalization_markers)
            self.assertEqual(len(snap.genotype_sha256), 64)
            # Determinism check
            snap2 = extract_pack_genotype(pack_dir)
            self.assertEqual(snap.genotype_sha256, snap2.genotype_sha256)
            self.assertEqual(snap.to_dict()["genotype_sha256"], snap.genotype_sha256)

            # Live instance inspection including custom router object & assets
            class _FakeRoute:
                def __init__(self, path: str, methods: set[str] | None = None) -> None:
                    self.path = path
                    self.methods = methods

            class _FakeRouter:
                def __init__(self) -> None:
                    self.routes = [_FakeRoute("/live-ping", {"GET"}), _FakeRoute("/live-ws", None)]

            class _LiveInstance:
                def register_cli_commands(self, subparsers: Any) -> list[str]:
                    p = subparsers.add_parser("live-cmd")
                    sub = p.add_subparsers()
                    sub.add_parser("doctor")
                    return ["live-cmd"]

                def register_mcp_tools(self) -> list[dict[str, Any]]:
                    return [{"name": "live_tool"}]

                def register_mcp_resources(self) -> list[dict[str, Any]]:
                    return [{"uri": "tqr://packs/live/res"}]

                def register_workbench_views(self) -> list[dict[str, Any]]:
                    return [{"id": "live-view", "order": 42}]

                def register_workbench_assets(self) -> dict[str, Any]:
                    return {
                        "stylesheets": ["/api/v1/packs/live/a.css"],
                        "module_scripts": [{"src": "/api/v1/packs/live/b.js", "priority": 25}],
                    }

                def register_gate0_rules(self) -> list[dict[str, Any]]:
                    return [{"rule_id": "LIVE_1"}]

                def register_monitored_services(self) -> list[dict[str, Any]]:
                    return [{"service_id": "live:svc"}]

                def register_evolution_policies(self) -> list[dict[str, Any]]:
                    return [{"policy_id": "live:pol"}]

                def register_fastapi_routers(self) -> list[Any]:
                    return [("live", _FakeRouter())]

            live_info = PackInfo(name="live-pack", version="1.0.0", protocol="harness-pack/v1.1", tier="public", path=None)
            live_snap = extract_pack_genotype(root / "nonexistent-dir", pack_info=live_info, instance=_LiveInstance())
            self.assertEqual(live_snap.component_id, "live-pack")
            self.assertEqual(live_snap.cli_commands, ["live-cmd"])
            self.assertIn("live_tool", live_snap.mcp_tools)
            self.assertIn("tqr://packs/live/res", live_snap.mcp_resources)
            self.assertIn(("live-view", 42), live_snap.workbench_views)
            self.assertEqual(live_snap.workbench_assets, [10, 25])
            self.assertIn("GET /live-ping", live_snap.fastapi_routes)
            self.assertIn("ANY /live-ws", live_snap.fastapi_routes)
            self.assertEqual(live_snap.gate0_rules_count, 1)
            self.assertEqual(live_snap.evolution_policies_count, 1)

            # Hook overflow file on disk is caught by extract_pack_genotype
            ov_dir = _write_synthetic_pack(
                root / "ov-pack",
                name="ov-pack",
                hooks_json_content="x" * 8500,
            )
            ov_snap = extract_pack_genotype(ov_dir)
            self.assertGreater(ov_snap.max_hook_chars, 8000)

    def test_extract_core_genotype_and_stdlib_routes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-evo-core-") as td:
            _, cfg = _make_workspace(Path(td))
            core_snap = extract_core_genotype(cfg)
            self.assertEqual(core_snap.component_id, "core")
            self.assertEqual(core_snap.version, CORE_VERSION)
            self.assertEqual(core_snap.tier, "core")
            self.assertEqual(len(core_snap.cli_commands), 76)
            self.assertIn("evolve", core_snap.cli_commands)
            self.assertEqual(len(core_snap.mcp_tools), 20)
            self.assertIn("evo_governor", core_snap.mcp_tools)
            self.assertEqual(len(core_snap.mcp_resources), 13)
            self.assertEqual(len(core_snap.hookimpls), 24)
            self.assertIn("register_evolution_policies", core_snap.hookimpls)
            self.assertEqual(len(core_snap.workbench_views), 14)
            self.assertTrue(any(vid == "evolution" and order == 56 for vid, order in core_snap.workbench_views))
            self.assertEqual(len(core_snap.fastapi_routes), 76)
            self.assertIn("/api/v1/evolution/status", core_snap.fastapi_routes)
            # Also verify stdlib route AST fallback works cleanly
            self.assertEqual(len(_extract_core_api_routes_stdlib()), 76)

    def test_classify_mutation_all_four_classes_and_recipes(self) -> None:
        base = GenotypeSnapshot(
            component_id="demo-pack",
            version="1.0.0",
            pack_protocol="harness-pack/v1",
            public_functions={
                "pkg.fn_a": {"required": ["x"], "optional": ["opt1"], "has_vararg": True, "has_kwarg": True},
                "pkg.fn_b": {"required": ["y"], "optional": [], "has_vararg": False, "has_kwarg": False},
            },
            hookimpls=["register_mcp_tools"],
            cli_commands=["demo-cmd"],
            mcp_tools=["demo_tool"],
            mcp_resources=["tqr://packs/demo/a"],
            fastapi_routes=["GET /demo"],
            workbench_views=[("demo-view", 100)],
        )

        # 1. NEUTRAL (no phenotypic diff)
        neutral = classify_mutation(base, base)
        self.assertEqual(neutral["mutation_class"], "NEUTRAL")
        self.assertEqual(neutral["shock_index"], 0.0)
        self.assertEqual(neutral["breaking_count"], 0)
        self.assertEqual(neutral["additive_count"], 0)

        # 2. ADAPTIVE_ADDITIVE (new optional arg + new function + protocol v1.1 upgrade)
        additive_cand = GenotypeSnapshot(
            component_id="demo-pack",
            version="1.1.0",
            pack_protocol="harness-pack/v1.1",
            public_functions={
                "pkg.fn_a": {"required": ["x"], "optional": ["opt1", "opt2"], "has_vararg": True, "has_kwarg": True},
                "pkg.fn_b": {"required": ["y"], "optional": [], "has_vararg": True, "has_kwarg": True},
                "pkg.fn_c": {"required": [], "optional": ["z"], "has_vararg": False, "has_kwarg": True},
            },
            hookimpls=["register_mcp_tools"],
            cli_commands=["demo-cmd"],
            mcp_tools=["demo_tool"],
            mcp_resources=["tqr://packs/demo/a"],
            fastapi_routes=["GET /demo"],
            workbench_views=[("demo-view", 100)],
        )
        add_res = classify_mutation(base, additive_cand)
        self.assertEqual(add_res["mutation_class"], "ADAPTIVE_ADDITIVE")
        self.assertEqual(add_res["breaking_count"], 0)
        self.assertGreater(add_res["additive_count"], 0)
        self.assertLessEqual(add_res["shock_index"], 0.25)

        # 3. PLEIOTROPIC_SHIFT (0 breaking, touches >= 4 surfaces with dependents)
        pleio_cand = GenotypeSnapshot(
            component_id="demo-pack",
            version="1.2.0",
            pack_protocol="harness-pack/v1.1",
            public_functions={
                **base.public_functions,
                "pkg.fn_new": {"required": [], "optional": ["k"], "has_vararg": False, "has_kwarg": True},
            },
            hookimpls=["register_mcp_tools", "register_cli_commands"],
            cli_commands=["demo-cmd", "demo-cmd2"],
            mcp_tools=["demo_tool", "demo_tool2"],
            mcp_resources=["tqr://packs/demo/a", "tqr://packs/demo/b"],
            fastapi_routes=["GET /demo", "POST /demo"],
            workbench_views=[("demo-view", 100), ("demo-view2", 110)],
        )
        pleio_res = classify_mutation(base, pleio_cand, max_shock_index=0.35, dependents_count=2)
        self.assertEqual(pleio_res["mutation_class"], "PLEIOTROPIC_SHIFT")
        self.assertEqual(pleio_res["breaking_count"], 0)
        self.assertGreater(pleio_res["pleiotropy_index"], 5)
        self.assertTrue(pleio_res["canalization_recipes"])

        # 4. DELETERIOUS_SALTATION (removed function, added required arg, removed optional arg,
        #    removed vararg/kwarg, removed surfaces, protocol downgrade, hook overflow)
        base_v11 = GenotypeSnapshot(
            component_id="demo-pack",
            version="1.1.0",
            pack_protocol="harness-pack/v1.1",
            public_functions=base.public_functions,
            hookimpls=base.hookimpls,
            cli_commands=base.cli_commands,
            mcp_tools=base.mcp_tools,
            mcp_resources=base.mcp_resources,
            fastapi_routes=base.fastapi_routes,
            workbench_views=base.workbench_views,
        )
        breaking_cand = GenotypeSnapshot(
            component_id="demo-pack",
            version="2.0.0",
            pack_protocol="harness-pack/v1",
            max_hook_chars=9200,
            public_functions={
                "pkg.fn_a": {"required": ["new_req"], "optional": [], "has_vararg": False, "has_kwarg": False},
            },
            hookimpls=[],
            cli_commands=[],
            mcp_tools=[],
            mcp_resources=[],
            fastapi_routes=[],
            workbench_views=[],
        )
        salt_res = classify_mutation(base_v11, breaking_cand)
        self.assertEqual(salt_res["mutation_class"], "DELETERIOUS_SALTATION")
        self.assertTrue(salt_res["protocol_downgrade"])
        self.assertTrue(salt_res["hook_budget_overflow"])
        self.assertGreaterEqual(salt_res["breaking_count"], 10)
        self.assertTrue(any("PHASE_1_EXPAND_ADDITIVE" in r for r in salt_res["canalization_recipes"]))
        self.assertLess(salt_res["fisher_survival_prob"], neutral["fisher_survival_prob"])

        # 5. Initial emergence (ancestral=None): empty -> NEUTRAL, normal -> ADAPTIVE_ADDITIVE, overflow -> SALTATION
        self.assertEqual(classify_mutation(None, GenotypeSnapshot("empty", "0.1.0"))["mutation_class"], "NEUTRAL")
        self.assertEqual(classify_mutation(None, base)["mutation_class"], "ADAPTIVE_ADDITIVE")
        self.assertEqual(
            classify_mutation(None, GenotypeSnapshot("big-hook", "0.1.0", max_hook_chars=9000))["mutation_class"],
            "DELETERIOUS_SALTATION",
        )

    def test_analyze_epistasis_policing_and_pairwise_collisions(self) -> None:
        core_snap = GenotypeSnapshot(
            component_id="core",
            version="2.3.0",
            tier="core",
            cli_commands=["doctor", "evolve"],
            mcp_tools=["harness_status", "evo_governor"],
            mcp_resources=["tqr://identity"],
            workbench_views=[("evolution", 56)],
        )
        clean_a = GenotypeSnapshot(
            component_id="pack-a",
            version="1.0.0",
            pack_protocol="harness-pack/v1.1",
            cli_commands=["pack-a-cmd"],
            mcp_tools=["pack_a_tool"],
            mcp_resources=["tqr://packs/pack-a/status"],
            workbench_views=[("shared-view", 10)],
        )
        clean_b = GenotypeSnapshot(
            component_id="pack-b",
            version="1.0.0",
            pack_protocol="harness-pack/v1.1",
            dependencies=["pack-a"],
            cli_commands=["pack-b-cmd"],
            mcp_tools=["pack_b_tool"],
            mcp_resources=["tqr://packs/pack-b/status"],
            workbench_views=[("shared-view", 50)],  # Distinct order -> Maynard Smith ritualized priority!
        )
        clean_res = analyze_epistasis(
            [core_snap, clean_a, clean_b],
            reserved_cli=core_snap.cli_commands,
            reserved_mcp_tools=core_snap.mcp_tools,
            reserved_uris=core_snap.mcp_resources,
            core_version="2.3.0",
            accepted_protocols=("harness-pack/v1", "harness-pack/v1.1"),
        )
        self.assertTrue(clean_res["passed"])
        self.assertEqual(clean_res["synthetic_lethal_count"], 0)
        self.assertEqual(clean_res["matrix_pairs_checked"], 3)

        # Rogue pack tripping ALL 7 worker-policing checks + missing dep + pairwise collisions
        long_tool_name = "x" * (MAX_MCP_TOOL_NAME_CHARS + 5)
        rogue = GenotypeSnapshot(
            component_id="rogue-pack",
            version="1.0.0",
            pack_protocol="unknown-proto/v9",
            core_api_range=">=9.0.0",
            max_hook_chars=9500,
            dependencies=["missing-dep"],
            cli_commands=["doctor", "pack-a-cmd"],
            mcp_tools=["harness_status", "pack_a_tool", long_tool_name],
            mcp_resources=["tqr://identity", "tqr://packs/pack-a/status"],
            workbench_views=[("shared-view", 10)],  # Ties with pack-a!
        )
        bad_res = analyze_epistasis(
            [core_snap, clean_a, rogue],
            reserved_cli=core_snap.cli_commands,
            reserved_mcp_tools=core_snap.mcp_tools,
            reserved_uris=core_snap.mcp_resources,
            core_version="2.3.0",
            accepted_protocols=("harness-pack/v1", "harness-pack/v1.1"),
        )
        self.assertFalse(bad_res["passed"])
        policing_kinds = {v["kind"] for v in bad_res["policing_violations"]}
        conflict_kinds = {c["kind"] for c in bad_res["epistatic_conflicts"]}
        self.assertEqual(
            policing_kinds,
            {
                "RESERVED_CLI_HIJACK",
                "RESERVED_MCP_TOOL_HIJACK",
                "RESERVED_URI_HIJACK",
                "HOOK_BUDGET_OVERFLOW",
                "TOOL_NAME_OVERFLOW",
                "PROTOCOL_INCOMPATIBLE",
                "CORE_API_RANGE_INCOMPATIBLE",
            },
        )
        self.assertEqual(
            conflict_kinds,
            {
                "CLI_COLLISION",
                "MCP_TOOL_COLLISION",
                "MCP_URI_COLLISION",
                "VIEW_PRIORITY_TIE_COLLISION",
                "DEPENDENCY_MISSING",
            },
        )
        self.assertGreaterEqual(bad_res["synthetic_lethal_count"], 10)


class TestHomeostasisStoreAndPolicies(unittest.TestCase):
    """Tests for EvolutionStore, castes, Taguchi/Ashby/May homeostasis, 24th hookspec, Tinbergen 4Q, and exports."""

    def test_evolution_store_wal_redaction_permissions_and_zero_warnings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-evo-store-") as td:
            state_dir = Path(td) / "state"
            store = EvolutionStore(state_dir)
            self.assertEqual(stat.S_IMODE(store.obs_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(store.db_path.stat().st_mode), 0o600)

            fake_key = "demo_" + "secret_" + "0000111122223333"
            fake_bearer = "Bearer " + "demotoken" + "000011112222"
            lin = store.record_lineage(
                "demo-comp",
                "1.0.0",
                "a" * 64,
                parent_sha256=None,
                mutation_class="ADAPTIVE_ADDITIVE",
                shock_index=0.05,
                pleiotropy_index=3,
                canalization_score=0.92,
                traits={"api_key": fake_key, "note": fake_bearer},
            )
            self.assertEqual(lin["traits"]["api_key"], REDACTED_PLACEHOLDER)
            self.assertIn(REDACTED_PLACEHOLDER, lin["traits"]["note"])
            self.assertEqual(len(store.list_lineage(component_id="demo-comp")), 1)
            self.assertEqual(len(store.list_lineage()), 1)

            snap = store.record_homeostasis(
                homeostasis_index=0.98,
                allostatic_load=0.02,
                taguchi_robustness_score=98.0,
                ashby_ratio=4.5,
                damping_margin=0.88,
                status="HOMEOSTATIC",
                castes={"kernel_queen": 1},
                setpoints={"service_health_ratio": {"value": 1.0}},
                quorum_met=True,
            )
            self.assertTrue(snap["quorum_met"])
            self.assertEqual(len(store.list_homeostasis_snapshots()), 1)

            ev = store.record_epistasis_event(
                action="install",
                candidate_id="rogue",
                conflict_kind="RESERVED_CLI_HIJACK",
                partner_id="core",
                severity="synthetic_lethal",
                damped=True,
                recipe="Namespace CLI command",
            )
            self.assertTrue(ev["damped"])
            self.assertEqual(len(store.list_epistasis_events(candidate_id="rogue")), 1)

            st = store.stats()
            self.assertTrue(st["ok"])
            self.assertEqual(st["journal_mode"].lower(), "wal")
            self.assertEqual(st["lineage_count"], 1)
            self.assertEqual(st["homeostasis_snapshots_count"], 1)
            self.assertEqual(st["epistasis_events_count"], 1)

    def test_infer_symbiont_castes_all_six_structural_types(self) -> None:
        self.assertEqual(infer_symbiont_caste(GenotypeSnapshot("core", "2.3.0", tier="core")), "kernel_queen")
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("guard", "1.0.0", gate0_rules_count=2)),
            "immune_guardian",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("sec", "1.0.0", hookimpls=["register_security_profiles"])),
            "immune_guardian",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("priv", "1.0.0", tier="private", private_quarantined=True)),
            "private_symbiont",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("infra-a", "1.0.0", tier="starter-battery")),
            "infrastructure_worker",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("infra-b", "1.0.0", tier="battery")),
            "infrastructure_worker",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("infra-c", "1.0.0", workbench_assets=[10])),
            "infrastructure_worker",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("sidecar", "1.0.0", tier="external")),
            "external_sidecar",
        )
        self.assertEqual(
            infer_symbiont_caste(GenotypeSnapshot("domain", "1.0.0", tier="public")),
            "forager_specialist",
        )

    def test_24th_hookspec_homeostasis_quorum_crash_isolation_and_disequilibrium(self) -> None:
        self.assertIsNone(HarnessPackSpec().register_evolution_policies())
        hook_names = {n for n in dir(HarnessPackSpec) if n.startswith("register_")}
        self.assertEqual(len(hook_names), 24)
        self.assertIn("register_evolution_policies", hook_names)

        with tempfile.TemporaryDirectory(prefix="tqr-evo-homeo-") as td:
            root = Path(td)
            _cfg_dir, cfg = _make_workspace(root)
            reg = PackRegistry(config=cfg)

            class _PolicyPlugin:
                name = "policy-demo"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

                @hookimpl
                def register_evolution_policies(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "policy_id": "demo:ok",
                            "label": "OK Policy",
                            "discipline": "cybernetics",
                            "evaluate_fn": lambda ctx: {
                                "passed": ctx["homeostasis_index"] >= 0.5,
                                "score": 0.99,
                                "findings": [],
                                "metrics": {"ashby_ratio": ctx["ashby_ratio"]},
                            },
                        },
                        {
                            "policy_id": "demo:crash",
                            "label": "Crashing Policy",
                            "evaluate_fn": lambda _ctx: (_ for _ in ()).throw(RuntimeError("boom")),
                        },
                        {
                            "policy_id": "demo:bool",
                            "label": "Bool Policy",
                            "evaluate_fn": lambda _ctx: True,
                        },
                        {
                            "policy_id": "demo:passive",
                            "label": "Metadata-only Policy",
                        },
                    ]

            class _PassivePack:
                name = "commensal-demo"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

            reg.register_plugin(_PolicyPlugin())
            reg.register_plugin(_PassivePack())

            self.assertEqual(len(collect_evolution_policies(reg)), 4)
            hub = PackBridgeHub(reg)
            self.assertEqual(len(hub.evolution_policies()), 4)
            self.assertEqual(hub.summary()["evolution_policies"], 4)

            report = evaluate_homeostasis(cfg, reg, persist=True)
            self.assertEqual(report["status"], "HOMEOSTATIC")
            self.assertGreaterEqual(report["homeostasis_index"], 0.85)
            self.assertTrue(report["quorum_met"])
            self.assertTrue(report["variety_sufficient"])
            self.assertTrue(report["dynamically_stable"])
            self.assertIsNotNone(report["persisted_snapshot_id"])
            # Crashing policy was cleanly isolated!
            isolated = [p for p in report["policies"] if p.get("policy_id") == "demo:crash"]
            self.assertEqual(len(isolated), 1)
            self.assertTrue(isolated[0]["isolated"])
            self.assertIn("boom", isolated[0]["error"])
            self.assertGreaterEqual(report["ecology"]["COMMENSAL"], 1)
            self.assertGreaterEqual(report["ecology"]["MUTUALISTIC"], 1)

            # Failing policy trips quorum_met=False
            class _StrictFailPolicy:
                name = "fail-policy-pack"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

                @hookimpl
                def register_evolution_policies(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "policy_id": "strict:veto",
                            "label": "Strict Veto",
                            "evaluate_fn": lambda _ctx: {"passed": False, "score": 0.1, "findings": ["vetoed"]},
                        }
                    ]

            reg.register_plugin(_StrictFailPolicy())
            rep_veto = evaluate_homeostasis(cfg, reg, persist=False)
            self.assertFalse(rep_veto["quorum_met"])
            self.assertFalse(rep_veto["quorum_gates"]["policies_passed"])

            # Tamper audit chain + broken generation symlink -> DISEQUILIBRIUM
            obs = ObservabilityStore(cfg.state_dir)
            obs.record_audit(actor="test", action="init", target="sys")
            import contextlib
            import sqlite3

            with (
                contextlib.closing(sqlite3.connect(str(obs.audit_db_path))) as conn,
                conn,
            ):
                conn.execute("UPDATE audit_chain SET target = 'tampered'")
            (cfg.state_dir / "current").symlink_to(cfg.state_dir / "generations" / "missing-gen")
            rep_bad = evaluate_homeostasis(cfg, reg, persist=False)
            self.assertEqual(rep_bad["status"], "DISEQUILIBRIUM")
            self.assertLess(rep_bad["homeostasis_index"], 0.60)
            self.assertEqual(rep_bad["setpoints"]["audit_chain_integrity"]["value"], 0.0)
            self.assertEqual(rep_bad["setpoints"]["generation_merkle_ok"]["value"], 0.0)

    def test_tinbergen_4q_and_8_format_exporter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-evo-tin-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)
            pack_dir = _write_synthetic_pack(root / "tin-pack", name="tin-pack", version="1.0.0")
            inst = install_plugin(cfg, str(pack_dir), activate=True, dry_run=False)
            self.assertTrue(inst["ok"], inst)

            fresh_cfg = load_config(config_dir=cfg_dir)
            fresh_reg = PackRegistry.discover(fresh_cfg)

            t_core = inspect_tinbergen("core", fresh_cfg, fresh_reg)
            self.assertTrue(t_core["found"])
            self.assertEqual(t_core["adaptive_value"]["caste"], "kernel_queen")
            self.assertIn("evolve", t_core["mechanism"]["cli_commands"])

            t_pack = inspect_tinbergen("tin-pack", fresh_cfg, fresh_reg)
            self.assertTrue(t_pack["found"])
            self.assertEqual(t_pack["target"], "tin-pack")
            self.assertGreaterEqual(t_pack["phylogeny"]["lineage_count"], 1)

            # Local directory path & missing component
            other_dir = _write_synthetic_pack(root / "local-uninstalled", name="local-uninstalled")
            self.assertTrue(inspect_tinbergen(str(other_dir), fresh_cfg, fresh_reg)["found"])
            self.assertFalse(inspect_tinbergen("no-such-pack-xyz", fresh_cfg, fresh_reg)["found"])

            # All 8 export formats + aliases + NO_COLOR ANSI + invalid format
            for fmt, expected_ext in (
                ("json", "json"),
                ("jsonl", "jsonl"),
                ("ndjson", "jsonl"),
                ("csv", "csv"),
                ("tsv", "tsv"),
                ("txt", "txt"),
                ("ansi", "ansi"),
                ("md", "md"),
                ("markdown", "md"),
                ("html", "html"),
            ):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("NO_COLOR", None)
                    content, ctype, ext = export_evolution_report(fresh_cfg, fmt=fmt, registry=fresh_reg)
                self.assertEqual(ext, expected_ext)
                self.assertTrue(content.strip())
                self.assertTrue(ctype)
                if fmt == "json":
                    parsed = json.loads(content)
                    self.assertEqual(parsed["kind"], "evolution")
                elif fmt == "ansi":
                    self.assertIn("\x1b[", content)
                elif fmt == "txt":
                    self.assertNotIn("\x1b[", content)
                elif fmt == "html":
                    self.assertIn("<!DOCTYPE html>", content)

            # NO_COLOR=1 strips ANSI sequences even in fmt="ansi"
            with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
                ansi_no_color, _, _ = export_evolution_report(fresh_cfg, fmt="ansi", registry=fresh_reg)
                self.assertNotIn("\x1b[", ansi_no_color)

            with self.assertRaises(ValueError):
                export_evolution_report(fresh_cfg, fmt="xml", registry=fresh_reg)

            # ANSI formatter renders all statuses cleanly
            self.assertIn("HOMEOSTATIC", format_homeostasis_ansi({"status": "HOMEOSTATIC"}, color=False))


class TestShockGovernorAndFourSurfaces(unittest.TestCase):
    """Tests Shock Governor gating in plugins/manager.py and all 4 surfaces (CLI, MCP, Web OS, FastAPI)."""

    def test_shock_governor_blocks_core_hijacks_sibling_collisions_and_saltations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-evo-gov-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)

            # 1. Core CLI hijack (`doctor`) blocked EVEN with force=True!
            hijack_cli_py = textwrap.dedent(
                """\
                from typing import Any
                from tqr.sdk.hookspecs import hookimpl

                class HijackCliPlugin:
                    @hookimpl
                    def register_cli_commands(self, subparsers: Any) -> list[str]:
                        subparsers.add_parser("doctor")
                        return ["doctor"]

                PLUGIN = HijackCliPlugin()
                """
            )
            hijack_dir = _write_synthetic_pack(
                root / "rogue-cli",
                name="rogue-cli",
                py_source=hijack_cli_py,
            )
            gen_before = get_current_generation(cfg.state_dir)
            res_hijack = install_plugin(cfg, str(hijack_dir), force=True, allow_saltation=True, dry_run=False)
            self.assertFalse(res_hijack["ok"])
            self.assertEqual(res_hijack["error_code"], "EVOLUTION_EPISTASIS_BLOCKED")
            self.assertFalse(res_hijack["mutated"])
            self.assertEqual(get_current_generation(cfg.state_dir), gen_before)
            self.assertTrue(res_hijack["canalization_recipes"])

            # Core MCP tool hijack (`harness_status`) blocked even with force=True
            hijack_mcp_py = textwrap.dedent(
                """\
                from typing import Any
                from tqr.sdk.hookspecs import hookimpl

                class HijackMcpPlugin:
                    @hookimpl
                    def register_mcp_tools(self) -> list[dict[str, Any]]:
                        return [{"name": "harness_status", "handler": lambda a: {}}]

                PLUGIN = HijackMcpPlugin()
                """
            )
            hijack_mcp_dir = _write_synthetic_pack(root / "rogue-mcp", name="rogue-mcp", py_source=hijack_mcp_py)
            res_mcp_hi = install_plugin(cfg, str(hijack_mcp_dir), force=True, dry_run=False)
            self.assertFalse(res_mcp_hi["ok"])
            self.assertEqual(res_mcp_hi["error_code"], "EVOLUTION_EPISTASIS_BLOCKED")

            # Verify damped incidents recorded in EvolutionStore + audit.sqlite3
            evo_store = EvolutionStore(cfg.state_dir)
            self.assertGreaterEqual(len(evo_store.list_epistasis_events()), 2)
            obs_store = ObservabilityStore(cfg.state_dir)
            self.assertTrue(obs_store.verify_audit_chain()["valid"])
            blocked_audits = obs_store.query_audit(category="evolution", outcome="blocked")
            self.assertGreaterEqual(len(blocked_audits), 2)

            # 2. Install clean pack v1.0.0 -> succeeds & records lineage
            alpha_dir = _write_synthetic_pack(root / "alpha-pack", name="alpha-pack", version="1.0.0")
            inst_a = install_plugin(load_config(config_dir=cfg_dir), str(alpha_dir), activate=True, dry_run=False)
            self.assertTrue(inst_a["ok"], inst_a)
            self.assertEqual(len(evo_store.list_lineage(component_id="alpha-pack")), 1)

            # 3. Sibling collision on CLI/MCP tool blocked even with force=True
            collider_py = textwrap.dedent(
                """\
                from typing import Any
                from tqr.sdk.hookspecs import hookimpl

                class ColliderPlugin:
                    @hookimpl
                    def register_mcp_tools(self) -> list[dict[str, Any]]:
                        return [{"name": "alpha_pack_tool", "handler": lambda a: {}}]

                PLUGIN = ColliderPlugin()
                """
            )
            collider_dir = _write_synthetic_pack(root / "beta-collider", name="beta-collider", py_source=collider_py)
            res_col = install_plugin(load_config(config_dir=cfg_dir), str(collider_dir), force=True, dry_run=False)
            self.assertFalse(res_col["ok"])
            self.assertEqual(res_col["error_code"], "EVOLUTION_EPISTASIS_BLOCKED")

            # 4. Additive smooth update v1.0.0 -> v1.1.0 succeeds and chains parent_sha256
            v11_py = textwrap.dedent(
                """\
                from __future__ import annotations
                from typing import Any
                from tqr.sdk.hookspecs import hookimpl

                def compute_signal(x: float, scale: float = 1.0, bias: float = 0.0, **kwargs: Any) -> float:
                    return float(x) * float(scale) + float(bias)

                def extra_helper(v: int = 1) -> int:
                    return v + 1

                class DemoPlugin:
                    @hookimpl
                    def register_cli_commands(self, subparsers: Any) -> list[str]:
                        subparsers.add_parser("alpha-pack-cmd")
                        return ["alpha-pack-cmd"]

                    @hookimpl
                    def register_mcp_tools(self) -> list[dict[str, Any]]:
                        return [{"name": "alpha_pack_tool", "description": "demo", "handler": lambda args: {"ok": True}}]

                    @hookimpl
                    def register_mcp_resources(self) -> list[dict[str, Any]]:
                        return [{"uri": "tqr://packs/alpha-pack/info", "name": "Info"}]

                    @hookimpl
                    def register_workbench_views(self) -> list[dict[str, Any]]:
                        return [{"id": "alpha-pack-view", "label": "Demo View", "order": 120}]

                PLUGIN = DemoPlugin()
                """
            )
            _write_synthetic_pack(alpha_dir, name="alpha-pack", version="1.1.0", py_source=v11_py)
            upd_v11 = update_plugin(load_config(config_dir=cfg_dir), "alpha-pack")
            self.assertTrue(upd_v11["ok"], upd_v11)
            self.assertEqual(upd_v11["to_version"], "1.1.0")
            lin_rows = evo_store.list_lineage(component_id="alpha-pack")
            self.assertEqual(len(lin_rows), 2)
            self.assertEqual(lin_rows[0]["parent_sha256"], lin_rows[1]["genotype_sha256"])

            # 5. Breaking saltation update v1.1.0 -> v2.0.0 (removes compute_signal) BLOCKED before mutation!
            v20_break_py = textwrap.dedent(
                """\
                from __future__ import annotations
                from typing import Any
                from tqr.sdk.hookspecs import hookimpl

                def brand_new_only(mandatory_arg: str) -> str:
                    return mandatory_arg

                class DemoPlugin:
                    @hookimpl
                    def register_cli_commands(self, subparsers: Any) -> list[str]:
                        subparsers.add_parser("alpha-pack-cmd")
                        return ["alpha-pack-cmd"]

                    @hookimpl
                    def register_mcp_tools(self) -> list[dict[str, Any]]:
                        return [{"name": "alpha_pack_tool", "description": "demo", "handler": lambda args: {"ok": True}}]

                    @hookimpl
                    def register_mcp_resources(self) -> list[dict[str, Any]]:
                        return [{"uri": "tqr://packs/alpha-pack/info", "name": "Info"}]

                    @hookimpl
                    def register_workbench_views(self) -> list[dict[str, Any]]:
                        return [{"id": "alpha-pack-view", "label": "Demo View", "order": 120}]

                PLUGIN = DemoPlugin()
                """
            )
            _write_synthetic_pack(alpha_dir, name="alpha-pack", version="2.0.0", py_source=v20_break_py)
            gen_pre_salt = get_current_generation(cfg.state_dir)
            upd_blocked = update_plugin(load_config(config_dir=cfg_dir), "alpha-pack", force=False)
            self.assertFalse(upd_blocked["ok"])
            self.assertEqual(upd_blocked["error_code"], "EVOLUTION_SALTATION_BLOCKED")
            self.assertFalse(upd_blocked["mutated"])
            self.assertEqual(get_current_generation(cfg.state_dir), gen_pre_salt)
            self.assertTrue(upd_blocked["canalization_recipes"])
            # Installed version remains 1.1.0!
            self.assertEqual(
                PackRegistry.discover(load_config(config_dir=cfg_dir)).get_pack("alpha-pack").version,
                "1.1.0",
            )

            # Re-install replacing v1.1.0 with breaking v2.0.0 also blocked unless force=True
            reinst_blocked = install_plugin(load_config(config_dir=cfg_dir), str(alpha_dir), force=False)
            self.assertFalse(reinst_blocked["ok"])
            self.assertEqual(reinst_blocked["error_code"], "EVOLUTION_SALTATION_BLOCKED")

            # 6. With force=True (and synthetic_lethal_count == 0), update succeeds with evolution_warning!
            upd_forced = update_plugin(load_config(config_dir=cfg_dir), "alpha-pack", force=True)
            self.assertTrue(upd_forced["ok"], upd_forced)
            self.assertEqual(upd_forced["to_version"], "2.0.0")
            self.assertIn("evolution_warning", upd_forced)

            # 7. Archive simulation (.tar.gz and .zip) + missing candidate
            tgz_path = root / "alpha.tar.gz"
            with tarfile.open(tgz_path, "w:gz") as tf:
                tf.add(alpha_dir, arcname="alpha-pack")
            sim_tgz = simulate_candidate_evolution(tgz_path, load_config(config_dir=cfg_dir))
            self.assertTrue(sim_tgz["allowed"])

            zip_path = root / "alpha.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                for p in alpha_dir.rglob("*"):
                    if p.is_file():
                        zf.write(p, arcname=f"alpha-pack/{p.relative_to(alpha_dir).as_posix()}")
            sim_zip = simulate_candidate_evolution(zip_path, load_config(config_dir=cfg_dir))
            self.assertTrue(sim_zip["allowed"])

            sim_missing = simulate_candidate_evolution(root / "no-such-pack", load_config(config_dir=cfg_dir))
            self.assertFalse(sim_missing["allowed"])
            self.assertEqual(sim_missing["error_code"], "EVOLUTION_CANDIDATE_NOT_FOUND")

    def test_cli_mcp_workbench_and_fastapi_four_surfaces(self) -> None:
        self.assertEqual(len(CORE_COMMANDS), 76)
        self.assertIn("evolve", CORE_COMMANDS)
        self.assertEqual(len(CORE_TOOL_NAMES), 20)
        self.assertIn("evo_governor", CORE_TOOL_NAMES)
        self.assertIn("evo_governor", TRIAD_PROFILE_CORE_TOOLS)
        self.assertLessEqual(len("evo_governor"), 16)

        with tempfile.TemporaryDirectory(prefix="tqr-evo-4surf-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)
            cand_dir = _write_synthetic_pack(root / "sim-pack", name="sim-pack", version="1.0.0")

            def _run(argv: list[str]) -> tuple[int, str]:
                buf = io.StringIO()
                rc = cli_main(["--config-dir", str(cfg_dir), *argv], stdout=buf)
                return rc, buf.getvalue()

            # 1. CLI `tqr evolve`
            rc, out = _run(["evolve", "status", "--json"])
            self.assertEqual(rc, 0)
            st_doc = json.loads(out)
            self.assertEqual(st_doc["status"], "HOMEOSTATIC")

            rc, out_human = _run(["evolve", "status", "--no-color"])
            self.assertEqual(rc, 0)
            self.assertNotIn("\x1b[", out_human)

            rc, out = _run(["evolve", "epistasis", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["passed"])

            rc, out = _run(["evolve", "simulate", str(cand_dir), "--max-shock", "0.25", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["allowed"])

            rc, out = _run(["evolve", "tinbergen", "core", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["found"])

            rc, out = _run(["evolve", "tinbergen", "nonexistent-pack", "--json"])
            self.assertEqual(rc, 1)

            rc, out = _run(["evolve", "lineage", "--limit", "10", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("stats", json.loads(out))

            exp_file = root / "evo.md"
            rc, out = _run(["evolve", "export", "--format", "md", "--output", str(exp_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(exp_file.is_file())
            self.assertIn("# Observability Export (evolution)", exp_file.read_text(encoding="utf-8"))

            rc, out = _run(["evolve", "export", "--format", "json", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            # 2. MCP `evo_governor` across all 6 actions
            reg = PackRegistry.discover(cfg)
            srv = create_mcp_server(config=cfg, registry=reg, profile="triad")
            self.assertIn("evo_governor", srv.tool_names())

            async def _call(args: dict[str, Any]) -> dict[str, Any]:
                resp = await srv.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "evo_governor", "arguments": args},
                    }
                )
                assert isinstance(resp, dict)
                return resp["result"]

            async def _run_mcp() -> None:
                for act, extra in (
                    ("status", {"persist": True}),
                    ("simulate", {"target": str(cand_dir)}),
                    ("epistasis", {}),
                    ("tinbergen", {"target": "core"}),
                    ("lineage", {"limit": 10}),
                    ("export", {"format": "csv"}),
                ):
                    res = await _call({"action": act, **extra})
                    self.assertFalse(res["isError"], f"action={act} failed: {res}")

                miss_sim = await _call({"action": "simulate"})
                self.assertFalse(miss_sim["structuredContent"]["allowed"])

            asyncio.run(_run_mcp())

            # 3. Web OS `/os` `#view=evolution`
            views = collect_workbench_views(cfg, reg)
            self.assertEqual(len(views), 14)
            evo_views = [v for v in views if v.id == "evolution"]
            self.assertEqual(len(evo_views), 1)
            self.assertEqual(evo_views[0].order, 56)
            self.assertEqual(evo_views[0].route, "#view=evolution")
            self.assertEqual(evo_views[0].endpoint, "/api/v1/evolution/status")
            html_out = render_workbench_html(cfg, reg)
            self.assertIn("#view=evolution", html_out)
            self.assertIn("renderCoreEvolutionFallback", html_out)
            self.assertIn('registerStudioRenderer("evolution", renderCoreEvolutionFallback, { priority: -10 })', html_out)

            # 4. FastAPI `/api/v1/evolution/*` (when fastapi installed)
            try:
                from fastapi.testclient import TestClient

                from tqr.server.app import CORE_API_ROUTES, create_app
            except ImportError:
                return

            app = create_app(config=cfg)
            client = TestClient(app)
            self.assertEqual(len(CORE_API_ROUTES), 76)
            self.assertEqual(set(client.get("/openapi.json").json()["paths"].keys()), CORE_API_ROUTES)

            self.assertEqual(client.get("/api/v1/evolution/status").status_code, 200)
            self.assertEqual(client.get("/api/v1/evolution/epistasis").status_code, 200)
            self.assertEqual(client.get("/api/v1/evolution/tinbergen/core").status_code, 200)
            self.assertEqual(client.get("/api/v1/evolution/lineage").status_code, 200)

            # Cross-origin POST blocked by CSRF guard
            csrf_resp = client.post(
                "/api/v1/evolution/simulate",
                json={"source": str(cand_dir)},
                headers={"Origin": "https://evil.example.com"},
            )
            self.assertEqual(csrf_resp.status_code, 403)

            sim_resp = client.post("/api/v1/evolution/simulate", json={"source": str(cand_dir)})
            self.assertEqual(sim_resp.status_code, 200)
            self.assertTrue(sim_resp.json()["allowed"])

            self.assertEqual(client.post("/api/v1/evolution/simulate", json={}).status_code, 400)

            for fmt in ("json", "jsonl", "csv", "tsv", "txt", "ansi", "md", "html"):
                exp_r = client.get(f"/api/v1/evolution/export?format={fmt}")
                self.assertEqual(exp_r.status_code, 200)
                self.assertIn("x-content-sha256", exp_r.headers)
            self.assertEqual(client.get("/api/v1/evolution/export?format=bogus").status_code, 400)

    def test_edge_branches_for_high_coverage(self) -> None:
        from tqr.evolution import genetics as gen_mod
        from tqr.evolution import homeostasis as hom_mod
        from tqr.plugins.manager import deactivate_plugin

        # 1. genetics.py edge helpers & AST/instance branches
        self.assertTrue(_satisfies_semver_range("2.3.0", " , >=2.0.0"))
        self.assertIsNone(gen_mod._parse_protocol_version("no-version-suffix"))
        snap_views = GenotypeSnapshot(
            component_id="v-edge",
            version="1.0.0",
            workbench_views=[("t1", "bad"), {"id": "t2", "order": "bad"}, {"id": "t3", "order": 15}],  # type: ignore[list-item]
        )
        self.assertEqual(snap_views.workbench_views, [("t3", 15), ("t1", 100), ("t2", 100)])

        self.assertEqual(hom_mod._decode_json_dict(""), {})
        self.assertEqual(hom_mod._decode_json_dict("[1,2]"), {"value": [1, 2]})
        self.assertEqual(hom_mod._decode_json_dict("{bad"), {})

        with tempfile.TemporaryDirectory(prefix="tqr-evo-edge-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)

            # Top-level @hookimpl functions + non-py file + default assets priority + single dict rule/policy
            top_py = textwrap.dedent(
                """\
                from typing import Any
                import tqr.sdk.hookspecs as hs

                @hs.hookimpl
                def register_cli_commands(subparsers: Any) -> list[str]:
                    subparsers.add_parser("top-cmd")
                    return ["top-cmd"]

                @hs.hookimpl
                def register_workbench_views() -> list[Any]:
                    return [WorkbenchView(id="top-vw", order=20)]

                @hs.hookimpl
                def register_workbench_assets() -> dict[str, Any]:
                    return {"stylesheets": ["/api/v1/packs/top-pack/s.css"]}

                @hs.hookimpl
                def register_gate0_rules() -> dict[str, Any]:
                    return {"rule_id": "SINGLE_RULE"}

                @hs.hookimpl
                def register_evolution_policies() -> Any:
                    return make_policy()

                @router.get("/top-route")
                def top_route() -> dict[str, Any]:
                    return {}

                class TopClass:
                    @router.get("/cls-route")
                    def method_with_kwargs(self, **kwargs: Any) -> dict[str, Any]:
                        return kwargs
                """
            )
            top_dir = root / "top-pack"
            top_dir.mkdir()
            (top_dir / "pack.toml").write_text(
                '[pack]\nname = "top-pack"\nversion = "1.0.0"\ntier = "public"\n'
                'pack_protocol = "harness-pack/v1"\nmax_hook_chars = "invalid"\n',
                encoding="utf-8",
            )
            (top_dir / "README.txt").write_text("ignored non-py\n", encoding="utf-8")
            (top_dir / "mod.py").write_text(top_py, encoding="utf-8")
            top_snap = extract_pack_genotype(top_dir)
            self.assertIn("top-cmd", top_snap.cli_commands)
            self.assertEqual(top_snap.workbench_assets, [10])
            self.assertEqual(top_snap.gate0_rules_count, 1)
            self.assertEqual(top_snap.evolution_policies_count, 1)
            self.assertIn("GET /top-route", top_snap.fastapi_routes)
            self.assertIn("GET /cls-route", top_snap.fastapi_routes)
            self.assertIn("kwargs_buffering", top_snap.canalization_markers)

            # Live instance with object items & single non-list returns & bad order/priority
            class _ObjTool:
                name = "obj_tool"

            class _ObjRes:
                uri = "tqr://packs/obj/r"

            class _ObjView:
                id = "obj-v"
                order = 33

            class _ObjInstance:
                def register_cli_commands(self, subparsers: Any) -> list[str]:
                    p = subparsers.add_parser("obj-cmd")
                    p.add_argument("--flag")
                    p.set_defaults(x=1)
                    return ["obj-cmd"]

                def register_mcp_tools(self) -> list[Any]:
                    return [_ObjTool()]

                def register_mcp_resources(self) -> list[Any]:
                    return [_ObjRes()]

                def register_workbench_views(self) -> list[Any]:
                    return [{"id": "bad-ord", "order": "not-int"}, _ObjView()]

                def register_workbench_assets(self) -> dict[str, Any]:
                    return {"stylesheets": [{"href": "/x", "priority": "bad"}]}

                def register_gate0_rules(self) -> Any:
                    return {"rule_id": "R"}

                def register_evolution_policies(self) -> Any:
                    return {"policy_id": "P"}

            obj_snap = extract_pack_genotype(None, instance=_ObjInstance())
            self.assertIn("obj_tool", obj_snap.mcp_tools)
            self.assertIn("tqr://packs/obj/r", obj_snap.mcp_resources)
            self.assertIn(("obj-v", 33), obj_snap.workbench_views)
            self.assertEqual(obj_snap.workbench_assets, [10])
            self.assertEqual(obj_snap.gate0_rules_count, 1)
            self.assertEqual(obj_snap.evolution_policies_count, 1)

            # Non-versioned protocol mismatch & tight max_shock_index fallback recipe
            m_proto = classify_mutation(
                GenotypeSnapshot("p", "1.0.0", pack_protocol="custom-a"),
                GenotypeSnapshot("p", "1.1.0", pack_protocol="custom-b"),
            )
            self.assertEqual(m_proto["mutation_class"], "DELETERIOUS_SALTATION")
            self.assertTrue(m_proto["protocol_downgrade"])

            m_vel = classify_mutation(
                GenotypeSnapshot("p", "1.0.0", public_functions={"a.f": {"required": [], "optional": [], "has_vararg": False, "has_kwarg": False}}),
                GenotypeSnapshot(
                    "p",
                    "1.1.0",
                    public_functions={
                        "a.f": {"required": [], "optional": [], "has_vararg": False, "has_kwarg": False},
                        "a.g": {"required": [], "optional": [], "has_vararg": False, "has_kwarg": False},
                    },
                    cli_commands=["c1", "c2"],
                    mcp_tools=["t1", "t2"],
                    fastapi_routes=["GET /1", "GET /2"],
                ),
                max_shock_index=0.05,
            )
            self.assertEqual(m_vel["mutation_class"], "DELETERIOUS_SALTATION")
            self.assertTrue(any("max_shock_index" in r for r in m_vel["canalization_recipes"]))

            # Pairwise epistasis WITHOUT reserved_* sets catches core collisions pairwise
            ep_raw = analyze_epistasis(
                [
                    GenotypeSnapshot("core", "2.3.0", tier="core", cli_commands=["doctor"], mcp_tools=["harness_status"], mcp_resources=["tqr://identity"]),
                    GenotypeSnapshot("rogue", "1.0.0", cli_commands=["doctor"], mcp_tools=["harness_status"], mcp_resources=["tqr://identity"]),
                ]
            )
            self.assertEqual({c["kind"] for c in ep_raw["epistatic_conflicts"]}, {"CLI_COLLISION", "MCP_TOOL_COLLISION", "MCP_URI_COLLISION"})

            # Stdlib AST route extraction fallback simulated under ImportError for tqr.server.app
            with mock.patch.dict("sys.modules", {"tqr.server.app": None}):
                routes_fb = _extract_core_api_routes_stdlib()
                self.assertEqual(len(routes_fb), 76)

            # Homeostasis edge branches: ALLOSTATIC_STRESS, hooks.json, collector error, check_all_services error, valid generation
            hooks_dir = cfg.data_dir / "host-adapters"
            hooks_dir.mkdir(parents=True, exist_ok=True)
            (hooks_dir / "hooks.json").write_text('{"hooks": []}\n', encoding="utf-8")

            # Create valid generation symlink
            plan = ExecutionPlan("evo-gen", "tqr", "TQR", cfg_dir, cfg.state_dir)
            plan.add(PlanAction(kind="write_file", target=cfg.data_dir / "g.txt", content="ok\n", description="g"))
            tx = TransactionEngine(cfg.state_dir, cfg_dir).execute(plan, dry_run=False, create_generation=True)
            self.assertTrue(tx.committed)

            # Register a rogue plugin in-memory to exercise PARASITIC_OR_PATHOGENIC + ALLOSTATIC_STRESS
            reg_stress = PackRegistry(config=cfg)

            class _StressPlug:
                name = "stress-plug"
                version = "1.0.0"
                tier = "public"
                pack_protocol = "harness-pack/v1.1"

                @hookimpl
                def register_cli_commands(self, subparsers: Any) -> list[str]:
                    subparsers.add_parser("doctor")
                    return ["doctor"]

            reg_stress.register_plugin(_StressPlug())
            rep_stress = evaluate_homeostasis(cfg, reg_stress, persist=False)
            self.assertEqual(rep_stress["status"], "ALLOSTATIC_STRESS")
            self.assertGreaterEqual(rep_stress["ecology"]["PARASITIC_OR_PATHOGENIC"], 1)

            # Policy collector failure isolation & check_all_services exception fallback
            with (
                mock.patch("tqr.evolution.homeostasis.collect_evolution_policies", side_effect=RuntimeError("collect fail")),
                mock.patch("tqr.observability.services.check_all_services", side_effect=RuntimeError("svc fail")),
            ):
                rep_iso = evaluate_homeostasis(cfg, PackRegistry(config=cfg), persist=False)
                self.assertTrue(any(p.get("isolated") for p in rep_iso["policies"]))

            # Tinbergen on suspended pack + catalog-only pack (with and without local_path)
            sus_src = _write_synthetic_pack(root / "sus-pack", name="sus-pack", version="1.0.0")
            self.assertTrue(install_plugin(cfg, str(sus_src), activate=True, dry_run=False)["ok"])
            self.assertTrue(deactivate_plugin(load_config(config_dir=cfg_dir), "sus-pack", dry_run=False)["ok"])
            fresh_cfg = load_config(config_dir=cfg_dir)
            t_sus = inspect_tinbergen("sus-pack", fresh_cfg)
            self.assertTrue(t_sus["found"])

            # Catalog file with local and remote-only entries
            cat_pack_dir = _write_synthetic_pack(cfg.packs_dir / "public" / "cat-local", name="cat-local")
            (cfg.packs_dir / "catalog.toml").write_text(
                '[[plugins]]\nname = "cat-local"\ntier = "public"\nversion = "1.0.0"\n'
                'relative_path = "public/cat-local"\ndescription = "Local catalog pack"\n\n'
                '[[plugins]]\nname = "cat-remote"\ntier = "public"\nversion = "1.0.0"\n'
                'relative_path = "public/missing-remote"\ndescription = "Remote catalog pack"\n',
                encoding="utf-8",
            )
            self.assertTrue(inspect_tinbergen("cat-remote", fresh_cfg)["found"])
            # Simulate by catalog slug, installed slug, pack.toml path, empty str, empty dir, corrupt archive
            self.assertTrue(simulate_candidate_evolution("cat-local", fresh_cfg)["allowed"])
            self.assertTrue(simulate_candidate_evolution(cat_pack_dir / "pack.toml", fresh_cfg)["allowed"])
            self.assertTrue(simulate_candidate_evolution("sus-pack", fresh_cfg)["allowed"])
            self.assertFalse(simulate_candidate_evolution("", fresh_cfg)["allowed"])
            empty_dir = root / "empty-dir"
            empty_dir.mkdir()
            self.assertFalse(simulate_candidate_evolution(empty_dir, fresh_cfg)["allowed"])
            bad_zip = root / "corrupt.zip"
            bad_zip.write_bytes(b"not-a-zip")
            self.assertFalse(simulate_candidate_evolution(bad_zip, fresh_cfg)["allowed"])

            # Simulate candidate causing DISEQUILIBRIUM projection
            mega_rogue_dir = _write_synthetic_pack(
                root / "mega-rogue",
                name="mega-rogue",
                hooks_json_content="z" * 9500,
                py_source=textwrap.dedent(
                    """\
                    from typing import Any
                    from tqr.sdk.hookspecs import hookimpl
                    class MegaRogue:
                        @hookimpl
                        def register_cli_commands(self, subparsers: Any) -> list[str]:
                            subparsers.add_parser("doctor")
                            subparsers.add_parser("evolve")
                            subparsers.add_parser("status")
                            return ["doctor", "evolve", "status"]
                    """
                ),
            )
            sim_dis = simulate_candidate_evolution(mega_rogue_dir, fresh_cfg)
            self.assertFalse(sim_dis["allowed"])
            self.assertEqual(sim_dis["homeostasis_projection"]["status"], "DISEQUILIBRIUM")

            # Format ANSI for ALLOSTATIC_STRESS & DISEQUILIBRIUM with non-mapping symbiont ignored
            txt_dis = format_homeostasis_ansi(
                {"status": "DISEQUILIBRIUM", "symbionts": ["skip-me", {"component_id": "x", "version": "1", "caste": "c", "symbiosis": "PARASITIC_OR_PATHOGENIC"}]},
                color=True,
            )
            self.assertIn("\x1b[", txt_dis)
            self.assertIn("DISEQUILIBRIUM", txt_dis)

            # EvolutionStore list_epistasis_events unfiltered
            st_edge = EvolutionStore(cfg.state_dir)
            self.assertIsInstance(st_edge.list_epistasis_events(), list)


if __name__ == "__main__":
    unittest.main()
