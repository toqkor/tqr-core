"""Comprehensive unit tests for CLI, MCP server, Vaults, Palace graph, and Compute/Sibling bridges.

Clean-room synthetic tests using unittest.TestCase (compatible with unittest and pytest),
100% isolated under temporary directories with zero live-host mutations or network access.
"""

from __future__ import annotations

import asyncio
import builtins
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

import tqr.cli as cli_pkg
import tqr.mcp as mcp_pkg
from tqr.bridges import compute as compute_mod
from tqr.bridges import siblings as siblings_mod
from tqr.cli import commands_core as core_cmd
from tqr.cli import commands_extended as ext_cmd
from tqr.cli.main import main as cli_main
from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.mcp import server as mcp_mod
from tqr.mcp.server import (
    CORE_RESOURCE_URIS,
    CORE_TOOL_NAMES,
    McpTool,
    create_mcp_server,
    serve_stdio,
    verify_skills_lock,
)
from tqr.mcp.server import main as mcp_main
from tqr.palace import graph as palace_mod
from tqr.palace.graph import (
    FederatedPalaceSearch,
    PalaceGraph,
    build_palace_graph,
    fsrs_schedule,
    normalize_wing_id,
)
from tqr.protocols import quipu as quipu_mod
from tqr.sdk.registry import PackRegistry
from tqr.vaults import service as vaults_mod
from tqr.vaults.service import (
    MountedIndex,
    MountedVault,
    VaultMountService,
    build_readonly_sqlite_uri,
    discover_fts5_tables,
    sanitize_fts5_query,
)


@dataclass
class _DummyRecord:
    name: str
    tags: set[str]
    path: Path


def _create_isolated_workspace(
    root: Path,
    *,
    slug: str = "tqr",
    display_name: str = "TQR",
    enabled_batteries: list[str] | None = None,
    with_battery_pack: bool = True,
    with_factory_yaml: bool = False,
) -> tuple[Path, TqrConfig]:
    """Create a fully isolated flat-XDG workspace inside root."""
    home = root / "home"
    cfg_dir = home / ".config" / slug
    data_dir = home / ".local" / "share" / slug
    state_dir = home / ".local" / "state" / slug
    cache_dir = home / ".cache" / slug
    umbrella = home / "src" / slug
    core_dir = umbrella / f"{slug}-core"
    genesis_dir = umbrella / f"{slug}-genesis"
    packs_dir = umbrella / f"{slug}-packs"
    legacy_ai = home / ".ai"

    for directory in (
        cfg_dir / "conf.d",
        cfg_dir / "profiles",
        cfg_dir / "secrets",
        data_dir / "plugins",
        data_dir / "skills",
        data_dir / "rules",
        data_dir / "workflows",
        data_dir / "indexes",
        data_dir / "vaults",
        state_dir / "generations",
        state_dir / "logs",
        cache_dir,
        core_dir,
        genesis_dir,
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        legacy_ai,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    if with_battery_pack:
        for bat_name in ("battery-alpha", "battery-beta"):
            bat_dir = packs_dir / "batteries" / bat_name
            bat_dir.mkdir(parents=True, exist_ok=True)
            (bat_dir / "pack.toml").write_text(
                textwrap.dedent(
                    f"""\
                    pack_protocol = "harness-pack/v1"
                    name = "{bat_name}"
                    version = "1.0.0"
                    tier = "battery"
                    allow_public_release = true
                    private_quarantined = false
                    description = "Synthetic starter battery {bat_name}."
                    """
                ),
                encoding="utf-8",
            )

    if with_factory_yaml:
        (core_dir / "factory.yaml").write_text(
            textwrap.dedent(
                """\
                apiVersion: ofs/v1
                kind: SoftwareFactory
                metadata:
                  name: synthetic-core-factory
                  mode: single
                  private_quarantined: false
                  allow_public_release: true
                workers:
                  - id: builder
                    role: implementer
                    write_set:
                      - src/
                stages:
                  - id: verify
                    order: 1
                runners:
                  - id: local-sandbox
                    type: process
                automations:
                  - id: drift-watch
                    trigger: orbit_drift
                scorers:
                  - id: det-unittest
                    type: deterministic
                    command: unittest
                benchmarks:
                  - id: holdout-suite
                    holdout_required: true
                """
            ),
            encoding="utf-8",
        )

    search_list = [packs_dir / "batteries", packs_dir / "public", packs_dir / "private"]
    batteries = enabled_batteries if enabled_batteries is not None else ["battery-alpha"]
    env_prefix = slug.upper().replace("-", "_")

    (cfg_dir / "identity.toml").write_text(
        textwrap.dedent(
            f"""\
            schema_version = "1.0"

            [framework]
            slug = "{slug}"
            display_name = "{display_name}"
            cli_binary = "{slug}"
            env_prefix = "{env_prefix}"
            mode = "standard"
            pack_protocol = "harness-pack/v1"
            accepted_protocols = ["harness-pack/v1", "{slug}-pack/v1"]
            mcp_server_name = "{slug}-mcp"
            hook_binary_name = "{slug}-hook"
            plugin_namespace = "{slug}"
            upstream_origin = "none"
            """
        ),
        encoding="utf-8",
    )

    search_toml = ", ".join(json.dumps(str(p)) for p in search_list)
    batteries_toml = ", ".join(json.dumps(b) for b in batteries)
    base_url = f"http://{DEFAULT_LOOPBACK_HOST}:8010"

    (cfg_dir / "config.toml").write_text(
        textwrap.dedent(
            f"""\
            schema_version = "1.0"

            [profile]
            active = "default"
            available = ["default", "minimal", "legacy-ai"]
            mode = "modular"
            legacy_ai_path = "{legacy_ai}"
            preserve_legacy_ai = true
            legacy_ai_read_only_guard = true

            [paths]
            umbrella_src_dir = "{umbrella}"
            core_dir = "{core_dir}"
            genesis_dir = "{genesis_dir}"
            packs_dir = "{packs_dir}"
            config_dir = "{cfg_dir}"
            data_dir = "{data_dir}"
            state_dir = "{state_dir}"
            cache_dir = "{cache_dir}"
            plugins_dir = "{data_dir / 'plugins'}"
            skills_dir = "{data_dir / 'skills'}"
            rules_dir = "{data_dir / 'rules'}"
            workflows_dir = "{data_dir / 'workflows'}"
            indexes_dir = "{data_dir / 'indexes'}"
            vaults_dir = "{data_dir / 'vaults'}"
            packs_search_paths = [{search_toml}]
            default_pack_install_dir = "{packs_dir / 'public'}"

            [batteries]
            preset = "recommended"
            enabled = [{batteries_toml}]

            [server]
            bind_host = "{DEFAULT_LOOPBACK_HOST}"
            port = 8010
            base_url = "{base_url}"

            [host_adapters]
            enabled = ["antigravity", "claude-code", "cursor"]
            modify_shell_path = false
            max_hook_chars = 8000

            [secrets]
            backend = "env_file_0600"
            dir = "secrets"
            secrets_refs = ["secrets/credentials.env"]
            """
        ),
        encoding="utf-8",
    )

    for prof_name in ("default", "minimal", "legacy-ai"):
        (cfg_dir / "profiles" / f"{prof_name}.toml").write_text(
            f'schema_version = "1.0"\n\n[profile]\nname = "{prof_name}"\npreserve_legacy_ai = true\n',
            encoding="utf-8",
        )

    config = load_config(config_dir=cfg_dir)
    return cfg_dir, config


def _create_fts5_sqlite(
    db_path: Path,
    *,
    fts_table: str = "docs_fts",
    rows: list[tuple[str, str]] | None = None,
    with_regular_table: bool = True,
    with_numeric_table: bool = False,
) -> Path:
    """Create a real SQLite database with FTS5 and optional regular tables, closed cleanly."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        if fts_table:
            conn.execute(f"CREATE VIRTUAL TABLE {fts_table} USING fts5(title, body)")
            seed = rows or [
                ("alpha protocol", "deterministic verification and bounded context budget"),
                ("beta topology", "knowledge palace traversal with personalized pagerank"),
            ]
            conn.executemany(f"INSERT INTO {fts_table}(title, body) VALUES (?, ?)", seed)
        if with_regular_table:
            conn.execute(
                "CREATE TABLE notes_plain (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "title TEXT, payload BLOB, long_text TEXT)"
            )
            conn.execute(
                "INSERT INTO notes_plain(title, payload, long_text) VALUES (?, ?, ?)",
                ("plain_marker", b"\x00\x01\x02rawbytes", "X" * 520 + " fallback_needle"),
            )
        if with_numeric_table:
            conn.execute("CREATE TABLE metrics_only (id INTEGER, code INTEGER)")
            conn.execute("INSERT INTO metrics_only(id, code) VALUES (101, 4242)")
        conn.commit()
    finally:
        conn.close()
    return db_path


def _create_rich_synthetic_pack(
    packs_root: Path,
    pack_name: str = "synth-pack",
    *,
    module_name: str = "synth_pack_plugin",
    extra_skill_slug: str = "synth-skill",
    include_root_skill: bool = True,
    include_cli_hooks: bool = True,
    include_mcp_hooks: bool = True,
) -> Path:
    """Create a rich synthetic harness-pack/v1 pack exercising all SDK hooks."""
    pack_dir = packs_root / pack_name
    (pack_dir / "skills" / extra_skill_slug).mkdir(parents=True, exist_ok=True)
    (pack_dir / "rules").mkdir(parents=True, exist_ok=True)
    (pack_dir / "rules" / "anchor_a.md").write_text("# Anchor A\n", encoding="utf-8")
    (pack_dir / "rules" / "anchor_b.md").write_text("# Anchor B\n", encoding="utf-8")

    (pack_dir / "skills" / extra_skill_slug / "SKILL.md").write_text(
        textwrap.dedent(
            f"""\
            ---
            name: {extra_skill_slug}
            description: Synthetic skill for testing discovery and search.
            ---
            # {extra_skill_slug}
            Body marker token: quartz_blueprint_token.
            """
        ),
        encoding="utf-8",
    )

    if include_root_skill:
        (pack_dir / "SKILL.md").write_text(
            textwrap.dedent(
                f"""\
                ---
                name: {pack_name}-root-skill
                description: Root skill for {pack_name}.
                ---
                # Root Skill
                """
            ),
            encoding="utf-8",
        )

    (pack_dir / "pack.toml").write_text(
        textwrap.dedent(
            f"""\
            pack_protocol = "harness-pack/v1"
            name = "{pack_name}"
            version = "1.2.3"
            tier = "public"
            allow_public_release = true
            private_quarantined = false
            entry_module = "{module_name}:SynthPlugin"
            description = "Clean-room synthetic pack {pack_name}."
            """
        ),
        encoding="utf-8",
    )

    cli_lines = (
        textwrap.dedent(
            """\
            @hookimpl
            def register_cli_commands(self, subparsers):
                p1 = subparsers.add_parser("synth-int", help="Returns int.")
                p1.set_defaults(func=lambda _a: 0)
                p2 = subparsers.add_parser("synth-none", help="Returns None.")
                p2.set_defaults(func=lambda _a: None)
                subparsers.add_parser("synth-nohandler", help="No handler set.")
                return ["synth-int", "synth-none", "synth-nohandler"]
            """
        )
        if include_cli_hooks
        else ""
    )

    mcp_lines = (
        textwrap.dedent(
            """\
            @hookimpl
            def register_mcp_tools(self):
                from tqr.mcp.server import McpTool

                class _ObjTool:
                    name = "synth_obj_tool"
                    description = "Object-style pack tool."
                    input_schema = {"type": "object", "properties": {}}
                    source = "synth-pack"
                    def handler(self, args):
                        return {"obj_echo": args}

                class _CallableTool:
                    name = "synth_triad_tool"
                    description = "Callable triad tool."
                    source = "triad-pack"
                    def __call__(self, args):
                        return {"triad_ok": True, "args": args}

                async def _async_handler(args):
                    return {"async_ok": True, "echo": args.get("msg", "")}

                def _boom_handler(_args):
                    raise RuntimeError("intentional tool failure")

                return [
                    McpTool(
                        name="synth_async_tool",
                        description="Async tool handler.",
                        input_schema={"type": "object", "properties": {"msg": {"type": "string"}}},
                        handler=_async_handler,
                        source="synth-pack",
                    ),
                    {
                        "name": "synth_boom_tool",
                        "description": "Raises exception.",
                        "inputSchema": {"type": "object", "properties": {}},
                        "handler": _boom_handler,
                        "source": "synth-pack",
                    },
                    {
                        "name": "harness_status",
                        "description": "Collides with core tool.",
                        "handler": lambda _a: {},
                    },
                    {"name": "", "handler": lambda _a: {}},
                    _ObjTool(),
                    _CallableTool(),
                    object(),
                ]

            @hookimpl
            def register_mcp_resources(self):
                from tqr.mcp.server import McpResource

                async def _async_res():
                    return {"async_res": True}

                def _err_res():
                    raise RuntimeError("resource boom")

                class _ObjReaderRes:
                    uri = "synth://obj-reader"
                    name = "Obj Reader"
                    mime_type = "text/plain"
                    description = "Plain text object reader"
                    pack = "synth-pack"
                    def reader(self):
                        return "plain text content"

                class _ObjToDictRes:
                    uri = "synth://obj-todict"
                    name = "Obj ToDict"
                    def to_dict(self):
                        return {"via": "to_dict"}

                from dataclasses import dataclass as _dc

                @_dc
                class _ObjPlainRes:
                    uri: str = "synth://obj-plain"
                    name: str = "Obj Plain"

                class _ObjEmptyUri:
                    uri = ""

                return [
                    McpResource(
                        uri="synth://direct-async",
                        name="Direct Async",
                        description="Direct McpResource with async reader.",
                        reader=_async_res,
                        source="synth-pack",
                    ),
                    McpResource(
                        uri="synth://error-res",
                        name="Error Res",
                        description="Reader raises error.",
                        reader=_err_res,
                        source="synth-pack",
                    ),
                    {
                        "uri": "synth://dict-reader",
                        "name": "Dict Reader",
                        "reader": lambda: {"from": "dict_reader"},
                    },
                    {
                        "uri": "synth://dict-content",
                        "name": "Dict Content",
                        "mimeType": "text/plain",
                        "content": "static plain content",
                    },
                    {
                        "uri": "synth://dict-meta",
                        "name": "Dict Meta",
                        "extra_flag": 42,
                    },
                    {"uri": ""},
                    {"uri": "tqr://identity", "name": "Collision"},
                    _ObjReaderRes(),
                    _ObjToDictRes(),
                    _ObjPlainRes(),
                    _ObjEmptyUri(),
                ]
            """
        )
        if include_mcp_hooks
        else ""
    )

    body_base = textwrap.dedent(
        f"""\
        @hookimpl
        def register_gate0_rules(self):
            return [
                {{
                    "rule_id": "SYNTH_FORBIDDEN_MARKER",
                    "pattern": r"FORBIDDEN_SYNTH_TOKEN",
                    "severity": "error",
                    "message": "Synthetic forbidden token detected.",
                }}
            ]

        @hookimpl
        def register_agents(self):
            return [
                {{
                    "agent_id": "synth-auditor",
                    "name": "Synth Auditor",
                    "pack": "{pack_name}",
                    "role": "verifier",
                    "read_only": True,
                }}
            ]

        @hookimpl
        def register_skill_chains(self):
            return [
                {{
                    "chain_id": "synth-chain",
                    "name": "Synth Chain",
                    "skills": ["{extra_skill_slug}", "rostra-debate", "eloquence-prose"],
                    "trigger_keywords": ["audit", "verify"],
                }},
                {{
                    "chain_id": "explicit-gate-chain",
                    "name": "Explicit Gate Chain",
                    "skills": ["{extra_skill_slug}"],
                    "trigger_keywords": ["explicit"],
                    "eloquence_gate": True,
                }},
                "not-a-valid-chain",
            ]

        @hookimpl
        def register_command_advisor(self):
            return [
                {{
                    "command": "tqr status --json",
                    "description": "Inspect microkernel status in JSON.",
                    "tags": ["status", "diagnostics"],
                    "pack": "{pack_name}",
                }}
            ]

        @hookimpl
        def register_workflow_formulas(self):
            return [
                {{
                    "formula_id": "synth-workflow",
                    "name": "Synth Workflow",
                    "pack": "{pack_name}",
                    "steps": ["plan", "verify"],
                }}
            ]

        @hookimpl
        def register_org_topology(self):
            return [
                {{
                    "org_id": "synth-org",
                    "name": "Synth Org",
                    "pack": "{pack_name}",
                    "roles": ["lead", "verifier"],
                }}
            ]

        @hookimpl
        def register_security_profiles(self):
            return [
                {{
                    "profile_id": "synth-sec",
                    "name": "Synth Security",
                    "pack": "{pack_name}",
                    "level": "strict",
                }}
            ]

        @hookimpl
        def register_palace_wings(self):
            return [
                {{
                    "id": "wing-alpha",
                    "name": "Wing Alpha",
                    "pack": "{pack_name}",
                    "aliases": ["alpha-alias"],
                    "halls": ["hall-one", "hall-two"],
                    "tunnels": [
                        {{
                            "id": "tun-alpha-beta",
                            "domain_a": "wing-alpha",
                            "domain_b": "wing-beta",
                            "type": "conceptual_bridge",
                            "hall": "hall-one",
                            "weight": 0.9,
                            "bidirectional": True,
                            "corpus_lending": ["alpha_corpus"],
                            "boundary_object": "bridge-doc",
                            "node_a": "rules/anchor_a.md",
                            "node_b": "rules/anchor_b.md",
                            "description": "Bridge between alpha and beta.",
                        }}
                    ],
                }},
                {{
                    "id": "wing-beta",
                    "name": "Wing Beta",
                    "pack": "{pack_name}",
                    "halls": ["hall-beta"],
                    "tunnels": [],
                }},
            ]

        @hookimpl
        def register_data_vaults(self):
            return [
                {{
                    "vault_id": "alpha_vault",
                    "pack": "{pack_name}",
                    "tier": "public",
                    "relative_path": "vaults/alpha_vault_dir",
                    "source_index": "alpha_corpus",
                    "description": "Synthetic alpha vault.",
                }}
            ]
        """
    )

    methods_combined = "\n".join(part for part in (cli_lines, mcp_lines, body_base) if part)
    plugin_code = (
        "from __future__ import annotations\n\n"
        "from tqr.sdk.hookspecs import hookimpl\n\n\n"
        "class SynthPlugin:\n"
        + textwrap.indent(methods_combined, "    ")
    )
    (pack_dir / f"{module_name}.py").write_text(plugin_code, encoding="utf-8")
    return pack_dir


def _block_import_side_effect(blocked_prefixes: tuple[str, ...]):
    real_import = builtins.__import__

    def _guarded(name: str, globals_: Any = None, locals_: Any = None, fromlist: Any = (), level: int = 0) -> Any:
        for pref in blocked_prefixes:
            if name == pref or name.startswith(pref + "."):
                raise ImportError(f"blocked import: {name}")
            if fromlist and name + "." in (pref + ".",):
                pass
            if fromlist:
                for sub in fromlist:
                    full = f"{name}.{sub}"
                    if full == pref or full.startswith(pref + "."):
                        raise ImportError(f"blocked import: {full}")
        return real_import(name, globals_, locals_, fromlist, level)

    return _guarded


def _run_cli(
    argv: list[str],
    *,
    config: TqrConfig,
    registry: PackRegistry,
) -> tuple[int, str]:
    buf = io.StringIO()
    rc = cli_main(argv, stdout=buf, config=config, registry=registry)
    return rc, buf.getvalue()


class TestCliMainAndCoreCommands(unittest.TestCase):
    """Coverage and edge-case tests for src/tqr/cli/main.py, __init__.py, and commands_core.py."""

    def test_cli_package_getattr_and_main_edge_branches(self) -> None:
        self.assertIn("doctor", cli_pkg.CORE_COMMANDS)
        self.assertTrue(callable(cli_pkg.build_parser))
        self.assertTrue(callable(cli_pkg.__getattr__("main")))
        with self.assertRaises(AttributeError):
            _ = cli_pkg.does_not_exist_cli_symbol

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, cfg = _create_isolated_workspace(root)
            _create_rich_synthetic_pack(cfg.packs_dir / "public", "synth-main", module_name="synth_main_mod")
            reg = PackRegistry.discover(cfg)
            self.assertEqual(reg.load_errors, [])

            # No command -> print help, exit 0
            rc_help, out_help = _run_cli([], config=cfg, registry=reg)
            self.assertEqual(rc_help, 0)
            self.assertIn("usage:", out_help.lower())

            # Pack command returning int
            rc_int, _ = _run_cli(["synth-int"], config=cfg, registry=reg)
            self.assertEqual(rc_int, 0)

            # Pack command returning None -> coerced to 0
            rc_none, _ = _run_cli(["synth-none"], config=cfg, registry=reg)
            self.assertEqual(rc_none, 0)

            # Pack command with neither _handler nor func -> prints help, returns 1
            rc_nohandler, out_nh = _run_cli(["synth-nohandler"], config=cfg, registry=reg)
            self.assertEqual(rc_nohandler, 1)
            self.assertIn("usage:", out_nh.lower())

            # Calling cli_main with config=None exercises _extract_pre_flags + load_config
            buf = io.StringIO()
            rc_pre = cli_main(
                ["--config-dir", str(cfg_dir), "--profile", "minimal", "version", "--json"],
                stdout=buf,
                registry=reg,
            )
            self.assertEqual(rc_pre, 0)
            self.assertIn('"slug"', buf.getvalue())

    def test_core_helpers_toml_atomic_parse_and_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)

            # _to_jsonable with dataclass, set, Path
            rec = _DummyRecord(name="demo", tags={"b", "a"}, path=root / "x")
            serialized = core_cmd._to_jsonable(rec)
            self.assertEqual(serialized["name"], "demo")
            self.assertEqual(set(serialized["tags"]), {"a", "b"})
            self.assertEqual(serialized["path"], str(root / "x"))

            # _toml_scalar and _stdlib_dump_toml covering all branches
            self.assertEqual(core_cmd._toml_scalar(True), "true")
            self.assertEqual(core_cmd._toml_scalar(False), "false")
            self.assertEqual(core_cmd._toml_scalar(7), "7")
            self.assertEqual(core_cmd._toml_scalar(1.5), "1.5")
            self.assertEqual(core_cmd._toml_scalar([1, "a"]), '[1, "a"]')
            dumped = core_cmd._stdlib_dump_toml(
                {
                    "title": "demo",
                    "skip_me": None,
                    "nested": {"flag": True, "count": 3},
                    "items": [{"name": "one", "ignored": None}, {"name": "two"}],
                }
            )
            self.assertIn("[nested]", dumped)
            self.assertIn("[[items]]", dumped)
            self.assertNotIn("skip_me", dumped)

            # _dump_toml ImportError fallback to _stdlib_dump_toml
            real_import = builtins.__import__

            def _block_tomli_w(name: str, *args: Any, **kwargs: Any) -> Any:
                if name == "tomli_w":
                    raise ImportError("blocked for test")
                return real_import(name, *args, **kwargs)

            with mock.patch("builtins.__import__", side_effect=_block_tomli_w):
                fallback_toml = core_cmd._dump_toml({"a": 1, "b": {"c": True}})
                self.assertIn("a = 1", fallback_toml)
                self.assertIn("[b]", fallback_toml)

            # _atomic_write_text
            target = root / "sub" / "atomic.txt"
            core_cmd._atomic_write_text(target, "hello atomic\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "hello atomic\n")

            # _parse_typed_value
            self.assertIs(core_cmd._parse_typed_value("true"), True)
            self.assertIs(core_cmd._parse_typed_value("FALSE"), False)
            self.assertEqual(core_cmd._parse_typed_value("42"), 42)
            self.assertEqual(core_cmd._parse_typed_value("[1, 2]"), [1, 2])
            self.assertEqual(core_cmd._parse_typed_value("not-json-plain"), "not-json-plain")

            # _read_config_toml when config.toml is absent
            (cfg.config_dir / "config.toml").unlink()
            stripped = core_cmd._read_config_toml(cfg)
            self.assertNotIn("framework", stripped)

            # _current_generation: absent, valid symlink, and OSError symlink loop
            self.assertIsNone(core_cmd._current_generation(cfg.state_dir))
            gen_dir = cfg.state_dir / "generations" / "gen-0001"
            gen_dir.mkdir(parents=True, exist_ok=True)
            cur = cfg.state_dir / "current"
            cur.symlink_to(gen_dir)
            self.assertEqual(core_cmd._current_generation(cfg.state_dir), "gen-0001")
            cur.unlink()
            with mock.patch.object(Path, "resolve", side_effect=OSError("loop")):
                cur.symlink_to(gen_dir)
                self.assertIsNone(core_cmd._current_generation(cfg.state_dir))

            # _read_packs_lock: missing default & duplicate pack across packs/pack tables
            default_lock = core_cmd._read_packs_lock(cfg)
            self.assertEqual(default_lock["packs"], [])
            (cfg.config_dir / "packs.lock").write_text(
                textwrap.dedent(
                    """\
                    lock_version = 1
                    [[packs]]
                    name = "dup-pack"
                    version = "1.0.0"
                    [[pack]]
                    name = "dup-pack"
                    version = "0.9.0"
                    [[pack]]
                    name = "second-pack"
                    version = "2.0.0"
                    """
                ),
                encoding="utf-8",
            )
            parsed_lock = core_cmd._read_packs_lock(cfg)
            names = [p["name"] for p in parsed_lock["packs"]]
            self.assertEqual(names, ["dup-pack", "second-pack"])

            # default_stdout
            self.assertIs(core_cmd.default_stdout(None), sys.stdout)

    def test_doctor_human_and_json_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)

            rc_h, out_h = _run_cli(["doctor"], config=cfg, registry=reg)
            self.assertEqual(rc_h, 0)
            self.assertIn("Doctor: PASS", out_h)

            rc_j, out_j = _run_cli(["doctor", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc_j, 0)
            self.assertTrue(json.loads(out_j)["ok"])

            # Break config.toml so doctor fails schema check
            (cfg.config_dir / "config.toml").write_text("bad = [[\n", encoding="utf-8")
            rc_fail, out_fail = _run_cli(["doctor"], config=cfg, registry=reg)
            self.assertEqual(rc_fail, 1)
            self.assertIn("Doctor: FAIL", out_fail)

    def test_configure_and_install_all_branches(self) -> None:
        import tqr.installer as installer_pkg

        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)

            # configure with run_configure present
            fake_wiz_run = types.SimpleNamespace(run_configure=mock.Mock(return_value=0))
            with mock.patch.object(installer_pkg, "wizard", fake_wiz_run, create=True):
                rc, _ = _run_cli(["configure", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                fake_wiz_run.run_configure.assert_called_once()

            # configure fallback to wizard.main
            fake_wiz_main = types.SimpleNamespace(main=mock.Mock(return_value=0))
            with mock.patch.object(installer_pkg, "wizard", fake_wiz_main, create=True):
                rc, _ = _run_cli(["configure", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                self.assertIn("--dry-run", fake_wiz_main.main.call_args[0][0])

            # configure missing entrypoint
            fake_wiz_empty = types.SimpleNamespace()
            with mock.patch.object(installer_pkg, "wizard", fake_wiz_empty, create=True):
                rc, out = _run_cli(["configure"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("entrypoint not found", out)

            # configure ImportError
            with mock.patch("builtins.__import__", side_effect=_block_import_side_effect(("tqr.installer.wizard",))):
                rc, out = _run_cli(["configure"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("unavailable", out)

            # install with run_installer emitting via output_fn, --profile, --dry-run, --json, --config-dir
            def _fake_run_installer(argv: list[str], *, output_fn: Any, home_override: Any) -> int:
                output_fn(json.dumps({"argv": argv, "home_override": str(home_override)}))
                return 0

            fake_wiz_inst = types.SimpleNamespace(run_installer=_fake_run_installer)
            with mock.patch.object(installer_pkg, "wizard", fake_wiz_inst, create=True):
                rc, out = _run_cli(
                    [
                        "--config-dir",
                        str(cfg.config_dir),
                        "install",
                        "--profile",
                        "minimal",
                        "--dry-run",
                        "--json",
                    ],
                    config=cfg,
                    registry=reg,
                )
                self.assertEqual(rc, 0)
                parsed = json.loads(out)
                self.assertIn("--non-interactive", parsed["argv"])
                self.assertIn("--profile", parsed["argv"])

            # install fallback to wizard.main
            fake_wiz_main2 = types.SimpleNamespace(main=mock.Mock(return_value=0))
            with mock.patch.object(installer_pkg, "wizard", fake_wiz_main2, create=True):
                rc, _ = _run_cli(["install", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)

            # install missing entrypoint
            with mock.patch.object(installer_pkg, "wizard", fake_wiz_empty, create=True):
                rc, out = _run_cli(["install", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("entrypoint not found", out)

            # install ImportError
            with mock.patch("builtins.__import__", side_effect=_block_import_side_effect(("tqr.installer.wizard",))):
                rc, out = _run_cli(["install", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("unavailable", out)

    def test_update_check_dry_run_apply_and_error_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)

            rc_chk, out_chk = _run_cli(["update", "--check"], config=cfg, registry=reg)
            self.assertEqual(rc_chk, 0)
            self.assertIn("Update [", out_chk)

            rc_dr, out_dr = _run_cli(["update", "--dry-run", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc_dr, 0)
            self.assertTrue(json.loads(out_dr)["dry_run"])

            # Mocked error result with result.error populated (human output line 524)
            bad_res = types.SimpleNamespace(
                ok=False,
                up_to_date=False,
                dry_run=False,
                slug="tqr",
                generation=None,
                previous_generation="gen-0001",
                schema_migrated=False,
                packs_refreshed=[],
                shims_refreshed=[],
                planned_actions=["refresh"],
                error="simulated rollback error",
                to_dict=lambda: {"ok": False, "error": "simulated rollback error"},
            )
            with mock.patch("tqr.installer.updater.run_update", return_value=bad_res):
                rc_err, out_err = _run_cli(["update", "--apply"], config=cfg, registry=reg)
                self.assertEqual(rc_err, 1)
                self.assertIn("simulated rollback error", out_err)

            # Mocked exception in run_update
            with mock.patch("tqr.installer.updater.run_update", side_effect=RuntimeError("boom")):
                rc_exc, out_exc = _run_cli(["update", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc_exc, 1)
                self.assertIn("Update failed: boom", out_exc)

    def test_config_show_get_set_validate_all_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)

            # show (human + json)
            rc, out = _run_cli(["config", "show"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Effective Config", out)
            rc, out = _run_cli(["config", "show", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("active_profile", json.loads(out))

            # get existing & missing (human + json)
            rc, out = _run_cli(["config", "get", "server.port"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("8010", out)
            rc, out = _run_cli(["config", "get", "no.such.key"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Key not found", out)
            rc, out = _run_cli(["config", "get", "no.such.key", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out)["found"])

            # set empty key path (".")
            rc, out = _run_cli(["config", "set", ".", "val"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Empty key path", out)

            # set dry-run with new nested dict section (human + json)
            rc, out = _run_cli(
                ["config", "set", "custom_section.sub.flag", "true", "--dry-run"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertIn("[dry-run]", out)

            # set real commit on valid server.port (human + json)
            rc, out = _run_cli(["config", "set", "server.port", "8015"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Updated server.port = 8015", out)

            # set schema-rejected value -> transactional rollback!
            rc, out = _run_cli(
                ["config", "set", "host_adapters.max_hook_chars", "99999", "--json"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 1)
            rejected = json.loads(out)
            self.assertFalse(rejected["ok"])
            self.assertTrue(rejected["rolled_back"])

            # validate valid & invalid (human + json)
            rc, out = _run_cli(["config", "validate"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Config valid", out)
            (cfg.config_dir / "identity.toml").unlink()
            rc, out = _run_cli(["config", "validate"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Config invalid", out)

            # unknown config_action fallback return 1
            buf = io.StringIO()
            rc_unk = core_cmd.cmd_config(
                types.SimpleNamespace(config_action="unknown", json=False),
                cfg,
                reg,
                buf,
            )
            self.assertEqual(rc_unk, 1)

    def test_pack_list_add_link_unlink_update_all_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            pack_dir = _create_rich_synthetic_pack(
                cfg.packs_dir / "public",
                "pack-one",
                module_name="pack_one_mod",
                include_cli_hooks=False,
                include_mcp_hooks=False,
            )
            reg = PackRegistry.discover(cfg)

            # list (human + json)
            rc, out = _run_cli(["pack", "list"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Discovered packs", out)
            rc, out = _run_cli(["pack", "list", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total"], 1)

            # add invalid/missing path -> error
            rc, out = _run_cli(["pack", "add", str(root / "missing-pack")], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Pack validation failed", out)

            # add dry-run (human + json)
            rc, out = _run_cli(["pack", "add", str(pack_dir), "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("[dry-run] add pack", out)

            # add real commit using pack.toml directly, then link again to preserve existing_state
            rc, out = _run_cli(["pack", "add", str(pack_dir / "pack.toml")], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Registered pack pack-one", out)
            rc, out = _run_cli(["pack", "link", str(pack_dir), "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["mutated"])

            # add failed transaction commit
            with mock.patch.object(
                core_cmd,
                "_commit_config_file_transaction",
                return_value={"committed": False, "rolled_back": True, "generation": None, "merkle_root": None, "error": "disk full"},
            ):
                rc, out = _run_cli(["pack", "add", str(pack_dir)], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("disk full", out)

            # update dry-run, filtered single name, non-dict entry skipped, and real update (human + json)
            rc, out = _run_cli(["pack", "update", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("[dry-run] update", out)
            with mock.patch.object(core_cmd, "_read_packs_lock", return_value={"packs": ["not-a-dict"]}):
                rc, out = _run_cli(["pack", "update", "--dry-run", "--json"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)["would_update"], [])
            rc, out = _run_cli(["pack", "update", "other-pack", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["updated"], [])
            rc, out = _run_cli(["pack", "update", "pack-one"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Updated 1 pack lock", out)
            with mock.patch.object(
                core_cmd,
                "_commit_config_file_transaction",
                return_value={"committed": False, "rolled_back": True, "generation": None, "merkle_root": None, "error": "tx fail"},
            ):
                rc, out = _run_cli(["pack", "update"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("tx fail", out)

            # unlink dry-run, failed commit, and real commit
            rc, out = _run_cli(["pack", "unlink", "pack-one", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("[dry-run] unlink", out)
            with mock.patch.object(
                core_cmd,
                "_commit_config_file_transaction",
                return_value={"committed": False, "rolled_back": True, "generation": None, "merkle_root": None, "error": "unlink fail"},
            ):
                rc, out = _run_cli(["pack", "unlink", "pack-one"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("unlink fail", out)
            rc, out = _run_cli(["pack", "unlink", "pack-one"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Unlinked pack pack-one", out)

            # unknown pack_action -> 1
            buf = io.StringIO()
            rc_unk = core_cmd.cmd_pack(
                types.SimpleNamespace(pack_action="bogus", json=False),
                cfg,
                reg,
                buf,
            )
            self.assertEqual(rc_unk, 1)

    def test_plugin_all_actions_human_json_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            local_plugin = _create_rich_synthetic_pack(
                root / "external-src",
                "ext-demo-pack",
                module_name="ext_demo_mod",
                include_cli_hooks=False,
                include_mcp_hooks=False,
            )
            reg = PackRegistry.discover(cfg)

            # list, catalog (with & without --tier), search (human + json)
            for argv in (
                ["plugin", "list"],
                ["plugin", "list", "--json"],
                ["plugin", "catalog"],
                ["plugin", "catalog", "--tier", "battery"],
                ["plugin", "catalog", "--json"],
                ["plugin", "search", "battery"],
                ["plugin", "search", "battery", "--tier", "battery", "--json"],
            ):
                rc, out = _run_cli(argv, config=cfg, registry=reg)
                self.assertEqual(rc, 0, f"{argv} failed: {out}")

            # install dry-run & real apply (human + json)
            rc, out = _run_cli(
                ["plugin", "install", str(local_plugin), "--dry-run"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertIn("OK", out)

            rc, out = _run_cli(
                ["plugin", "install", str(local_plugin), "--apply", "--json"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            # install missing path -> error (human)
            rc, out = _run_cli(
                ["plugin", "install", str(root / "no-such-plugin")],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 1)
            self.assertIn("FAILED", out)

            # deactivate, activate, update, uninstall (human + json + error)
            rc, out = _run_cli(["plugin", "deactivate", "ext-demo-pack"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("OK", out)

            rc, out = _run_cli(["plugin", "deactivate", "missing-plug"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("FAILED", out)

            rc, out = _run_cli(["plugin", "activate", "ext-demo-pack", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            rc, out = _run_cli(["plugin", "activate", "missing-plug"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("FAILED", out)

            rc, out = _run_cli(["plugin", "update", "ext-demo-pack", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["plugin", "update", "--all", "--dry-run", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            rc, out = _run_cli(
                ["plugin", "uninstall", "ext-demo-pack", "--purge-state"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertIn("OK", out)

            rc, out = _run_cli(["plugin", "uninstall", "missing-plug"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("FAILED", out)

            # unknown plugin_action -> 1
            buf = io.StringIO()
            rc_unk = core_cmd.cmd_plugin(
                types.SimpleNamespace(plugin_action="bogus", json=False),
                cfg,
                reg,
                buf,
            )
            self.assertEqual(rc_unk, 1)

    def test_battery_paths_rebrand_all_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            reg = PackRegistry.discover(cfg)

            # battery list (human + json)
            rc, out = _run_cli(["battery", "list"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Starter Batteries", out)
            rc, out = _run_cli(["battery", "list", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # battery invalid id
            rc, out = _run_cli(["battery", "enable", "not-a-battery"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Rejected battery id", out)

            # battery enable dry-run & real commit & already enabled
            rc, out = _run_cli(["battery", "enable", "battery-beta", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("[dry-run] battery enable", out)

            rc, out = _run_cli(["battery", "enable", "battery-beta"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("enabled", out)

            # battery disable dry-run & real commit
            rc, out = _run_cli(["battery", "disable", "battery-beta", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["battery", "disable", "battery-beta", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["mutated"])

            # battery failed commit
            with mock.patch.object(
                core_cmd,
                "_commit_config_file_transaction",
                return_value={"committed": False, "rolled_back": True, "generation": None, "merkle_root": None, "error": "schema fail"},
            ):
                rc, out = _run_cli(["battery", "enable", "battery-beta"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("rejected", out)

            # paths show (human + json)
            rc, out = _run_cli(["paths", "show"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("vaults_dir:", out)
            rc, out = _run_cli(["paths", "show", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # paths relocate valid dry-run (human + json), invalid key, DrvFS blocked, ImportError
            new_vaults = root / "moved-vaults"
            rc, out = _run_cli(
                ["paths", "relocate", "vaults_dir", str(new_vaults), "--dry-run"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertIn("Relocate vaults_dir", out)

            rc, out = _run_cli(
                ["paths", "relocate", "invalid_path_key", str(new_vaults), "--dry-run"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 1)
            self.assertIn("Path relocation failed", out)

            from dataclasses import replace as _dc_replace

            from tqr.installer.preflight import detect_platform as _real_detect_platform

            with mock.patch(
                "tqr.lifecycle.relocate_rebrand.detect_platform",
                return_value=_dc_replace(_real_detect_platform(), os_name="wsl2"),
            ):
                rc, out = _run_cli(
                    ["paths", "relocate", "state_dir", "/mnt/c/forbidden-drvfs", "--dry-run", "--json"],
                    config=cfg,
                    registry=reg,
                )
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out)["ok"])

            with mock.patch("builtins.__import__", side_effect=_block_import_side_effect(("tqr.lifecycle",))):
                rc, out = _run_cli(
                    ["paths", "relocate", "vaults_dir", str(new_vaults), "--dry-run", "--json"],
                    config=cfg,
                    registry=reg,
                )
                self.assertEqual(rc, 1)
                self.assertIn("unavailable", out)

            buf = io.StringIO()
            self.assertEqual(
                core_cmd.cmd_paths(types.SimpleNamespace(paths_action="bogus", json=False), cfg, reg, buf),
                1,
            )

            # rebrand invalid slug, valid dry-run, ImportError, generic Exception
            rc, out = _run_cli(["rebrand", "--to", "BAD SLUG!"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)

            rc, out = _run_cli(
                ["rebrand", "--to", "synth-os", "--display-name", "SynthOS", "--dry-run"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertIn("Rebrand tqr -> synth-os", out)

            with mock.patch("builtins.__import__", side_effect=_block_import_side_effect(("tqr.lifecycle",))):
                rc, out = _run_cli(["rebrand", "--to", "synth-os", "--dry-run", "--json"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("unavailable", out)

            with mock.patch("tqr.lifecycle.rebrand", side_effect=RuntimeError("rebrand boom")):
                rc, out = _run_cli(["rebrand", "--to", "synth-os", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("Rebrand failed: rebrand boom", out)

    def test_os_all_actions_human_json_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)

            # status (human + json)
            rc, out = _run_cli(["os", "status"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("OS Status", out)
            rc, out = _run_cli(["os", "status", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # switch-profile dry-run, real, error
            rc, out = _run_cli(["os", "switch-profile", "minimal", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Switched profile to minimal", out)
            rc, out = _run_cli(["os", "switch-profile", "unknown-profile"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Profile switch failed", out)

            # backup dry-run, real, error
            rc, out = _run_cli(["os", "backup", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["os", "backup", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            with mock.patch("tqr.lifecycle.create_backup_snapshot", side_effect=RuntimeError("bkp err")):
                rc, out = _run_cli(["os", "backup"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("os backup failed", out)

            # rollback dry-run when no prior generation exists -> returns 0 with preview note
            rc, out = _run_cli(["os", "rollback", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("[dry-run] os rollback preview", out)

            # rollback real when no prior generation -> returns 1
            rc, out = _run_cli(["os", "rollback"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("os rollback failed", out)

            # install / migrate / update dry-run AND real commits creating 2 generations
            for act in ("install", "migrate", "update"):
                rc, out = _run_cli(["os", act, "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                self.assertIn(f"[dry-run] os {act}", out)

            rc1, out1 = _run_cli(["os", "install"], config=cfg, registry=reg)
            self.assertEqual(rc1, 0)
            self.assertIn("os install completed", out1)
            rc2, out2 = _run_cli(["os", "update", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out2)["ok"])

            # Now rollback succeeds (dry-run & real)
            rc_rb, out_rb = _run_cli(["os", "rollback", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc_rb, 0)
            self.assertIn("os rollback", out_rb)
            rc_rb2, _out_rb2 = _run_cli(["os", "rollback"], config=cfg, registry=reg)
            self.assertEqual(rc_rb2, 0)

            # TransactionEngine error branch
            with mock.patch("tqr.lifecycle.TransactionEngine", side_effect=RuntimeError("tx engine boom")):
                rc_err, out_err = _run_cli(["os", "migrate"], config=cfg, registry=reg)
                self.assertEqual(rc_err, 1)
                self.assertIn("os migrate failed", out_err)

    def test_adapt_gate0_publish_audit_ofs_mcp_hook_serve(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root, with_factory_yaml=True)
            _create_rich_synthetic_pack(cfg.packs_dir / "public", "synth-adapt", module_name="synth_adapt_mod")
            reg = PackRegistry.discover(cfg)

            # adapt dry-run, real, and exception branch
            rc, out = _run_cli(["adapt", "--host", "antigravity", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Host Adapter Plan", out)
            rc, out = _run_cli(["adapt", "--host", "antigravity", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])
            with mock.patch("tqr.installer.planner.adapt_workspace", side_effect=RuntimeError("adapt err")):
                rc, out = _run_cli(["adapt", "--dry-run"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("Host adapter update failed", out)

            # gate0: --text pass, --text fail (dynamic pack rule), file target, bad UTF-8 file, dir target
            rc, out = _run_cli(["gate0", "--text", "clean ascii text"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Gate-0 PASS", out)

            rc, out = _run_cli(["gate0", "--text", "FORBIDDEN_SYNTH_TOKEN"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Gate-0 FAIL", out)

            scan_dir = root / "scan_tree"
            (scan_dir / ".git").mkdir(parents=True, exist_ok=True)
            (scan_dir / ".git" / "ignored.py").write_text("FORBIDDEN_SYNTH_TOKEN\n", encoding="utf-8")
            (scan_dir / "good.py").write_text("x = 1\n", encoding="utf-8")
            (scan_dir / "bad_utf8.md").write_bytes(b"\xff\xfe\xfd")
            rc, out = _run_cli(["gate0", str(scan_dir), "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["passed"])

            bad_file = scan_dir / "violating.py"
            bad_file.write_text("TOKEN = 'FORBIDDEN_SYNTH_TOKEN'\n", encoding="utf-8")
            rc, out = _run_cli(["gate0", str(bad_file)], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("SYNTH_FORBIDDEN_MARKER", out)

            # core.cmd_publish_audit directly (all branches: pass, fail with findings, allowlist bool, ImportError, Exception)
            clean_repo = root / "clean_repo"
            clean_repo.mkdir()
            (clean_repo / "README.md").write_text("# Clean\n", encoding="utf-8")

            buf = io.StringIO()
            rc_pa = core_cmd.cmd_publish_audit(
                types.SimpleNamespace(target=str(clean_repo), strict=False, require_allowlist=None, json=False),
                cfg,
                reg,
                buf,
            )
            self.assertIn(rc_pa, (0, 1))
            self.assertIn("Publish Audit", buf.getvalue())

            buf2 = io.StringIO()
            with mock.patch(
                "tqr.lifecycle.run_publish_audit",
                return_value={"passed": False, "findings": ["leak_a", "leak_b"]},
            ):
                rc_pa_fail = core_cmd.cmd_publish_audit(
                    types.SimpleNamespace(target=str(clean_repo), strict=True, require_allowlist=False, json=False),
                    cfg,
                    reg,
                    buf2,
                )
                self.assertEqual(rc_pa_fail, 1)
                self.assertIn("leak_a", buf2.getvalue())

            buf3 = io.StringIO()
            with mock.patch("builtins.__import__", side_effect=_block_import_side_effect(("tqr.lifecycle",))):
                rc_pa_imp = core_cmd.cmd_publish_audit(
                    types.SimpleNamespace(target=str(clean_repo), strict=False, require_allowlist=None, json=True),
                    cfg,
                    reg,
                    buf3,
                )
                self.assertEqual(rc_pa_imp, 1)
                self.assertIn("unavailable", buf3.getvalue())

            buf4 = io.StringIO()
            with mock.patch("tqr.lifecycle.run_publish_audit", side_effect=RuntimeError("audit boom")):
                rc_pa_exc = core_cmd.cmd_publish_audit(
                    types.SimpleNamespace(target=str(clean_repo), strict=False, require_allowlist=None, json=True),
                    cfg,
                    reg,
                    buf4,
                )
                self.assertEqual(rc_pa_exc, 1)
                self.assertIn("audit boom", buf4.getvalue())

            # ofs-validate valid & missing
            rc, out = _run_cli(["ofs-validate", str(cfg.core_dir / "factory.yaml")], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("OFS Validate", out)
            rc, out = _run_cli(["ofs-validate", str(root / "missing-factory.yaml"), "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out)["valid"])

            # mcp & hook delegation (direct cmd_mcp/cmd_hook + CLI dispatch)
            with mock.patch("tqr.mcp.server.main", return_value=0) as mock_mcp_cli:
                rc, _ = _run_cli(["mcp"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                mock_mcp_cli.assert_called_once()

            buf_mcp = io.StringIO()
            self.assertEqual(
                core_cmd.cmd_mcp(types.SimpleNamespace(mcp_args=["--list-tools"]), cfg, reg, buf_mcp),
                0,
            )
            self.assertIn("harness_status", buf_mcp.getvalue())

            with mock.patch("tqr.hooks.runner.main", return_value=0) as mock_hook_main:
                rc, _ = _run_cli(["hook"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                mock_hook_main.assert_called_once()
                buf_hook = io.StringIO()
                self.assertEqual(
                    core_cmd.cmd_hook(
                        types.SimpleNamespace(hook_args=["--event", "PreToolUse"]),
                        cfg,
                        reg,
                        buf_hook,
                    ),
                    0,
                )

            # serve: non-loopback blocked, dry-run, allow-non-loopback dry-run, and mocked uvicorn run
            rc, out = _run_cli(["serve", "--host", "0.0.0.0", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Refusing non-loopback", out)

            rc, out = _run_cli(["serve", "--dry-run"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["dry_run"])

            rc, out = _run_cli(
                ["serve", "--host", "0.0.0.0", "--allow-non-loopback", "--dry-run"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)

            import tqr.server as server_pkg

            fake_uvicorn = types.SimpleNamespace(run=mock.Mock())
            fake_create_app = mock.Mock(return_value="fake_app")
            fake_app_mod = types.SimpleNamespace(create_app=fake_create_app)
            with (
                mock.patch.dict(sys.modules, {"uvicorn": fake_uvicorn, "tqr.server.app": fake_app_mod}),
                mock.patch.object(server_pkg, "app", fake_app_mod, create=True),
            ):
                rc, _ = _run_cli(["serve", "--port", "8099"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                fake_create_app.assert_called_once()
                fake_uvicorn.run.assert_called_once_with(
                    "fake_app",
                    host=cfg.server_host,
                    port=8099,
                    log_level="info",
                )


class TestCliExtendedCommands(unittest.TestCase):
    """Coverage and edge-case tests for src/tqr/cli/commands_extended.py (all 53+ commands)."""

    def test_extended_helpers_and_publish_audit_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            reg = PackRegistry.discover(cfg)

            rec = _DummyRecord(name="ext", tags={"x"}, path=root)
            ser = ext_cmd._to_jsonable(rec)
            self.assertEqual(ser["name"], "ext")
            self.assertEqual(ser["tags"], ["x"])

            # _read_text_arg: --file, --text, input_text, default
            txt_file = root / "sample.txt"
            txt_file.write_text("from file content", encoding="utf-8")
            self.assertEqual(
                ext_cmd._read_text_arg(types.SimpleNamespace(file=str(txt_file)), default="d"),
                "from file content",
            )
            self.assertEqual(
                ext_cmd._read_text_arg(types.SimpleNamespace(text="from text"), default="d"),
                "from text",
            )
            self.assertEqual(
                ext_cmd._read_text_arg(types.SimpleNamespace(input_text="from input"), default="d"),
                "from input",
            )
            self.assertEqual(ext_cmd._read_text_arg(types.SimpleNamespace(), default="d"), "d")

            # publish-audit compat pass (human + json) & exception branch
            repo = root / "pub_repo"
            repo.mkdir()
            (repo / "README.md").write_text("# Clean\n", encoding="utf-8")
            with mock.patch("tqr.lifecycle.run_publish_audit", return_value={"passed": True}):
                rc, out = _run_cli(["publish-audit", str(repo)], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                self.assertIn("PASS", out)
            with mock.patch("tqr.lifecycle.run_publish_audit", side_effect=RuntimeError("compat err")):
                rc, out = _run_cli(["publish-audit", str(repo), "--json"], config=cfg, registry=reg)
                self.assertEqual(rc, 1)
                self.assertIn("compat err", out)

    def test_palace_vault_and_search_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            _create_rich_synthetic_pack(
                cfg.packs_dir / "public",
                "synth-pv",
                module_name="synth_pv_mod",
                include_cli_hooks=False,
                include_mcp_hooks=False,
            )
            _create_fts5_sqlite(cfg.indexes_dir / "alpha_corpus.db")
            _create_fts5_sqlite(cfg.indexes_dir / "commands_fts.db")
            reg = PackRegistry.discover(cfg)

            # palace: all actions in human and json
            for argv in (
                ["palace", "status"],
                ["palace", "wake", "--json"],
                ["palace", "wings"],
                ["palace", "wings", "--json"],
                ["palace", "tunnels"],
                ["palace", "tunnels", "--json"],
                ["palace", "anchors"],
                ["palace", "anchors", "--json"],
                ["palace", "traverse", "--seed", "wing-alpha"],
                ["palace", "traverse", "--seed", "wing-alpha", "--json"],
                ["palace", "fsrs", "--rating", "3", "--stability", "2.0", "--difficulty", "5.0"],
                ["palace", "fsrs", "--rating", "4", "--json"],
                ["palace", "search", "alpha", "--seed", "wing-alpha", "--limit", "5"],
                ["palace", "search", "alpha", "--json"],
            ):
                rc, out = _run_cli(argv, config=cfg, registry=reg)
                self.assertEqual(rc, 0, f"{argv} failed: {out}")

            # vault: status, list, mount (--dry-run & materialize), search (with & without --index)
            for argv in (
                ["vault", "status"],
                ["vault", "list", "--json"],
                ["vault", "mount", "--dry-run"],
                ["vault", "mount", "--json"],
                ["vault", "search", "deterministic"],
                ["vault", "search", "deterministic", "--index", "alpha_corpus", "--json"],
            ):
                rc, out = _run_cli(argv, config=cfg, registry=reg)
                self.assertEqual(rc, 0, f"{argv} failed: {out}")

            # search: doctor, empty query, index mode (with/without --index), files mode, all mode
            rc, out = _run_cli(["search", "doctor"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Search doctor: ok", out)

            rc, out = _run_cli(["search", ""], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            rc, out = _run_cli(
                ["search", "deterministic", "--mode", "index", "--index", "alpha_corpus", "--json"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total_hits"], 1)

            rc, _ = _run_cli(["search", "deterministic", "--mode", "index"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            sdir = root / "file_search_tree"
            (sdir / ".git").mkdir(parents=True)
            (sdir / ".git" / "00_skip.py").write_text("needle_token\n", encoding="utf-8")
            (sdir / "01_ignore.bin").write_bytes(b"needle_token")
            (sdir / "02_bad_utf8.txt").write_bytes(b"\xff\xfe\xfd")
            (sdir / "a_match.py").write_text("needle_token line1\nneedle_token line2\n", encoding="utf-8")
            (sdir / "b_match.md").write_text("needle_token line3\n", encoding="utf-8")

            # Limit=2 triggers mid-file and outer loop breaks
            rc, out = _run_cli(
                ["search", "needle_token", "--mode", "files", "--path", str(sdir), "--limit", "2", "--json"],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out)["file_hits"]), 2)

            # Single file target & --mode all
            rc, out = _run_cli(
                ["search", "needle_token", "--mode", "all", "--path", str(sdir / "a_match.py")],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(ext_cmd._bounded_file_search(root / "nonexistent", "x"), [])

    def test_agent_roster_teams_concurrency_skills_and_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            _create_rich_synthetic_pack(
                cfg.packs_dir / "public",
                "pack-a",
                module_name="pack_a_mod",
                extra_skill_slug="shared-skill",
                include_cli_hooks=False,
                include_mcp_hooks=False,
            )
            _create_rich_synthetic_pack(
                cfg.packs_dir / "public",
                "pack-b",
                module_name="pack_b_mod",
                extra_skill_slug="shared-skill",
                include_cli_hooks=False,
                include_mcp_hooks=False,
            )
            # Add projected skills: one duplicate slug (skipped) + one unique projected skill
            (cfg.skills_dir / "shared-skill").mkdir(parents=True, exist_ok=True)
            (cfg.skills_dir / "shared-skill" / "SKILL.md").write_text(
                "---\nname: shared-skill\ndescription: dup\n---\nbody\n",
                encoding="utf-8",
            )
            (cfg.skills_dir / "proj-only").mkdir(parents=True, exist_ok=True)
            (cfg.skills_dir / "proj-only" / "SKILL.md").write_text(
                "---\nname: proj-only\ndescription: Projected unique.\n---\nprojected body\n",
                encoding="utf-8",
            )
            reg = PackRegistry.discover(cfg)

            # agent list, found, not found
            rc, out = _run_cli(["agent"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("Agents registered", out)
            rc, out = _run_cli(["agent", "synth-auditor", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["found"])
            rc, out = _run_cli(["agent", "no-such-agent"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)

            # roster normal & force-fallback
            rc, out = _run_cli(["roster"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["roster", "--force-fallback", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # team / teams / fleet / convoy
            for cmd_name, action in (
                ("team", "status"),
                ("teams", "list"),
                ("fleet", "audit-agents"),
                ("convoy", "teammate"),
            ):
                rc, out = _run_cli([cmd_name, action], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                rc, out = _run_cli([cmd_name, action, "--json"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)

            # concurrency default, valid JSON, conflicting JSON, non-list JSON
            rc, out = _run_cli(["concurrency"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            conflict_tasks = json.dumps(
                [
                    {"task_id": "t1", "write_set": ["shared.py"]},
                    {"task_id": "t2", "write_set": ["shared.py"]},
                ]
            )
            rc, out = _run_cli(["concurrency", "--tasks-json", conflict_tasks, "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out)["bernstein_disjoint"])
            rc, _ = _run_cli(["concurrency", "--tasks-json", "{}"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # skill list, search (metadata & body-only), show (found & missing), info, audit
            rc, out = _run_cli(["skill", "list", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total"], 4)

            rc, out = _run_cli(["skill", "search", "quartz_blueprint_token", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total"], 1)

            rc, out = _run_cli(["skill", "show", "proj-only"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("projected body", out)

            rc, out = _run_cli(["skill", "info", "nonexistent-skill"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertIn("Skill not found", out)

            rc, out = _run_cli(["skill", "audit"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # Oversized skill triggers skill audit failure
            (cfg.skills_dir / "huge-skill").mkdir(parents=True, exist_ok=True)
            (cfg.skills_dir / "huge-skill" / "SKILL.md").write_text(
                "---\nname: huge-skill\n---\n" + ("A" * 26000),
                encoding="utf-8",
            )
            rc, out = _run_cli(["skill", "audit", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)
            self.assertGreaterEqual(json.loads(out)["oversized_count"], 1)

            # skill search OSError during body read & collect_all_skills_catalog edge branches
            (cfg.skills_dir / "dir-as-skill" / "SKILL.md").mkdir(parents=True, exist_ok=True)
            with mock.patch.object(
                reg,
                "list_packs",
                return_value=[types.SimpleNamespace(name="no-path-pack", path=None, tier="public")],
            ):
                ext_cmd.collect_all_skills_catalog(cfg, reg)

            real_read_text = Path.read_text
            with mock.patch.object(Path, "read_text", side_effect=OSError("denied")):
                self.assertEqual(ext_cmd.collect_all_skills_catalog(cfg, reg), [])

            def _fail_body_only(self_path: Path, *args: Any, **kwargs: Any) -> str:
                if self_path.name == "SKILL.md":
                    raise OSError("read err")
                return real_read_text(self_path, *args, **kwargs)

            with (
                mock.patch.object(
                    ext_cmd,
                    "collect_all_skills_catalog",
                    return_value=[{"slug": "s1", "pack": "p1", "description": "d1", "path": str(cfg.skills_dir / "proj-only" / "SKILL.md"), "relpath": "proj-only/SKILL.md", "bytes": 10, "tier": "projected"}],
                ),
                mock.patch.object(Path, "read_text", _fail_body_only),
            ):
                rc, out = _run_cli(["skill", "search", "nomatch", "--json"], config=cfg, registry=reg)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)["total"], 0)

            # skill-chain & workflow
            rc, out = _run_cli(["skill-chain"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["skill-chain", "audit", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total"], 1)

            rc, out = _run_cli(["workflow", "list"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["workflow", "status", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

    def test_triad_security_cortex_bridge_compact_fsm_and_all_remaining_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            _create_rich_synthetic_pack(
                cfg.packs_dir / "public",
                "synth-ext",
                module_name="synth_ext_mod",
                include_cli_hooks=False,
                include_mcp_hooks=False,
            )
            _create_fts5_sqlite(cfg.indexes_dir / "commands_fts.db")
            reg = PackRegistry.discover(cfg)

            # quipu: attest, record, verify pass & wrong digest fail
            rc, out = _run_cli(["quipu", "attest", "--subject", "s", "--text", "hello"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["quipu", "record", "--subject", "s", "--text", "hello", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["quipu", "verify", "--subject", "s", "--text", "hello"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(
                ["quipu", "verify", "--subject", "s", "--text", "hello", "--digest", "0" * 64],
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc, 1)

            # qloom: default, custom valid, custom conflict
            rc, _ = _run_cli(["qloom", "verify"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            bad_ql = json.dumps([{"task_id": "a", "depends_on": ["b"]}, {"task_id": "b", "depends_on": ["a"]}])
            rc, _ = _run_cli(["qloom", "verify", "--tasks-json", bad_ql, "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)

            # triad
            rc, out = _run_cli(["triad", "--text", "ok"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("PASS", out)

            # security-gate & secgate
            rc, _ = _run_cli(["security-gate"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, _ = _run_cli(["secgate", "--text", "clean text", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, _ = _run_cli(["security-gate", "--text", "FORBIDDEN_SYNTH_TOKEN"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)

            # cortex status & recall
            rc, _ = _run_cli(["cortex", "status"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["cortex", "recall", "alpha", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertIn("recall", json.loads(out))

            # bridge, exec-compact, pause-effect
            rc, _ = _run_cli(["bridge", "--force-fallback"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            rc, out = _run_cli(["exec-compact", "--text", "A" * 1000, "--max-chars", "128"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            self.assertLessEqual(len(out.strip()), 128)
            rc, _ = _run_cli(["pause-effect", "--text", "First sentence. Second sentence.", "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)

            # fsm default, valid spec-json, unreachable fail
            rc, _ = _run_cli(["fsm"], config=cfg, registry=reg)
            self.assertEqual(rc, 0)
            bad_fsm = json.dumps({"states": ["a", "b"], "transitions": [], "initial_state": "a"})
            rc, _ = _run_cli(["fsm", "--spec-json", bad_fsm, "--json"], config=cfg, registry=reg)
            self.assertEqual(rc, 1)

            # harness, enterprise, dashboard, bench, audit, maintain, test
            for argv in (
                ["harness", "status"],
                ["harness", "status", "--json"],
                ["enterprise", "status"],
                ["enterprise", "issues"],
                ["enterprise", "ledger", "--json"],
                ["dashboard", "status"],
                ["dashboard", "status", "--json"],
                ["bench"],
                ["bench", "--json"],
                ["audit"],
                ["audit", "--json"],
                ["maintain"],
                ["maintain", "--json"],
                ["test"],
                ["test", "--json"],
            ):
                rc, out = _run_cli(argv, config=cfg, registry=reg)
                self.assertEqual(rc, 0, f"{argv} failed: {out}")

            # container status & profiles, compute status & route, quota/wsl/colab/drive
            with mock.patch("tqr.bridges.compute.probe_local_gpu", return_value={"available": False, "name": "none", "vram_total_gb": 0.0, "vram_free_gb": 0.0, "vram_guard_gb": 2.0, "oom_cpu_first_guard": True, "dxg_present": False, "ollama_sidecar": {"reachable": False, "host": "http://127.0.0.1:11434", "models": [], "warm_models": []}}):
                for argv in (
                    ["container", "status"],
                    ["container", "profiles"],
                    ["container", "profiles", "--json"],
                    ["compute", "status"],
                    ["compute", "route", "--workload", "general", "--vram-gb", "0.5"],
                    ["compute", "route", "--workload", "train", "--vram-gb", "8.0", "--privacy", "private", "--json"],
                    ["quota", "status"],
                    ["wsl", "status"],
                    ["colab", "status", "--json"],
                    ["drive", "status"],
                ):
                    rc, out = _run_cli(argv, config=cfg, registry=reg)
                    self.assertEqual(rc, 0, f"{argv} failed: {out}")

            # catalog, resources, mcp-resources, lexicon, ai-lexicon, it-lexicon, commands, advise, domain, info, status, version
            for argv in (
                ["catalog"],
                ["catalog", "--json"],
                ["resources"],
                ["mcp-resources", "--json"],
                ["lexicon"],
                ["lexicon", "rag"],
                ["ai-lexicon", "eval", "--json"],
                ["it-lexicon", "tls"],
                ["it-lexicon"],
                ["commands"],
                ["commands", "status"],
                ["advise", "deterministic", "--json"],
                ["domain"],
                ["domain", "--json"],
                ["info"],
                ["status", "--json"],
                ["version"],
                ["version", "--json"],
            ):
                rc, out = _run_cli(argv, config=cfg, registry=reg)
                self.assertEqual(rc, 0, f"{argv} failed: {out}")

            # os shortcuts & server alias
            for argv in (
                ["init", "--dry-run"],
                ["migrate", "--dry-run", "--json"],
                ["rollback", "--dry-run"],
                ["switch-profile", "--dry-run"],
                ["switch-profile", "minimal", "--dry-run", "--json"],
                ["server", "--dry-run"],
            ):
                rc, out = _run_cli(argv, config=cfg, registry=reg)
                self.assertEqual(rc, 0, f"{argv} failed: {out}")


class TestMcpServerComplete(unittest.TestCase):
    """Coverage and edge-case tests for src/tqr/mcp/server.py and src/tqr/mcp/__init__.py."""

    def test_mcp_package_getattr_helpers_and_profiles(self) -> None:
        self.assertIn("harness_status", mcp_pkg.CORE_TOOL_NAMES)
        self.assertTrue(callable(mcp_pkg.create_mcp_server))
        with self.assertRaises(AttributeError):
            _ = mcp_pkg.nonexistent_mcp_symbol

        # McpTool compact descriptor truncation (>120 chars)
        long_tool = McpTool(
            name="long_desc_tool",
            description="X" * 160,
            input_schema={"type": "object", "properties": {}},
            handler=lambda _a: {},
        )
        compact_desc = long_tool.to_descriptor(compact=True)["description"]
        self.assertTrue(compact_desc.endswith("..."))
        self.assertLessEqual(len(compact_desc), 120)

        # _serialize_value with dataclass, set, Path
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rec = _DummyRecord(name="mcp", tags={"z"}, path=root)
            ser = mcp_mod._serialize_value(rec)
            self.assertEqual(ser["tags"], ["z"])

            # _current_generation OSError & _list_generations_snapshot with tmp- and corrupt manifest
            state_dir = root / "state"
            (state_dir / "generations" / "tmp-partial").mkdir(parents=True)
            g1 = state_dir / "generations" / "gen-0001"
            g1.mkdir(parents=True)
            (g1 / "manifest.json").write_text(
                json.dumps({"created_at": "2026-01-01T00:00:00Z", "merkle_root": "abc", "profile": "default"}),
                encoding="utf-8",
            )
            g2 = state_dir / "generations" / "gen-0002"
            g2.mkdir(parents=True)
            (g2 / "manifest.json").write_text("{corrupt json", encoding="utf-8")
            (state_dir / "current").symlink_to(g1)

            snap = mcp_mod._list_generations_snapshot(state_dir)
            self.assertEqual(snap["total"], 2)
            self.assertEqual(snap["current"], "gen-0001")
            g2_item = next(i for i in snap["generations"] if i["id"] == "gen-0002")
            self.assertTrue(g2_item["manifest"]["unreadable"])

            with mock.patch.object(Path, "resolve", side_effect=OSError("bad link")):
                self.assertIsNone(mcp_mod._current_generation(state_dir))

            # Invalid MCP profile raises ValueError
            _, cfg = _create_isolated_workspace(root)
            reg = PackRegistry.discover(cfg)
            with self.assertRaises(ValueError):
                create_mcp_server(config=cfg, registry=reg, profile="unsupported")

    def test_verify_skills_lock_all_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / "data"
            skills_dir = data_dir / "skills"
            skills_dir.mkdir(parents=True)

            # 1. Not projected
            r0 = verify_skills_lock(data_dir)
            self.assertFalse(r0["present"])
            self.assertTrue(r0["ok"])

            # 2. Malformed JSON
            lock_path = data_dir / "skills-lock.json"
            lock_path.write_text("{not-json", encoding="utf-8")
            r1 = verify_skills_lock(data_dir)
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["status"], "invalid")

            # 3. Valid JSON without 'skills' dict
            lock_path.write_text(json.dumps({"version": 1}), encoding="utf-8")
            r2 = verify_skills_lock(data_dir)
            self.assertFalse(r2["ok"])

            # 4. Mixed cases: valid dict, valid string, absolute target, '..', bad entry type, bad digest, missing, tampered, unreadable
            ok_file = skills_dir / "ok_skill" / "SKILL.md"
            ok_file.parent.mkdir(parents=True)
            ok_bytes = b"# OK Skill\n"
            ok_file.write_bytes(ok_bytes)
            ok_sha = hashlib.sha256(ok_bytes).hexdigest()

            str_file = skills_dir / "str_skill" / "SKILL.md"
            str_file.parent.mkdir(parents=True)
            str_bytes = b"# Str Skill\n"
            str_file.write_bytes(str_bytes)
            str_sha = hashlib.sha256(str_bytes).hexdigest()

            abs_file = data_dir / "abs_skill.md"
            abs_file.write_bytes(ok_bytes)

            outside_file = Path(td) / "outside_secret.md"
            outside_file.write_bytes(b"secret outside allowed roots")

            tampered_file = skills_dir / "tampered" / "SKILL.md"
            tampered_file.parent.mkdir(parents=True)
            tampered_file.write_bytes(b"modified content")

            unreadable_file = skills_dir / "unreadable" / "SKILL.md"
            unreadable_file.parent.mkdir(parents=True)
            unreadable_file.write_bytes(b"secret")

            lock_path.write_text(
                json.dumps(
                    {
                        "skills": {
                            "ok_skill/SKILL.md": {"sha256": ok_sha, "target": "skills/ok_skill/SKILL.md"},
                            "str_skill/SKILL.md": str_sha,
                            "abs_skill": {"sha256": ok_sha, "target": str(abs_file)},
                            "outside_escape": {"sha256": ok_sha, "target": str(outside_file)},
                            "../escape/SKILL.md": ok_sha,
                            "bad_type/SKILL.md": 12345,
                            "bad_digest/SKILL.md": {"sha256": "short"},
                            "missing/SKILL.md": {"sha256": ok_sha},
                            "tampered/SKILL.md": {"sha256": ok_sha},
                            "unreadable/SKILL.md": {"sha256": ok_sha},
                        }
                    }
                ),
                encoding="utf-8",
            )

            real_read_bytes = Path.read_bytes

            def _read_bytes_hook(self_p: Path) -> bytes:
                if self_p == outside_file:
                    raise AssertionError("Out-of-boundary target must not be read!")
                if self_p == unreadable_file:
                    raise OSError("cannot read")
                return real_read_bytes(self_p)

            with mock.patch.object(Path, "read_bytes", _read_bytes_hook):
                r3 = verify_skills_lock(data_dir)
            self.assertFalse(r3["ok"])
            self.assertEqual(r3["verified_count"], 3)
            self.assertGreaterEqual(len(r3["missing"]), 2)
            self.assertGreaterEqual(len(r3["tampered"]), 5)
            outside_entries = [
                item for item in r3["tampered"] if item.get("skill") == "outside_escape"
            ]
            self.assertEqual(len(outside_entries), 1)
            self.assertEqual(outside_entries[0]["reason"], "outside_allowed_roots")
            self.assertNotIn("actual_sha256", outside_entries[0])

            # 5. Clean verified lockfile
            lock_path.write_text(
                json.dumps({"skills": {"ok_skill/SKILL.md": {"sha256": ok_sha}}}),
                encoding="utf-8",
            )
            r4 = verify_skills_lock(data_dir)
            self.assertTrue(r4["ok"])
            self.assertEqual(r4["status"], "verified")

    def test_quipu_and_qloom_payload_helpers(self) -> None:
        # QUIPU chain mode
        rec = quipu_mod.format_quipu_record({"k": "v"})
        r_chain = mcp_mod._verify_quipu_payload({"records": [rec]})
        self.assertEqual(r_chain["mode"], "chain")
        self.assertTrue(r_chain["valid"])

        # QUIPU attestation dict mode
        att = quipu_mod.attest_payload("sub", "hello").to_dict()
        r_att = mcp_mod._verify_quipu_payload({"payload": "hello", "attestation": att})
        self.assertEqual(r_att["mode"], "attestation")
        self.assertTrue(r_att["valid"])

        # QUIPU digest mode
        r_dig = mcp_mod._verify_quipu_payload({"payload": "hello", "digest": att["sha256"]})
        self.assertEqual(r_dig["mode"], "digest")
        self.assertTrue(r_dig["valid"])

        # QLOOM tasks list mode (with non-dict item skipped)
        r_ql1 = mcp_mod._verify_qloom_payload(
            {
                "tasks": [
                    "ignored-non-dict",
                    {"task_id": "t1", "write_set": ["a.py"]},
                    {"id": "t2", "depends_on": ["t1"], "write_set": ["b.py"]},
                ]
            }
        )
        self.assertTrue(r_ql1["valid"])

        # QLOOM nodes + edges + write_sets + read_sets mode
        r_ql2 = mcp_mod._verify_qloom_payload(
            {
                "nodes": ["n1", "n2"],
                "edges": [["n1", "n2"]],
                "write_sets": {"n1": ["a.py"], "n2": ["b.py"]},
                "read_sets": {"n2": ["a.py"]},
            }
        )
        self.assertTrue(r_ql2["valid"])
        self.assertEqual(r_ql2["topological_order"], ["n1", "n2"])

    def test_all_18_core_tools_all_13_resources_and_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root, with_factory_yaml=True)
            _create_rich_synthetic_pack(cfg.packs_dir / "public", "synth-mcp", module_name="synth_mcp_mod")
            _create_fts5_sqlite(cfg.indexes_dir / "alpha_corpus.db")
            (cfg.core_dir / "sample.py").write_text("rg_needle_marker = 123\n", encoding="utf-8")
            reg = PackRegistry.discover(cfg)

            # Profiles: minimal, triad, full + shortlist
            srv_min = create_mcp_server(config=cfg, registry=reg, profile="minimal")
            self.assertEqual(set(srv_min.tool_names()), set(mcp_mod.MINIMAL_PROFILE_CORE_TOOLS))

            srv_triad = create_mcp_server(config=cfg, registry=reg, profile="triad")
            self.assertIn("synth_triad_tool", srv_triad.tool_names())
            self.assertNotIn("synth_obj_tool", srv_triad.tool_names())

            srv_short = create_mcp_server(config=cfg, registry=reg, profile="full", shortlist=True)
            self.assertEqual(srv_short.tool_names(), list(mcp_mod.SHORTLIST_TOOL_NAMES))

            srv = create_mcp_server(config=cfg, registry=reg, profile="full")
            for core_name in CORE_TOOL_NAMES:
                self.assertIn(core_name, srv.tool_names())
            for core_uri in CORE_RESOURCE_URIS:
                self.assertIn(core_uri, srv.resource_uris())

            async def _call_tool(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
                resp = await srv.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments or {}},
                    }
                )
                assert isinstance(resp, dict)
                return resp

            async def _read_res(uri: str) -> dict[str, Any]:
                resp = await srv.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "resources/read",
                        "params": {"uri": uri},
                    }
                )
                assert isinstance(resp, dict)
                return resp

            async def _exercise_all() -> None:
                # Every single one of the 18 core tools
                tool_calls: list[tuple[str, dict[str, Any]]] = [
                    ("harness_status", {}),
                    ("harness_doctor", {}),
                    ("config_inspect", {}),
                    ("config_inspect", {"key": "server.port"}),
                    ("config_inspect", {"key": "missing.key"}),
                    ("packs_list", {}),
                    ("batteries_list", {}),
                    ("gate0_check", {"text": "FORBIDDEN_SYNTH_TOKEN"}),
                    ("quipu_verify", {"payload": "abc"}),
                    ("qloom_verify", {"nodes": ["a", "b"], "edges": [["a", "b"]]}),
                    ("compute_route", {"workload": "train", "estimated_vram_gb": 8.0, "cu_remaining": 0.0}),
                    ("skill_list", {}),
                    ("skill_search", {"query": "quartz_blueprint_token"}),
                    ("skill_search", {"query": "synth-skill"}),
                    ("skill_show", {"slug": "synth-skill"}),
                    ("skill_show", {"slug": "missing-skill-xyz"}),
                    ("gateway_codecs", {}),
                    ("vault_search", {"query": "deterministic"}),
                    ("vault_search", {"query": "deterministic", "index_id": "alpha_corpus"}),
                    ("palace_search", {"query": "deterministic"}),
                    ("palace_search", {"query": "deterministic", "corpora": ["alpha_corpus"]}),
                ]
                for tname, targs in tool_calls:
                    res = await _call_tool(tname, targs)
                    self.assertIn("result", res, f"Tool {tname} returned error: {res}")
                    self.assertFalse(res["result"]["isError"], f"Tool {tname} failed: {res}")

                # rg_search & rga_search: test both real TqrConfig error handling AND paths-equipped config
                for tname in ("rg_search", "rga_search"):
                    res_raw = await _call_tool(tname, {"query": "rg_needle_marker"})
                    self.assertIn("result", res_raw)

                paths_ns = types.SimpleNamespace(
                    umbrella_src_dir=cfg.umbrella_src_dir,
                    core_dir=cfg.core_dir,
                    packs_dir=cfg.packs_dir,
                    data_dir=cfg.data_dir,
                )
                cfg_with_paths = types.SimpleNamespace(**{k: getattr(cfg, k) for k in dir(cfg) if not k.startswith("__") and not callable(getattr(cfg, k))})
                cfg_with_paths.paths = paths_ns
                srv_search = create_mcp_server(config=cfg_with_paths, registry=reg, profile="full")  # type: ignore[arg-type]
                for tname, targs in (
                    ("rg_search", {"query": "rg_needle_marker"}),
                    ("rg_search", {"query": "rg_needle_marker", "root": str(cfg.core_dir)}),
                    ("rga_search", {"query": "rg_needle_marker"}),
                    ("rga_search", {"query": "rg_needle_marker", "root": str(cfg.core_dir)}),
                ):
                    r_srch = await srv_search.handle_jsonrpc(
                        {
                            "jsonrpc": "2.0",
                            "id": 99,
                            "method": "tools/call",
                            "params": {"name": tname, "arguments": targs},
                        }
                    )
                    assert isinstance(r_srch, dict)
                    self.assertFalse(r_srch["result"]["isError"], f"{tname} failed: {r_srch}")

                # plugin_manage across ALL actions & missing-arg errors
                pm_cases: list[dict[str, Any]] = [
                    {"action": "list"},
                    {"action": "catalog"},
                    {"action": "catalog", "tier": "battery"},
                    {"action": "search", "query": "battery", "tier": "battery"},
                    {"action": "install"},
                    {"action": "install", "source": str(cfg.packs_dir / "public" / "synth-mcp"), "dry_run": True},
                    {"action": "activate"},
                    {"action": "activate", "name": "synth-mcp", "dry_run": True},
                    {"action": "deactivate"},
                    {"action": "deactivate", "name": "synth-mcp", "dry_run": True},
                    {"action": "update", "all_plugins": True, "dry_run": True},
                    {"action": "uninstall"},
                    {"action": "uninstall", "name": "synth-mcp", "dry_run": True},
                    {"action": "bogus_action"},
                ]
                for pm_args in pm_cases:
                    res = await _call_tool("plugin_manage", pm_args)
                    self.assertIn("result", res)
                    self.assertFalse(res["result"]["isError"])

                # Pack tools: async, object, triad callable, and raising tool -> isError=True
                r_async = await _call_tool("synth_async_tool", {"msg": "hi"})
                self.assertTrue(r_async["result"]["structuredContent"]["async_ok"])

                r_obj = await _call_tool("synth_obj_tool", {"k": 1})
                self.assertEqual(r_obj["result"]["structuredContent"]["obj_echo"], {"k": 1})

                r_boom = await _call_tool("synth_boom_tool", {})
                self.assertTrue(r_boom["result"]["isError"])
                self.assertIn("intentional tool failure", r_boom["result"]["content"][0]["text"])

                # Every single one of the 13 core resources
                for uri in CORE_RESOURCE_URIS:
                    res = await _read_res(uri)
                    self.assertIn("result", res, f"Resource {uri} failed: {res}")
                    self.assertEqual(res["result"]["contents"][0]["uri"], uri)

                # Pack resources: async, dict-reader, plain-text static, meta-only, obj-reader (plain), obj-todict, obj-plain, error-res
                for uri in (
                    "synth://direct-async",
                    "synth://dict-reader",
                    "synth://dict-content",
                    "synth://dict-meta",
                    "synth://obj-reader",
                    "synth://obj-todict",
                    "synth://obj-plain",
                ):
                    res = await _read_res(uri)
                    self.assertIn("result", res, f"Pack resource {uri} failed: {res}")

                r_err = await _read_res("synth://error-res")
                self.assertEqual(r_err["error"]["code"], -32603)

            asyncio.run(_exercise_all())

            # Test ImportError fallback branches for palace/vaults/hooks resources & corrupt factory.yaml
            with mock.patch(
                "builtins.__import__",
                side_effect=_block_import_side_effect(
                    ("tqr.palace.graph", "tqr.vaults.service", "tqr.hooks.middleware")
                ),
            ):
                self.assertIn("wings", srv._res_palace_wings())
                self.assertEqual(srv._res_palace_tunnels()["tunnels"], [])
                self.assertIn("vaults", srv._res_vaults())
                self.assertEqual(srv._res_hooks()["max_chars"], 8000)

            (cfg.core_dir / "factory.yaml").write_text(":::invalid: [yaml\n", encoding="utf-8")
            with mock.patch("tqr.protocols.ofs.load_yaml_document", side_effect=ValueError("bad yaml")):
                self.assertIn("lines", srv._res_factory_lines())

            # skill_search OSError fallback inside MCP server & empty pack hook batches & non-dict identity
            with (
                mock.patch.object(
                    srv,
                    "_collect_skills",
                    return_value=[{"slug": "s1", "pack": "p1", "description": "d1", "path": str(cfg.core_dir / "missing.md"), "relpath": "s1/SKILL.md", "bytes": 10, "tier": "public"}],
                ),
                mock.patch.object(Path, "read_text", side_effect=OSError("no read")),
            ):
                self.assertEqual(srv._tool_skill_search({"query": "no-hit-token"})["total"], 0)
            with (
                mock.patch.object(reg.pm.hook, "register_mcp_tools", return_value=[None]),
                mock.patch.object(reg.pm.hook, "register_mcp_resources", return_value=[None]),
                mock.patch.object(reg.pm.hook, "register_skill_chains", return_value=[None]),
                mock.patch.object(reg.pm.hook, "register_gate0_rules", return_value=[None]),
            ):
                srv_empty_hooks = create_mcp_server(config=cfg, registry=reg)
                self.assertGreaterEqual(len(srv_empty_hooks.tool_names()), len(CORE_TOOL_NAMES))
                self.assertEqual(srv_empty_hooks._res_skill_chains()["total"], 0)
                self.assertTrue(srv_empty_hooks._tool_gate0_check({"text": "ok"})["passed"])
            with mock.patch.object(mcp_mod, "_serialize_value", return_value="non-dict-identity"):
                ident_res = srv._res_identity()
                self.assertEqual(ident_res["identity"], "non-dict-identity")

    def test_jsonrpc_edge_cases_stdio_and_cli_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)
            srv = create_mcp_server(config=cfg, registry=reg)

            async def _check_protocol() -> None:
                # Non-dict request -> -32600
                r = await srv.handle_jsonrpc("not-an-object")
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32600)

                # Empty batch -> -32600
                r = await srv.handle_jsonrpc([])
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32600)

                # Batch with non-dict item + valid ping
                r_batch = await srv.handle_jsonrpc(
                    [42, {"jsonrpc": "2.0", "id": 9, "method": "ping"}]
                )
                assert isinstance(r_batch, list)
                self.assertEqual(r_batch[0]["error"]["code"], -32600)
                self.assertEqual(r_batch[1]["result"], {})

                # Batch of only notifications -> None
                r_notif_batch = await srv.handle_jsonrpc(
                    [
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "method": "ping"},
                    ]
                )
                self.assertIsNone(r_notif_batch)

                # Bad jsonrpc version / non-dict params / unknown method
                r = await srv.handle_jsonrpc({"jsonrpc": "1.0", "id": 1, "method": "ping"})
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32600)

                r = await srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1]})
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32602)

                r = await srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "no/such/method"})
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32601)

                # notifications/initialized with id -> {}
                r = await srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "notifications/initialized"})
                assert isinstance(r, dict)
                self.assertEqual(r["result"], {})

                # initialize with and without protocolVersion, tools/list, resources/list
                r_init = await srv.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {"protocolVersion": "2025-01-01"}}
                )
                assert isinstance(r_init, dict)
                self.assertEqual(r_init["result"]["protocolVersion"], "2025-01-01")

                r_tl = await srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
                assert isinstance(r_tl, dict)
                self.assertGreater(len(r_tl["result"]["tools"]), 0)

                r_rl = await srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 6, "method": "resources/list"})
                assert isinstance(r_rl, dict)
                self.assertGreaterEqual(len(r_rl["result"]["resources"]), 13)

                # tools/call validation errors
                for params in (
                    {},
                    {"name": "unknown_tool_xyz"},
                    {"name": "harness_status", "arguments": "not-dict"},
                ):
                    r = await srv.handle_jsonrpc(
                        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params}
                    )
                    assert isinstance(r, dict)
                    self.assertEqual(r["error"]["code"], -32602)

                # resources/read validation errors (missing uri -> -32602, unknown uri -> -32002)
                r = await srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {}})
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32602)

                r = await srv.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": "tqr://unknown"}}
                )
                assert isinstance(r, dict)
                self.assertEqual(r["error"]["code"], -32002)

            asyncio.run(_check_protocol())

            # serve_stdio with blank lines, malformed JSON (-32700), notification, and valid ping
            in_stream = io.StringIO(
                "\n"
                "{malformed json\n"
                '{"jsonrpc": "2.0", "method": "notifications/initialized"}\n'
                '{"jsonrpc": "2.0", "id": 10, "method": "ping"}\n'
            )
            out_stream = io.StringIO()
            rc_stdio = serve_stdio(srv, stdin=in_stream, stdout=out_stream)
            self.assertEqual(rc_stdio, 0)
            lines = [json.loads(ln) for ln in out_stream.getvalue().strip().splitlines()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["error"]["code"], -32700)
            self.assertEqual(lines[1]["id"], 10)

            # mcp_main CLI flags: --profile, --shortlist, --list-tools, --list-resources, and stdio
            out1 = io.StringIO()
            self.assertEqual(
                mcp_main(["--profile", "triad", "--shortlist", "--list-tools"], stdout=out1, config=cfg, registry=reg),
                0,
            )
            d1 = json.loads(out1.getvalue())
            self.assertEqual(d1["profile"], "triad")
            self.assertTrue(d1["shortlist"])

            out2 = io.StringIO()
            self.assertEqual(
                mcp_main(["--list-resources"], stdout=out2, config=cfg, registry=reg),
                0,
            )
            self.assertGreaterEqual(len(json.loads(out2.getvalue())["resources"]), 13)

            out3 = io.StringIO()
            in3 = io.StringIO('{"jsonrpc": "2.0", "id": 11, "method": "ping"}\n')
            self.assertEqual(mcp_main([], stdin=in3, stdout=out3, config=cfg, registry=reg), 0)
            self.assertEqual(json.loads(out3.getvalue().strip())["id"], 11)


class TestVaultMountServiceComplete(unittest.TestCase):
    """Coverage and edge-case tests for src/tqr/vaults/service.py."""

    def test_helpers_sanitization_introspection_and_safe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # _safe_segment, _normalize_index_id, _is_sqlite_file
            self.assertEqual(vaults_mod._safe_segment("!!!", fallback="fb"), "fb")
            self.assertEqual(vaults_mod._safe_segment("...", fallback="fb"), "fb")
            self.assertEqual(vaults_mod._normalize_index_id("Demo.SQLITE3"), "demo")
            self.assertEqual(vaults_mod._normalize_index_id("Demo.sqlite"), "demo")
            self.assertEqual(vaults_mod._normalize_index_id("Demo.db"), "demo")

            self.assertFalse(vaults_mod._is_sqlite_file(root))
            txt = root / "note.txt"
            txt.write_text("x", encoding="utf-8")
            self.assertFalse(vaults_mod._is_sqlite_file(txt))
            wal = root / "a.db-wal"
            wal.write_bytes(b"")
            self.assertFalse(vaults_mod._is_sqlite_file(wal))

            # sanitize_fts5_query edge cases: special chars, quotes, *, NEAR, empty, OR, prefix, >16 tokens
            self.assertEqual(sanitize_fts5_query("!!! ??? \"\" *"), "")
            self.assertEqual(sanitize_fts5_query("alpha"), '"alpha"')
            self.assertEqual(sanitize_fts5_query("alpha beta", operator="OR", prefix=True), '"alpha"* OR "beta"*')
            self.assertEqual(sanitize_fts5_query("a b", operator="AND", prefix=True), '"a" "b"')
            self.assertIn("NEAR", sanitize_fts5_query('hello "NEAR" * world'))
            many = " ".join(f"tok{i}" for i in range(25))
            self.assertEqual(len(sanitize_fts5_query(many).split()), 16)

            # _truncate_cell
            self.assertEqual(vaults_mod._truncate_cell(b"12345"), "<5 bytes>")
            long_val = vaults_mod._truncate_cell("Z" * 500)
            self.assertTrue(long_val.endswith("..."))
            self.assertEqual(len(long_val), vaults_mod._MAX_CELL_PREVIEW_CHARS)

            # _safe_resolve_under
            self.assertIsNone(vaults_mod._safe_resolve_under(root, ""))
            self.assertIsNone(vaults_mod._safe_resolve_under(root, "/etc/passwd"))
            self.assertIsNone(vaults_mod._safe_resolve_under(root, "../escape"))
            self.assertEqual(vaults_mod._safe_resolve_under(root, "sub/a.db"), (root / "sub/a.db").resolve())
            outside = root / "outside.db"
            outside.write_bytes(b"x")
            sub_base = root / "sub_base"
            sub_base.mkdir()
            (sub_base / "escape_link.db").symlink_to(outside)
            self.assertIsNone(vaults_mod._safe_resolve_under(sub_base, "escape_link.db"))
            with mock.patch.object(Path, "resolve", side_effect=OSError("resolve fail")):
                self.assertIsNone(vaults_mod._safe_resolve_under(root, "sub/a.db"))

            # _introspect_tables & discover_fts5_tables: nonexistent, corrupt, real FTS5 + regular + sqlite_sequence
            self.assertEqual(vaults_mod._introspect_tables(root / "missing.db"), ((), ()))
            corrupt = root / "corrupt.db"
            corrupt.write_bytes(b"definitely not sqlite format bytes")
            self.assertEqual(vaults_mod._introspect_tables(corrupt), ((), ()))

            good_db = _create_fts5_sqlite(root / "good.db", with_regular_table=True)
            uri = build_readonly_sqlite_uri(good_db)
            self.assertIn("mode=ro&immutable=1", uri)
            self.assertEqual(discover_fts5_tables(good_db), ["docs_fts"])

            # MountedVault & MountedIndex to_dict
            mv = MountedVault(vault_id="v1", pack="p", tier="public", relative_path="vaults/v1", mount_dir=root)
            self.assertEqual(mv.to_dict()["vault_id"], "v1")
            mi = MountedIndex(index_id="i1", mount_path=good_db, source_path=good_db, fts_tables=("docs_fts",))
            self.assertTrue(mi.to_dict()["has_fts5"])

    def test_conf_d_legacy_root_discovery_aliases_and_mounting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            legacy = root / "legacy_store"
            (legacy / "var" / "indexes").mkdir(parents=True)
            (legacy / "var" / "state").mkdir(parents=True)
            (legacy / "domains" / "sub").mkdir(parents=True)

            idx_legacy = _create_fts5_sqlite(legacy / "var" / "indexes" / "alpha_library_fts.db")
            idx_state = _create_fts5_sqlite(legacy / "var" / "state" / "state_mem.sqlite")
            idx_dom = _create_fts5_sqlite(legacy / "domains" / "sub" / "custom_fts.sqlite3")
            idx_env = _create_fts5_sqlite(root / "env_source.db")
            idx_toml_direct = _create_fts5_sqlite(root / "toml_direct.db")
            idx_toml_list = _create_fts5_sqlite(root / "toml_list.db")
            _create_fts5_sqlite(legacy / "rel_pack.db")
            idx_standalone = _create_fts5_sqlite(cfg.indexes_dir / "standalone_only.db")

            # Write multiple conf.d/*vault*.toml files including one corrupt TOML
            (cfg.config_dir / "conf.d" / "10-vaults.toml").write_text(
                textwrap.dedent(
                    f"""\
                    [vaults]
                    legacy_root = "{legacy}"

                    [indexes]
                    toml_direct = "{idx_toml_direct}"
                    empty_skip = ""

                    [[index]]
                    id = "from_list_path"
                    path = "{idx_toml_list}"

                    [[index]]
                    id = "from_list_env"
                    env_var = "TEST_TQR_LIST_DB"

                    [[index]]
                    id = "from_list_rel"
                    relpath = "rel_pack.db"
                    """
                ),
                encoding="utf-8",
            )
            (cfg.config_dir / "conf.d" / "20-vaults.toml").write_text(
                textwrap.dedent(
                    f"""\
                    [indexes]
                    toml_second = "{idx_toml_direct}"

                    [[index]]
                    id = "extra_entry"
                    path = "{idx_toml_list}"
                    """
                ),
                encoding="utf-8",
            )
            (cfg.config_dir / "conf.d" / "99-bad-vault.toml").write_text("bad = [[\n", encoding="utf-8")
            (cfg.config_dir / "conf.d" / "98-dir-vault.toml").mkdir()
            cfg.raw["vaults"] = {"extra": "from_raw"}
            cfg.raw["index"] = ["non-dict-entry"]

            # Fake registry emitting vault descriptors (including dict, to_dict object, empty id, dup id)
            class _VaultObj:
                def to_dict(self) -> dict[str, Any]:
                    return {
                        "vault_id": "env_vault",
                        "pack": "p1",
                        "relative_path": "vaults/custom_leaf",
                        "env_var": "TEST_TQR_PACK_DB",
                        "source_index": "env_idx",
                    }

            reg = PackRegistry.discover(cfg)
            mock_batches = [
                None,
                {"vault_id": "", "pack": "skip"},
                [
                    _VaultObj(),
                    {"vault_id": "env_vault", "pack": "dup-skipped"},
                    {"vault_id": "rel_vault", "pack": "p2", "source_relpath": "rel_pack.db", "source_index": "rel_idx"},
                    {"vault_id": "alias_vault", "pack": "p3", "source_index": "alpha"},
                ],
            ]

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "TEST_TQR_LIST_DB": str(idx_env),
                        "TEST_TQR_PACK_DB": str(idx_env),
                    },
                ),
                mock.patch.object(reg.pm.hook, "register_data_vaults", return_value=mock_batches),
            ):
                svc = VaultMountService(config=cfg, registry=reg)
                self.assertEqual(svc.resolve_legacy_root(), legacy)

                # Pre-create stale symlink to trigger symlink retargeting branch (toml_direct takes Step 1 priority)
                stale = cfg.indexes_dir / "toml_direct.db"
                stale.symlink_to(idx_standalone)

                res_dry = svc.mount_vaults(materialize=False)
                self.assertFalse(res_dry["materialized"])
                res_mat = svc.mount_vaults(materialize=True)
                self.assertTrue(res_mat["materialized"])
                self.assertEqual(stale.resolve(), idx_toml_direct.resolve())
                self.assertGreaterEqual(res_mat["index_count"], 5)

                # OSError during symlink_to is ignored gracefully (unlink one link first so symlink_to is invoked)
                stale.unlink()
                with mock.patch.object(Path, "symlink_to", side_effect=OSError("symlink denied")):
                    svc.mount_vaults(materialize=True)

                # Verify _match_alias_key branches: exact, _library_fts, _fts, prefix-fts, prefix, suffix, empty
                sample_sources = {
                    "exact": (idx_legacy, "o", ""),
                    "foo_library_fts": (idx_legacy, "o", ""),
                    "bar_fts": (idx_legacy, "o", ""),
                    "baz_one": (idx_state, "o", ""),
                    "baz_two_fts": (idx_dom, "o", ""),
                    "qux_plain": (idx_state, "o", ""),
                    "pre_tail": (idx_state, "o", ""),
                }
                self.assertIsNone(VaultMountService._match_alias_key("", sample_sources))
                self.assertEqual(VaultMountService._match_alias_key("exact", sample_sources), "exact")
                self.assertEqual(VaultMountService._match_alias_key("foo", sample_sources), "foo_library_fts")
                self.assertEqual(VaultMountService._match_alias_key("bar", sample_sources), "bar_fts")
                self.assertEqual(VaultMountService._match_alias_key("baz", sample_sources), "baz_two_fts")
                self.assertEqual(VaultMountService._match_alias_key("qux", sample_sources), "qux_plain")
                self.assertEqual(VaultMountService._match_alias_key("tail", sample_sources), "pre_tail")
                self.assertIsNone(VaultMountService._match_alias_key("zzz", sample_sources))

            # resolve_legacy_root env var branches (empty -> None, valid dir -> Path) and explicit missing
            _, cfg2 = _create_isolated_workspace(root / "w2")
            reg2 = PackRegistry.discover(cfg2)
            svc_missing_explicit = VaultMountService(
                config=cfg2, registry=reg2, legacy_root=root / "does_not_exist"
            )
            self.assertIsNone(svc_missing_explicit.resolve_legacy_root())

            with mock.patch.dict(os.environ, {"TQR_LEGACY_ROOT": ""}):
                self.assertIsNone(VaultMountService(config=cfg2, registry=reg2).resolve_legacy_root())
            with mock.patch.dict(os.environ, {"TQR_LEGACY_ROOT": str(legacy)}):
                self.assertEqual(VaultMountService(config=cfg2, registry=reg2).resolve_legacy_root(), legacy)

            # resolve_legacy_root returning None when config.legacy_ai_path does not exist
            cfg2.legacy_ai_path.rmdir()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("TQR_LEGACY_ROOT", None)
                self.assertIsNone(VaultMountService(config=cfg2, registry=reg2).resolve_legacy_root())

    def test_search_fts5_fallback_immutability_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            reg = PackRegistry.discover(cfg)

            fts_db = _create_fts5_sqlite(
                cfg.indexes_dir / "main_fts.db",
                with_regular_table=True,
                with_numeric_table=True,
            )
            _create_fts5_sqlite(
                cfg.indexes_dir / "plain_only.db",
                fts_table="",
                with_regular_table=True,
                with_numeric_table=True,
            )
            corrupt_db = cfg.indexes_dir / "broken.db"
            corrupt_db.write_bytes(b"corrupt header")

            orig_stat = fts_db.stat()
            svc = VaultMountService(config=cfg, registry=reg)

            # resolve_index_path empty & unmounted
            self.assertEqual(svc.resolve_index_path(""), (None, None))
            unm = svc.search_index("no_such_index", "query")
            self.assertFalse(unm["mounted"])
            self.assertEqual(unm["engine"], "unmounted")

            # Empty query on mounted index
            empty_q = svc.search_index("main_fts", "   ")
            self.assertTrue(empty_q["mounted"])
            self.assertEqual(empty_q["count"], 0)

            # FTS5 AND hit, OR hit (second term absent), prefix hit ("determinist")
            r_and = svc.search_index("main_fts", "deterministic verification")
            self.assertEqual(r_and["engine"], "fts5")
            self.assertGreaterEqual(r_and["count"], 1)

            r_or = svc.search_index("main_fts", "deterministic zzzabsenttoken")
            self.assertEqual(r_or["engine"], "fts5")
            self.assertGreaterEqual(r_or["count"], 1)

            r_pref = svc.search_index("main_fts", "determinis")
            self.assertEqual(r_pref["engine"], "fts5")
            self.assertGreaterEqual(r_pref["count"], 1)

            # FTS5 returns 0 hits -> falls back to LIKE on regular table (bytes & >400 char truncation!)
            r_fb = svc.search_index("main_fts", "fallback_needle")
            self.assertEqual(r_fb["engine"], "like_fallback")
            self.assertEqual(r_fb["count"], 1)
            fields = r_fb["hits"][0]["fields"]
            self.assertTrue(str(fields["payload"]).startswith("<"))
            self.assertTrue(str(fields["long_text"]).endswith("..."))

            # LIKE on numeric-only table
            r_num = svc.search_index("plain_only", "4242")
            self.assertEqual(r_num["engine"], "like_fallback")
            self.assertGreaterEqual(r_num["count"], 1)

            # bm25() failure fallback, double sqlite error, empty columns, punctuation query, LIKE edge cases
            conn = vaults_mod._connect_ro(fts_db)
            try:
                class _Bm25FailConn:
                    def __init__(self, inner: sqlite3.Connection) -> None:
                        self._inner = inner
                    def execute(self, sql: str, params: Any = ()) -> Any:
                        if "bm25(" in sql:
                            raise sqlite3.OperationalError("no bm25")
                        return self._inner.execute(sql, params)

                class _AllMatchFailConn:
                    def __init__(self, inner: sqlite3.Connection) -> None:
                        self._inner = inner
                    def execute(self, sql: str, params: Any = ()) -> Any:
                        if "MATCH" in sql:
                            raise sqlite3.OperationalError("match failed")
                        return self._inner.execute(sql, params)

                class _EmptyColConn:
                    def execute(self, _sql: str, _params: Any = ()) -> Any:
                        return types.SimpleNamespace(fetchall=list)

                class _FailPragmaAndSelectConn:
                    def execute(self, sql: str, _params: Any = ()) -> Any:
                        if "bad_pragma" in sql:
                            raise sqlite3.OperationalError("pragma fail")
                        if "empty_cols" in sql:
                            return types.SimpleNamespace(fetchall=list)
                        if "SELECT *" in sql:
                            raise sqlite3.OperationalError("select fail")
                        return types.SimpleNamespace(fetchall=lambda: [(0, "col1", "TEXT")])

                hits_nobm25 = svc._query_fts5_table(_Bm25FailConn(conn), "docs_fts", "deterministic", 5)  # type: ignore[arg-type]
                self.assertGreaterEqual(len(hits_nobm25), 1)
                self.assertEqual(hits_nobm25[0]["score"], 0.0)
                self.assertEqual(svc._query_fts5_table(_AllMatchFailConn(conn), "docs_fts", "deterministic", 5), [])  # type: ignore[arg-type]
                self.assertEqual(svc._query_fts5_table(_EmptyColConn(), "docs_fts", "deterministic", 5), [])  # type: ignore[arg-type]
                self.assertEqual(svc._query_fts5_table(conn, "docs_fts", "!!!", 5), [])
                self.assertEqual(svc._query_fts5_table(conn, "docs_fts", "zzznomatch", 5), [])
                with mock.patch.object(vaults_mod, "sanitize_fts5_query", return_value=""):
                    self.assertEqual(svc._query_fts5_table(conn, "docs_fts", "alpha", 5), [])
                self.assertEqual(svc._query_like_fallback(conn, ["notes_plain"], "   ", 5), [])
                self.assertEqual(
                    svc._query_like_fallback(
                        _FailPragmaAndSelectConn(),  # type: ignore[arg-type]
                        ["bad_pragma", "empty_cols", "fail_select"],
                        "needle",
                        5,
                    ),
                    [],
                )
                # Multi-row limit capping in _query_like_fallback and multi-FTS5 table break in search_index
                multi_db = cfg.indexes_dir / "multi_fts.db"
                mconn = sqlite3.connect(str(multi_db))
                try:
                    mconn.execute("CREATE VIRTUAL TABLE fts_one USING fts5(title)")
                    mconn.execute("CREATE VIRTUAL TABLE fts_two USING fts5(title)")
                    mconn.execute("INSERT INTO fts_one VALUES ('hit_token')")
                    mconn.execute("INSERT INTO fts_two VALUES ('hit_token')")
                    mconn.execute("CREATE TABLE t1 (c TEXT)")
                    mconn.execute("CREATE TABLE t2 (c TEXT)")
                    mconn.execute("INSERT INTO t1 VALUES ('like_hit'), ('like_hit')")
                    mconn.execute("INSERT INTO t2 VALUES ('like_hit')")
                    mconn.commit()
                finally:
                    mconn.close()
                r_cap = svc.search_index("multi_fts", "hit_token", limit=1)
                self.assertEqual(r_cap["count"], 1)
                mconn_ro = vaults_mod._connect_ro(multi_db)
                try:
                    l_cap = svc._query_like_fallback(mconn_ro, ["t1", "t2"], "like_hit", 1)
                    self.assertEqual(len(l_cap), 1)
                finally:
                    mconn_ro.close()
            finally:
                conn.close()

            # sqlite3.Error during search_index -> engine="error"
            with mock.patch.object(vaults_mod, "_connect_ro", side_effect=sqlite3.DatabaseError("corrupt")):
                r_err = svc.search_index("main_fts", "alpha")
                self.assertEqual(r_err["engine"], "error")
                self.assertIn("corrupt", r_err["error"])

            # search_all with duplicate resolved index_ids + non-FTS5 fallback
            r_all = svc.search_all("deterministic", index_ids=["main_fts", "main_fts.db", "plain_only"])
            self.assertTrue(r_all["mounted"])
            self.assertEqual(r_all["indexes_searched"], ["main_fts", "plain_only"])

            # Confirm zero writes / immutability: mtime, size unchanged, zero -wal/-shm files
            after_stat = fts_db.stat()
            self.assertEqual(orig_stat.st_size, after_stat.st_size)
            self.assertEqual(orig_stat.st_mtime_ns, after_stat.st_mtime_ns)
            self.assertFalse(Path(f"{fts_db}-wal").exists())
            self.assertFalse(Path(f"{fts_db}-shm").exists())


class TestPalaceGraphComplete(unittest.TestCase):
    """Coverage and edge-case tests for src/tqr/palace/graph.py."""

    def test_normalization_and_fsrs_v5_all_ratings_and_errors(self) -> None:
        self.assertEqual(normalize_wing_id(" Wing-One "), "wing_one")
        self.assertEqual(palace_mod._normalize_corpus_lending(None), ())
        self.assertEqual(palace_mod._normalize_corpus_lending(True), ())
        self.assertEqual(palace_mod._normalize_corpus_lending("c1"), ("c1",))
        self.assertEqual(palace_mod._normalize_corpus_lending(["c1", "c1", "c2"]), ("c1", "c2"))
        self.assertEqual(palace_mod._normalize_corpus_lending(123), ())

        self.assertEqual(palace_mod._normalize_str_tuple(None), ())
        self.assertEqual(palace_mod._normalize_str_tuple("a"), ("a",))
        self.assertEqual(palace_mod._normalize_str_tuple(["a", "a", "b"]), ("a", "b"))
        self.assertEqual(palace_mod._normalize_str_tuple(123), ())

        # FSRS v5 across ratings 1..4 for new (stability=0) and reviewed (stability=3.0) cards
        for stab in (0.0, 3.0):
            for rating in (1, 2, 3, 4):
                out = fsrs_schedule(stab, 5.0, rating, elapsed_days=2.0)
                self.assertEqual(out["algorithm"], "fsrs-v5")
                self.assertEqual(out["rating"], rating)
                self.assertGreaterEqual(out["scheduled_days"], 1)

        # Validation error branches
        with self.assertRaises(ValueError):
            fsrs_schedule(1.0, 5.0, 5)
        with self.assertRaises(ValueError):
            fsrs_schedule(-1.0, 5.0, 3)
        with self.assertRaises(ValueError):
            fsrs_schedule(1.0, 12.0, 3)
        with self.assertRaises(ValueError):
            fsrs_schedule(1.0, 5.0, 3, elapsed_days=-0.5)
        with self.assertRaises(ValueError):
            fsrs_schedule(1.0, 5.0, 3, desired_retention=1.0)

    def test_graph_construction_merge_anchors_and_ppr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wing_a_root = root / "pack_a"
            wing_b_root = root / "pack_b"
            okf_root = root / "pack_okf"
            art_root = root / "pack_artifacts"
            for d in (
                wing_a_root / "rules",
                wing_b_root / "rules",
                okf_root / "guides",
                art_root / "specs",
            ):
                d.mkdir(parents=True)

            (wing_a_root / "rules" / "suffix_only.md").write_text("# fallback\n", encoding="utf-8")
            (wing_b_root / "rules" / "b.md").write_text("# b\n", encoding="utf-8")
            (okf_root / "guides" / "g.md").write_text("# g\n", encoding="utf-8")
            (art_root / "specs" / "s.md").write_text("# s\n", encoding="utf-8")

            class _ToDictTunnel:
                def to_dict(self) -> dict[str, Any]:
                    return {
                        "id": "tun-shared",
                        "domain_a": "wing-b",
                        "domain_b": "wing-a",
                        "type": "evidence_link",
                        "hall": "hall-merged",
                        "weight": 1.5,
                        "corpus_lending": ["corpus_b"],
                        "node_a": "domains/wing-b/rules/b.md",
                        "node_b": "rules/prefix_and_suffix_only.md",
                    }

            class _BadToDict:
                def to_dict(self) -> str:
                    return "not-a-mapping"

            raw_wings: list[dict[str, Any]] = [
                {"id": ""},  # empty skipped
                {
                    "id": "wing-a",
                    "name": "Wing A",
                    "pack": "pack-a",
                    "aliases": ["alias-a"],
                    "halls": ["h1", "h2"],
                    "tunnels": [
                        "wing-b",  # string tunnel
                        "wing-a",  # self-loop skipped
                        _BadToDict(),
                        12345,  # non-mapping skipped
                        {"domain_a": "wing-a", "domain_b": ""},  # empty domain_b skipped
                        {
                            "id": "tun-shared",
                            "domain_a": "wing-a",
                            "domain_b": "wing-b",
                            "corpus_lending": ["corpus_a"],
                            "node_a": "okf/guides/g.md",
                            "node_b": "artifacts/specs/s.md",
                        },
                        {
                            "id": "tun-missing-anchors",
                            "domain_a": "wing-a",
                            "domain_b": "wing-dangling",
                            "bidirectional": False,
                            "node_a": "rules/missing_a.md",
                            "node_b": "rules/missing_b.md",
                        },
                    ],
                },
                {
                    "id": "wing-b",
                    "name": "Wing B",
                    "pack": "pack-b",
                    "tunnels": [_ToDictTunnel()],
                },
                {
                    "id": "wing-dangling",
                    "name": "Dangling Wing",
                    "tunnels": "not-a-list",  # skipped
                },
            ]

            graph = PalaceGraph.from_wings(
                raw_wings,
                pack_roots={
                    "pack-a": wing_a_root,
                    "wing-b": wing_b_root,
                    "okf": okf_root,
                    "artifacts": art_root,
                },
            )

            # Verify merged tunnel combined corpus_lending & weight
            tunnels = {t["id"]: t for t in graph.list_tunnels(resolve_anchors=True)}
            self.assertEqual(set(tunnels["tun-shared"]["corpus_lending"]), {"corpus_a", "corpus_b"})
            self.assertEqual(tunnels["tun-shared"]["weight"], 1.5)

            # Verify anchor resolution across domains/, okf/, artifacts/, _and_ fallback, empty, and traversal
            self.assertIsNone(graph.resolve_anchor("", "wing-a"))
            self.assertIsNone(palace_mod._safe_candidate_file(wing_a_root, ""))
            self.assertIsNone(palace_mod._safe_candidate_file(wing_a_root, "../escape"))
            with mock.patch.object(Path, "resolve", side_effect=OSError("bad resolve")):
                self.assertIsNone(palace_mod._safe_candidate_file(wing_a_root, "rules/b.md"))
            self.assertIsNone(graph.resolve_anchor("artifacts/does_not_exist.md", "artifacts"))
            self.assertIsNotNone(graph.resolve_anchor("domains/wing-b/rules/b.md", "wing-a"))
            self.assertIsNotNone(graph.resolve_anchor("okf/guides/g.md", "wing-a"))
            self.assertIsNotNone(graph.resolve_anchor("artifacts/specs/s.md", "wing-a"))
            self.assertIsNotNone(graph.resolve_anchor("rules/prefix_and_suffix_only.md", "wing-a"))

            anchor_audit = graph.verify_anchors()
            self.assertGreaterEqual(anchor_audit["missing_count"], 2)
            self.assertFalse(anchor_audit["all_resolved"])

            # PPR traversal: valid seed, unknown seed, dangling mass, invalid alpha, empty graph
            with self.assertRaises(ValueError):
                graph.ppr_traverse("wing-a", alpha=1.0)

            ppr = graph.ppr_traverse("alias-a", alpha=0.85, iterations=15, top_k=5)
            self.assertEqual(ppr["seed_wing"], "wing_a")
            self.assertTrue(ppr["ranked_wings"][0]["is_seed"])

            ppr_unk = graph.ppr_traverse("brand_new_seed")
            self.assertEqual(ppr_unk["seed_wing"], "brand_new_seed")

            empty_g = PalaceGraph.from_wings([])
            ppr_empty = empty_g.ppr_traverse("")
            self.assertEqual(ppr_empty["ranked_wings"], [])

            # from_registry with None, single wing dict, and object with to_dict()
            _, cfg = _create_isolated_workspace(root)
            reg = PackRegistry.discover(cfg)

            class _WingObj:
                def to_dict(self) -> dict[str, Any]:
                    return {"id": "wing-from-obj", "name": "Obj Wing", "tunnels": []}

            with mock.patch.object(
                reg.pm.hook,
                "register_palace_wings",
                return_value=[None, {"id": "wing-single", "name": "Single"}, [_WingObj()]],
            ):
                g_reg = build_palace_graph(reg)
                ids = [w["id"] for w in g_reg.list_wings()]
                self.assertIn("wing_single", ids)
                self.assertIn("wing_from_obj", ids)

    def test_search_federated_rrf_and_wake_l0_l1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, cfg = _create_isolated_workspace(root)
            _create_fts5_sqlite(
                cfg.indexes_dir / "corpus_one.db",
                rows=[("shared doc", "palace federated resonance signal")],
            )
            _create_fts5_sqlite(
                cfg.indexes_dir / "corpus_two.db",
                rows=[("second doc", "palace federated backup signal")],
            )
            reg = PackRegistry.discover(cfg)
            svc = VaultMountService(config=cfg, registry=reg)

            graph = PalaceGraph.from_wings(
                [
                    {
                        "id": "wing-one",
                        "name": "Wing One",
                        "halls": ["h1"],
                        "tunnels": [
                            {
                                "id": "t1",
                                "domain_a": "wing-one",
                                "domain_b": "wing-two",
                                "corpus_lending": ["corpus_one", "corpus_two"],
                                "description": "federated resonance bridge",
                            }
                        ],
                    },
                    {"id": "wing-two", "name": "Wing Two", "halls": ["h2"], "tunnels": []},
                ],
                vault_service=svc,
            )

            # PalaceGraph.search with seed_wing & without seed_wing
            s1 = graph.search("resonance", seed_wing="wing-one", limit=5)
            self.assertEqual(s1["tunnel_hits_count"], 1)
            self.assertGreaterEqual(s1["corpus_hits_count"], 1)

            s2 = graph.search("resonance", seed_wing=None, limit=5)
            self.assertGreaterEqual(s2["corpus_hits_count"], 1)

            # FederatedPalaceSearch: empty query, no vault_service, 0 mounted, auto corpora, explicit corpora, 0-hit query
            fed_none = FederatedPalaceSearch(graph=graph, vault_service=None)
            self.assertEqual(fed_none.federated_search("palace")["count"], 0)
            self.assertEqual(graph.federated_search("")["count"], 0)

            fed_auto = graph.federated_search("palace", limit=10)
            self.assertEqual(set(fed_auto["corpora"]), {"corpus_one", "corpus_two"})
            self.assertGreaterEqual(fed_auto["count"], 2)
            self.assertIn("rrf_score", fed_auto["hits"][0])

            fed_explicit = graph.federated_search("palace", corpora=["corpus_one"], limit=5)
            self.assertEqual(fed_explicit["corpora"], ["corpus_one"])

            fed_nohit = graph.federated_search("zzznomatchtokenzzz")
            self.assertEqual(fed_nohit["count"], 0)

            # Non-dict hit skipped in federated_search & empty wing id skipped in wake_l0_l1
            with mock.patch.object(svc, "search_index", return_value={"hits": ["non-dict-hit", {"doc_id": "d1"}]}):
                fed_mixed = graph.federated_search("palace", corpora=["corpus_one"])
                self.assertEqual(fed_mixed["count"], 1)
            with mock.patch.object(graph, "list_wings", return_value=[{"id": ""}, {"id": "w1", "name": "W1", "halls": []}]):
                wake_skip = graph.wake_l0_l1(seed_wings=["w1"])
                self.assertEqual(wake_skip["selected_wings"], ["w1"])

            # 0 mounted indexes branch
            _, empty_cfg = _create_isolated_workspace(root / "empty_ws")
            empty_svc = VaultMountService(config=empty_cfg, registry=PackRegistry.discover(empty_cfg))
            fed_empty = FederatedPalaceSearch(graph=graph, vault_service=empty_svc)
            self.assertEqual(fed_empty.federated_search("palace")["corpora"], [])

            # wake_l0_l1 with seeds and without seeds
            wake = graph.wake_l0_l1(seed_wings=["wing-one"], max_chars=256)
            self.assertLessEqual(wake["char_count"], 256)
            self.assertIn("wing_one", wake["selected_wings"])

            wake_empty = FederatedPalaceSearch(graph=None).wake_l0_l1()
            self.assertEqual(wake_empty["selected_wings"], [])


class TestComputeAndSiblingsBridgesComplete(unittest.TestCase):
    """Coverage and edge-case tests for src/tqr/bridges/compute.py and src/tqr/bridges/siblings.py."""

    def test_compute_helpers_probes_and_routing_tiers(self) -> None:
        # _run_probe exception handling
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["x"], timeout=1)):
            self.assertIsNone(compute_mod._run_probe(["x"]))
        with mock.patch("subprocess.run", side_effect=OSError("missing")):
            self.assertIsNone(compute_mod._run_probe(["x"]))

        # _parse_mib_to_gb all branches
        self.assertEqual(compute_mod._parse_mib_to_gb("2048 MiB"), 2.0)
        self.assertEqual(compute_mod._parse_mib_to_gb("4.0 GiB"), 4.0)
        self.assertIsNone(compute_mod._parse_mib_to_gb("bad MiB"))
        self.assertEqual(compute_mod._parse_mib_to_gb("4096"), 4.0)
        self.assertEqual(compute_mod._parse_mib_to_gb("8"), 8.0)
        self.assertIsNone(compute_mod._parse_mib_to_gb("not-a-number"))

        # probe_local_gpu with mocked nvidia-smi AND mocked Ollama HTTP 200
        fake_smi = subprocess.CompletedProcess(
            args=["nvidia-smi"],
            returncode=0,
            stdout="TestGPU MX350, 2048 MiB, 1800 MiB\n",
            stderr="",
        )

        class _FakeResp:
            status = 200
            def read(self) -> bytes:
                return json.dumps({"models": [{"name": "tiny-embed:latest"}]}).encode("utf-8")

        class _FakeConn:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass
            def request(self, *_a: Any, **_kw: Any) -> None:
                pass
            def getresponse(self) -> _FakeResp:
                return _FakeResp()
            def close(self) -> None:
                pass

        with (
            mock.patch("shutil.which", return_value="/usr/bin/nvidia-smi"),
            mock.patch.object(compute_mod, "_run_probe", return_value=fake_smi),
            mock.patch("http.client.HTTPConnection", _FakeConn),
        ):
            gpu = compute_mod.probe_local_gpu(skip_network=False)
            self.assertTrue(gpu["available"])
            self.assertTrue(gpu["oom_cpu_first_guard"])
            self.assertTrue(gpu["ollama_sidecar"]["reachable"])
            self.assertEqual(gpu["ollama_sidecar"]["models"], ["tiny-embed:latest"])

        # probe_colab_gcloud valid & invalid env var
        with mock.patch.dict(os.environ, {"TQR_COLAB_CU_REMAINING": "42.5"}):
            self.assertEqual(compute_mod.probe_colab_gcloud()["cu_remaining"], 42.5)
        with mock.patch.dict(os.environ, {"TQR_COLAB_CU_REMAINING": "not-float"}):
            self.assertIsNone(compute_mod.probe_colab_gcloud()["cu_remaining"])

        # probe_compute_status (skip_network=True)
        st = compute_mod.probe_compute_status(skip_network=True)
        self.assertEqual(st["status"], "ready")

        # route_compute across ALL workload / privacy / VRAM / CU / Ollama / Colab branches
        # 1. Heavy + private -> local-cpu + privacy guard
        r = compute_mod.route_compute(
            "train",
            estimated_vram_gb=8.0,
            privacy_level="private",
            status={"gpu": {"available": True, "vram_total_gb": 2.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": True, "cu_remaining": 50.0}},
        )
        self.assertEqual(r["selected_target"], "local-cpu")
        self.assertIn("PRIVACY_LOCAL_SOVEREIGNTY_GUARD", r["guards_triggered"])

        # 2. Heavy + large local GPU (>2GB, >vram_req+0.5) -> local-gpu
        r = compute_mod.route_compute(
            "train",
            estimated_vram_gb=8.0,
            status={"gpu": {"available": True, "vram_total_gb": 24.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": True}},
        )
        self.assertEqual(r["selected_target"], "local-gpu")

        # 3. Heavy + CU exhausted -> local-cpu + zero-overage guard
        r = compute_mod.route_compute(
            "fine_tune",
            estimated_vram_gb=12.0,
            cu_remaining=0.0,
            status={"gpu": {"available": True, "vram_total_gb": 2.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": True}},
        )
        self.assertEqual(r["selected_target"], "local-cpu")
        self.assertIn("COLAB_CU_ZERO_OVERAGE_GUARD", r["guards_triggered"])

        # 4. Heavy + public + colab ready + CU positive -> colab-gpu
        r = compute_mod.route_compute(
            "llm_large",
            estimated_vram_gb=12.0,
            cu_remaining=25.0,
            status={"gpu": {"available": True, "vram_total_gb": 2.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": True}},
        )
        self.assertEqual(r["selected_target"], "colab-gpu")

        # 5. Heavy + colab unavailable -> local-cpu
        r = compute_mod.route_compute(
            "heavy",
            estimated_vram_gb=6.0,
            status={"gpu": {"available": False, "vram_total_gb": 0.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": False}},
        )
        self.assertEqual(r["selected_target"], "local-cpu")

        # 6. Small GPU + Ollama reachable -> ollama-gpu
        r = compute_mod.route_compute(
            "embed_small",
            estimated_vram_gb=1.0,
            status={"gpu": {"available": True, "vram_total_gb": 2.0, "ollama_sidecar": {"reachable": True}}, "colab": {"ready": False}},
        )
        self.assertEqual(r["selected_target"], "ollama-gpu")

        # 7. Small GPU + Ollama down + local GPU sufficient -> local-gpu
        r = compute_mod.route_compute(
            "inference_small",
            estimated_vram_gb=1.0,
            status={"gpu": {"available": True, "vram_total_gb": 4.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": False}},
        )
        self.assertEqual(r["selected_target"], "local-gpu")

        # 8. Small GPU + nothing available -> local-cpu + CPU_FIRST_FALLBACK
        r = compute_mod.route_compute(
            "ollama",
            estimated_vram_gb=1.0,
            status={"gpu": {"available": False, "vram_total_gb": 0.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": False}},
        )
        self.assertEqual(r["selected_target"], "local-cpu")
        self.assertIn("CPU_FIRST_FALLBACK", r["guards_triggered"])

        # 9. General -> local-cpu + CPU_FIRST_DEFAULT
        r = compute_mod.route_compute(
            "general",
            status={"gpu": {"available": False, "vram_total_gb": 0.0, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": False}},
        )
        self.assertEqual(r["selected_target"], "local-cpu")
        self.assertIn("CPU_FIRST_DEFAULT", r["guards_triggered"])

    def test_container_engine_profiles_quota_drive_and_colab_plan(self) -> None:
        ok_proc = subprocess.CompletedProcess(args=["bin"], returncode=0, stdout="1.2.3\n", stderr="")

        # detect_container_engine: docker -> wslc -> bwrap -> none
        with (
            mock.patch("shutil.which", side_effect=lambda b: "/bin/docker" if b == "docker" else None),
            mock.patch.object(compute_mod, "_run_probe", return_value=ok_proc),
        ):
            self.assertEqual(compute_mod.detect_container_engine()["engine"], "docker")

        with (
            mock.patch("shutil.which", side_effect=lambda b: "/bin/wslc" if b == "wslc" else None),
            mock.patch.object(compute_mod, "_run_probe", return_value=ok_proc),
        ):
            self.assertEqual(compute_mod.detect_container_engine()["engine"], "wslc")

        with (
            mock.patch("shutil.which", side_effect=lambda b: "/bin/bwrap" if b == "bwrap" else None),
            mock.patch.object(compute_mod, "_run_probe", return_value=ok_proc),
        ):
            self.assertEqual(compute_mod.detect_container_engine()["engine"], "bwrap")

        with mock.patch("shutil.which", return_value=None):
            none_eng = compute_mod.detect_container_engine()
            self.assertEqual(none_eng["engine"], "none")
            self.assertFalse(none_eng["available"])

        # load_container_profiles: custom valid TOML, corrupt TOML fallback, builtin defaults
        with tempfile.TemporaryDirectory() as td:
            core_dir = Path(td)
            infra = core_dir / "infrastructure"
            infra.mkdir()
            (infra / "wsl_containers.toml").write_text(
                textwrap.dedent(
                    """\
                    [limits]
                    max_concurrent_containers = 3
                    max_concurrent_ram_mb = 3072
                    local_gpu_vram_budget_mb = 1800
                    require_native_ext4 = true

                    [profiles.custom_box]
                    name = "tqr-custom-box"
                    base_image = "python:3.12-slim"
                    """
                ),
                encoding="utf-8",
            )
            loaded = compute_mod.load_container_profiles(core_dir=core_dir)
            self.assertEqual(loaded["total"], 1)
            self.assertEqual(loaded["limits"]["max_concurrent_containers"], 3)

            # Corrupt TOML + no fallback file -> builtin defaults
            (infra / "wsl_containers.toml").write_text("bad = [[\n", encoding="utf-8")
            real_is_file = Path.is_file

            def _hide_repo_toml(self_p: Path) -> bool:
                if self_p.name == "wsl_containers.toml" and self_p != (infra / "wsl_containers.toml"):
                    return False
                return real_is_file(self_p)

            with mock.patch.object(Path, "is_file", _hide_repo_toml):
                fb = compute_mod.load_container_profiles(core_dir=core_dir)
                self.assertEqual(fb["source"], "builtin-defaults")
                self.assertEqual(fb["total"], len(compute_mod.DEFAULT_CONTAINER_PROFILES))

            st_ctr = compute_mod.probe_container_status(core_dir=core_dir)
            self.assertIn("engine", st_ctr)

        # QuotaGovernor & evaluate_quota_governor
        q_none_strict = compute_mod.evaluate_quota_governor(None, 2.0, hard_zero_overage=True)
        self.assertFalse(q_none_strict["allowed"])
        self.assertEqual(q_none_strict["verdict"], "BLOCK")

        q_none_warn = compute_mod.evaluate_quota_governor(None, 2.0, hard_zero_overage=False)
        self.assertTrue(q_none_warn["allowed"])
        self.assertEqual(q_none_warn["verdict"], "WARN")

        q_block = compute_mod.evaluate_quota_governor(6.0, 2.0, reserve_floor=5.0)
        self.assertFalse(q_block["allowed"])
        self.assertEqual(q_block["verdict"], "BLOCK")

        q_pass = compute_mod.evaluate_quota_governor(20.0, 2.0, reserve_floor=5.0)
        self.assertTrue(q_pass["allowed"])
        self.assertEqual(q_pass["verdict"], "PASS")

        # DriveDowngradeGuard & check_drive_downgrade_guard
        d_zero = compute_mod.check_drive_downgrade_guard(1.0, 0.0)
        self.assertEqual(d_zero["verdict"], "BLOCK")

        d_block = compute_mod.check_drive_downgrade_guard(14.8, 15.0, planned_artifact_gb=0.5)
        self.assertFalse(d_block["allowed"])
        self.assertEqual(d_block["verdict"], "BLOCK")

        d_warn = compute_mod.check_drive_downgrade_guard(13.0, 15.0, planned_artifact_gb=0.2)
        self.assertTrue(d_warn["allowed"])
        self.assertEqual(d_warn["verdict"], "WARN")

        d_pass = compute_mod.check_drive_downgrade_guard(2.0, 15.0, planned_artifact_gb=0.2)
        self.assertTrue(d_pass["allowed"])
        self.assertEqual(d_pass["verdict"], "PASS")

        # build_colab_runner_plan
        with self.assertRaises(ValueError):
            compute_mod.build_colab_runner_plan("nonexistent_preset")
        plan_ok = compute_mod.build_colab_runner_plan(
            "t4_eval", cu_remaining=25.0, duration_min=30, drive_used_gb=2.0, drive_quota_gb=15.0
        )
        self.assertTrue(plan_ok["allowed"])
        plan_blocked = compute_mod.build_colab_runner_plan(
            "a100_batch", cu_remaining=1.0, duration_min=45
        )
        self.assertFalse(plan_blocked["allowed"])

    def test_siblings_bridges_all_facades_and_edge_cases(self) -> None:
        # register_sibling_bridge errors & lifecycle
        with self.assertRaises(ValueError):
            siblings_mod.register_sibling_bridge("", "mod")
        with self.assertRaises(ValueError):
            siblings_mod.register_sibling_bridge("alias", "")

        reg_doc = siblings_mod.register_sibling_bridge(
            "custom_json", "json", extra_group="test", description="Custom json test bridge"
        )
        self.assertEqual(reg_doc["alias"], "custom_json")
        try:
            # Verify spec to_dict and probe detecting stdlib 'json' as installed sibling
            specs = {s.alias: s for s in siblings_mod.list_registered_bridges()}
            self.assertEqual(specs["custom_json"].to_dict()["module_name"], "json")

            probed = siblings_mod.probe_sibling_bridges(force_fallback=False)
            self.assertTrue(probed["custom_json"]["installed"])
            self.assertEqual(probed["custom_json"]["mode"], "sibling")

            probed_fb = siblings_mod.probe_sibling_bridges(force_fallback=True)
            self.assertFalse(probed_fb["custom_json"]["installed"])

            # _load_sibling_module: unknown alias & import failure
            self.assertEqual(siblings_mod._load_sibling_module("totally_unknown_alias"), ("fallback", None))
            with (
                mock.patch.object(siblings_mod, "_safe_find_spec", return_value=object()),
                mock.patch("importlib.import_module", side_effect=RuntimeError("import err")),
            ):
                self.assertEqual(siblings_mod._load_sibling_module("quipu"), ("fallback", None))

            # _safe_find_spec catching ValueError
            with mock.patch("importlib.util.find_spec", side_effect=ValueError("bad spec")):
                self.assertIsNone(siblings_mod._safe_find_spec("..bad"))
        finally:
            self.assertTrue(siblings_mod.unregister_sibling_bridge("custom_json"))

        # Test all facade helpers in fallback mode AND with mocked sibling module present
        fake_mod = types.SimpleNamespace(__name__="fake_sib", __version__="9.9.9")

        # quipu & qloom
        q_fb = siblings_mod.bridge_quipu_attest("subj", "data", force_fallback=True)
        self.assertEqual(q_fb["backend"], "stdlib")
        with mock.patch.object(siblings_mod, "_load_sibling_module", return_value=("sibling", fake_mod)):
            q_sib = siblings_mod.bridge_quipu_attest("subj", "data")
            self.assertEqual(q_sib["backend"], "sibling:quipu")
            self.assertEqual(q_sib["sibling_version"], "9.9.9")

        ql = siblings_mod.bridge_qloom_verify(
            [{"task_id": "a", "write_set": ["x"]}, {"task_id": "b", "write_set": ["x"]}],
            force_fallback=True,
        )
        self.assertFalse(ql["valid"])
        self.assertEqual(len(ql["conflicts"]), 1)

        # rostra: valid (accepted, rejected, undecided cycle) + all 3 ValueErrors
        r_ok = siblings_mod.bridge_rostra_adjudicate(
            ["a", "b", "c", "d"],
            [["a", "b"], ["c", "d"], ["d", "c"]],
            force_fallback=True,
        )
        self.assertEqual(r_ok["accepted"], ["a"])
        self.assertEqual(r_ok["rejected"], ["b"])
        self.assertEqual(r_ok["undecided"], ["c", "d"])
        with self.assertRaises(ValueError):
            siblings_mod.bridge_rostra_adjudicate([], [])
        with self.assertRaises(ValueError):
            siblings_mod.bridge_rostra_adjudicate(["a"], [["only_one"]])
        with self.assertRaises(ValueError):
            siblings_mod.bridge_rostra_adjudicate(["a"], [["a", "ghost"]])

        # qualitas SPC: capable, incapable, ValueErrors
        spc = siblings_mod.bridge_qualitas_spc(10.0, 2.0, 6.0, 0.5, force_fallback=True)
        self.assertTrue(spc["capable"])
        with self.assertRaises(ValueError):
            siblings_mod.bridge_qualitas_spc(2.0, 10.0, 6.0, 0.5)
        with self.assertRaises(ValueError):
            siblings_mod.bridge_qualitas_spc(10.0, 2.0, 6.0, 0.0)

        # eloquence audit
        eloq = siblings_mod.bridge_eloquence_audit(
            "The code was reviewed by engineers. Clear prose stays concise.",
            force_fallback=True,
        )
        self.assertGreaterEqual(eloq["passive_voice_hits"], 1)

        # orthography check: clean, duplicate word, double space
        ortho_clean = siblings_mod.bridge_orthography_check("Clean single space text.", force_fallback=True)
        self.assertTrue(ortho_clean["passed"])
        ortho_bad = siblings_mod.bridge_orthography_check("the the word  spaced", force_fallback=True)
        self.assertFalse(ortho_bad["passed"])
        rule_ids = {f["rule_id"] for f in ortho_bad["findings"]}
        self.assertEqual(rule_ids, {"ORTHO_DUPLICATE_WORD", "ORTHO_DOUBLE_SPACE"})

        # cortex, roster, pause_effect
        with tempfile.TemporaryDirectory() as td:
            _, cfg = _create_isolated_workspace(Path(td))
            reg = PackRegistry.discover(cfg)
            self.assertEqual(siblings_mod.bridge_cortex_status(Path(td), force_fallback=True)["status"], "ready")
            self.assertEqual(siblings_mod.bridge_roster_list(reg, force_fallback=True)["backend"], "stdlib")
        pe = siblings_mod.bridge_pause_effect_extract("Alpha check; Beta verify. Gamma finish.", max_chars=100, force_fallback=True)
        self.assertEqual(pe["segment_count"], 3)

        # statefuzz: valid + invalid initial, short edge, unknown state, unreachable + dead-end
        sf_ok = siblings_mod.bridge_statefuzz_verify(["s0", "s1"], [["s0", "s1"]], "s0", force_fallback=True)
        self.assertTrue(sf_ok["valid"])
        self.assertEqual(sf_ok["dead_end_states"], ["s1"])

        sf_bad = siblings_mod.bridge_statefuzz_verify(
            ["s0", "s1"],
            [["only_one"], ["s0", "ghost"]],
            "missing_init",
            force_fallback=True,
        )
        self.assertFalse(sf_bad["valid"])
        self.assertEqual(len(sf_bad["errors"]), 3)


if __name__ == "__main__":
    unittest.main()
