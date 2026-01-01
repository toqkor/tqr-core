"""Comprehensive coverage tests for tqr.server modules and Workbench UI shell.

Targets:
- tqr.server.__init__ (lazy exports and AttributeError)
- tqr.server.agy_bridge (status, sessions, budgets, hooks telemetry, sync)
- tqr.server.storage_sqlite (ControlPlaneStorage WAL durability and edge cases)
- tqr.server.workbench_ui (URL/asset sanitization, rings, icons, HTML + JS syntax)
- tqr.server.readiness (Agent Card, RFC 9727 catalog, SEP-1649 card, OAS 3.1.0)
- tqr.server.app (loopback Host/Origin/Referer guards, routers, and all core endpoints)
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.pack_manifest import PackInfo
from tqr.sdk.registry import PackRegistry
from tqr.server import agy_bridge, storage_sqlite, workbench_ui

try:
    import fastapi as _fastapi  # noqa: F401
    import httpx as _httpx  # noqa: F401
    from fastapi import APIRouter
    from fastapi.testclient import TestClient

    _HAS_FASTAPI = True
except ImportError:
    _HAS_FASTAPI = False
    APIRouter = None  # type: ignore[assignment,misc]
    TestClient = None  # type: ignore[assignment,misc]


def _write_isolated_workspace(
    root: Path,
    *,
    slug: str = "tqr",
    display_name: str = "Demo",
    enabled_batteries: list[str] | None = None,
    packs_search_paths: list[Path] | None = None,
    write_config_toml: bool = True,
) -> tuple[Path, TqrConfig]:
    """Create an isolated flat-XDG workspace under `root` with zero live host mutations."""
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
        data_dir / "workflows",
        data_dir / "vaults",
        data_dir / "plugins",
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

    search_list = (
        packs_search_paths
        if packs_search_paths is not None
        else [packs_dir / "batteries", packs_dir / "public", packs_dir / "private"]
    )
    batteries = enabled_batteries if enabled_batteries is not None else ["battery-sdd"]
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
            accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "{slug}-pack/v1"]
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
    if not write_config_toml:
        (cfg_dir / "config.toml").unlink()
    return cfg_dir, config


def _create_clean_plugin_dir(
    parent: Path,
    name: str = "demo-pack",
    *,
    version: str = "1.0.0",
    tier: str = "public",
) -> Path:
    """Create a minimal clean-room harness-pack/v1.1 plugin directory on disk."""
    plugin_dir = parent / name
    plugin_dir.mkdir(parents=True, exist_ok=True)
    mod_name = name.replace("-", "_") + "_plugin"
    (plugin_dir / "pack.toml").write_text(
        textwrap.dedent(
            f"""\
            pack_protocol = "harness-pack/v1.1"
            name = "{name}"
            version = "{version}"
            tier = "{tier}"
            entry_module = "{mod_name}:DemoPackPlugin"
            description = "Clean-room synthetic plugin for server tests."
            """
        ),
        encoding="utf-8",
    )
    (plugin_dir / f"{mod_name}.py").write_text(
        textwrap.dedent(
            f"""\
            from __future__ import annotations

            from typing import Any

            from tqr.sdk.hookspecs import hookimpl


            class DemoPackPlugin:
                @hookimpl
                def register_workflows(self) -> list[dict[str, Any]]:
                    return [{{"id": "{name}-wf", "source": "{name}"}}]
            """
        ),
        encoding="utf-8",
    )
    return plugin_dir


# ===========================================================================
# 1. tqr.server.__init__ lazy exports
# ===========================================================================


class TestServerInitExports(unittest.TestCase):
    """Verify lazy __getattr__ exports and __all__ in tqr.server."""

    def test_lazy_ui_exports_all_and_missing_attr(self) -> None:
        import tqr.server as server_pkg

        expected = {
            "CORE_API_ROUTES",
            "WorkbenchView",
            "collect_workbench_views",
            "create_app",
            "render_workbench_html",
            "sanitize_url",
        }
        self.assertEqual(set(server_pkg.__all__), expected)

        for name in (
            "WorkbenchView",
            "collect_workbench_views",
            "render_workbench_html",
            "sanitize_url",
        ):
            self.assertIs(getattr(server_pkg, name), getattr(workbench_ui, name))

        with self.assertRaises(AttributeError):
            _ = server_pkg.nonexistent_server_symbol

    @unittest.skipUnless(_HAS_FASTAPI, "fastapi and httpx required")
    def test_lazy_app_exports(self) -> None:
        import tqr.server as server_pkg
        from tqr.server import app as app_mod

        self.assertIs(server_pkg.CORE_API_ROUTES, app_mod.CORE_API_ROUTES)
        self.assertIs(server_pkg.create_app, app_mod.create_app)
        self.assertIn("/health", server_pkg.CORE_API_ROUTES)
        self.assertTrue(callable(server_pkg.create_app))


# ===========================================================================
# 2. tqr.server.agy_bridge
# ===========================================================================


class TestAgyBridgeCoverage(unittest.TestCase):
    """Cover every branch and error path in tqr.server.agy_bridge."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tqr-agy-bridge-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        _, self.config = _write_isolated_workspace(self.root, slug="demo", display_name="Demo")
        self.registry = PackRegistry(config=self.config)

    def test_protected_host_file_filter_and_default_agy_root(self) -> None:
        for secret_name in (
            "antigravity-oauth-token",
            "api_token.json",
            "my_secret.txt",
            "db_credential.md",
            "user_passwd.txt",
            "vault_password.md",
            "ssh_private_key",
            "local.env",
            "tls.key",
            "cert.pem",
            "bundle.p12",
        ):
            self.assertTrue(agy_bridge._is_protected_host_file(Path(secret_name)))

        self.assertFalse(agy_bridge._is_protected_host_file(Path("walkthrough.md")))

        explicit = self.root / "custom-agy"
        self.assertEqual(agy_bridge._default_agy_root(self.config, agy_root=explicit), explicit)

        derived = agy_bridge._default_agy_root(self.config, agy_root=None)
        self.assertEqual(derived, self.root / "home" / ".gemini" / "antigravity-cli")

        # When config_dir parent is NOT named ".config", falls back to Path.home().
        alt_dir = self.root / "flat-cfg" / "demo"
        alt_dir.mkdir(parents=True, exist_ok=True)
        alt_cfg = self.config
        orig_cfg_dir = alt_cfg.config_dir
        try:
            alt_cfg.config_dir = alt_dir
            with mock.patch.object(Path, "home", return_value=self.root / "mock-home"):
                self.assertEqual(
                    agy_bridge._default_agy_root(alt_cfg, agy_root=None),
                    self.root / "mock-home" / ".gemini" / "antigravity-cli",
                )
        finally:
            alt_cfg.config_dir = orig_cfg_dir

    def test_resolve_active_plugin_dir_staged_and_live_fallback(self) -> None:
        slug = self.config.identity.slug
        agy_root = self.root / "agy-host" / "antigravity-cli"
        agy_root.mkdir(parents=True, exist_ok=True)

        # Neither staged nor live exists -> returns staged path.
        staged = self.config.data_dir / "host-adapters" / "agy-plugin" / slug
        self.assertEqual(agy_bridge._resolve_active_plugin_dir(self.config, agy_root=agy_root), staged)

        # Live plugin dir exists when staged does not -> returns live dir (line 66).
        live_dir = agy_root.parent / "config" / "plugins" / slug
        live_dir.mkdir(parents=True, exist_ok=True)
        self.assertEqual(agy_bridge._resolve_active_plugin_dir(self.config, agy_root=agy_root), live_dir)

        # Staged dir exists -> takes precedence over live dir (line 62).
        staged.mkdir(parents=True, exist_ok=True)
        self.assertEqual(agy_bridge._resolve_active_plugin_dir(self.config, agy_root=agy_root), staged)

    def test_introspect_agy_status_manifest_hooks_errors_and_cli_probe(self) -> None:
        slug = self.config.identity.slug
        staged = self.config.data_dir / "host-adapters" / "agy-plugin" / slug
        staged.mkdir(parents=True, exist_ok=True)
        agy_root = self.root / "agy-status-root"
        brain_dir = agy_root / "brain"
        (brain_dir / "conv-1").mkdir(parents=True, exist_ok=True)
        (brain_dir / ".hidden").mkdir(parents=True, exist_ok=True)

        # Valid plugin.json dict + hooks.json + mcp_config.json + agy CLI found.
        manifest = staged / "plugin.json"
        hooks = staged / "hooks.json"
        mcp = staged / "mcp_config.json"
        manifest.write_text(json.dumps({"name": slug, "version": "1.0.0"}), encoding="utf-8")
        hooks.write_text(json.dumps({"hooks": {"PreToolUse": []}}), encoding="utf-8")
        mcp.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")

        with mock.patch.object(agy_bridge.shutil, "which", return_value="/usr/local/bin/agy"):
            status = agy_bridge.introspect_agy_status(
                self.config, self.registry, agy_root=agy_root
            )
        self.assertTrue(status["ok"])
        self.assertTrue(status["agy_cli_available"])
        self.assertEqual(status["agy_cli_path"], "/usr/local/bin/agy")
        self.assertTrue(status["plugin_staged"])
        self.assertEqual(status["plugin_manifest"]["name"], slug)
        self.assertTrue(status["hooks_present"])
        self.assertGreater(status["hooks_chars"], 0)
        self.assertTrue(status["hooks_within_ceiling"])
        self.assertTrue(status["mcp_config_present"])
        self.assertEqual(status["brain_sessions_count"], 1)
        self.assertTrue(status["oauth_token_untouched"])

        # Corrupt plugin.json + OSError reading hooks.json + missing agy binary.
        manifest.write_text("{invalid json", encoding="utf-8")
        orig_read_text = Path.read_text

        def _failing_hooks_read(path_obj: Path, *args: Any, **kwargs: Any) -> str:
            if path_obj.name == "hooks.json":
                raise OSError("simulated hooks read error")
            return orig_read_text(path_obj, *args, **kwargs)

        with (
            mock.patch.object(agy_bridge.shutil, "which", return_value=None),
            mock.patch.object(Path, "read_text", _failing_hooks_read),
        ):
            status_err = agy_bridge.introspect_agy_status(
                self.config, self.registry, agy_root=agy_root
            )
        self.assertFalse(status_err["agy_cli_available"])
        self.assertEqual(status_err["plugin_manifest"], {})
        self.assertEqual(status_err["hooks_chars"], 0)

        # Non-dict JSON in plugin.json -> plugin_manifest stays {}.
        manifest.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
        status_list = agy_bridge.introspect_agy_status(
            self.config, self.registry, agy_root=agy_root
        )
        self.assertEqual(status_list["plugin_manifest"], {})

    def test_extract_markdown_title_heading_no_heading_and_oserror(self) -> None:
        md_heading = self.root / "with_heading.md"
        md_heading.write_text("\n##   Demo Architecture Plan  \nBody text\n", encoding="utf-8")
        self.assertEqual(agy_bridge._extract_markdown_title(md_heading), "Demo Architecture Plan")

        md_plain = self.root / "plain_notes.md"
        md_plain.write_text("#\nNo markdown title here\nOnly plain lines.\n", encoding="utf-8")
        self.assertEqual(agy_bridge._extract_markdown_title(md_plain), "plain_notes")

        missing_md = self.root / "does_not_exist.md"
        self.assertEqual(agy_bridge._extract_markdown_title(missing_md), "does_not_exist")

    def test_introspect_agy_sessions_missing_brain_and_full_edge_cases(self) -> None:
        # Missing brain/ directory -> early return (line 157).
        missing_root = self.root / "no-brain-root"
        missing_root.mkdir(parents=True, exist_ok=True)
        empty_res = agy_bridge.introspect_agy_sessions(self.config, agy_root=missing_root)
        self.assertFalse(empty_res["present"])
        self.assertEqual(empty_res["total"], 0)
        self.assertEqual(empty_res["sessions"], [])
        self.assertTrue(empty_res["oauth_token_untouched"])

        # Populated brain/ directory with every filter and OSError fallback branch.
        agy_root = self.root / "full-brain-root"
        brain_dir = agy_root / "brain"
        brain_dir.mkdir(parents=True, exist_ok=True)

        # Entries skipped at brain/ level: regular file, hidden dir, symlink dir, protected dir.
        (brain_dir / "stray_file.txt").write_text("skip", encoding="utf-8")
        (brain_dir / ".hidden-session").mkdir()
        (brain_dir / "oauth-protected-dir").mkdir()

        # Valid session with artifacts, hidden file, symlink, protected secret, and bad-stat child.
        sess_main = brain_dir / "conv-alpha"
        sess_main.mkdir()
        (brain_dir / "symlink-session").symlink_to(sess_main, target_is_directory=True)

        plan_md = sess_main / "implementation_plan.md"
        plan_md.write_text("# Clean Plan Title\nDetails.\n", encoding="utf-8")
        notes_md = sess_main / "notes.md"
        notes_md.write_text("Plain body without heading.\n", encoding="utf-8")
        (sess_main / "data.json").write_text('{"k": 1}\n', encoding="utf-8")
        (sess_main / ".secret_dot.md").write_text("# Hidden\n", encoding="utf-8")
        (sess_main / "alias_plan.md").symlink_to(plan_md)
        (sess_main / "antigravity-oauth-token").write_text("NEVER-READ", encoding="utf-8")
        (sess_main / "creds.env").write_text("SECRET=1", encoding="utf-8")
        bad_stat_child = sess_main / "unreadable_stat.md"
        bad_stat_child.write_text("# Stat Fail\n", encoding="utf-8")

        # Session whose dir stat fails (mtime -> 0.0 -> updated_at None) and iterdir fails.
        sess_err = brain_dir / "conv-err"
        sess_err.mkdir()

        orig_stat = Path.stat
        orig_iterdir = Path.iterdir

        def _patched_stat(path_obj: Path, *args: Any, **kwargs: Any) -> Any:
            if path_obj.name in {"conv-err", "unreadable_stat.md"} and not kwargs:
                # Only fail the inner stat() calls (not is_dir/is_file which pass follow_symlinks or are checked first).
                raise OSError("simulated stat failure")
            return orig_stat(path_obj, *args, **kwargs)

        def _patched_iterdir(path_obj: Path) -> Any:
            if path_obj.name == "conv-err":
                raise OSError("simulated iterdir failure")
            return orig_iterdir(path_obj)

        # Ensure is_dir() / is_file() still return True for our mock targets before stat() is called.
        orig_is_dir = Path.is_dir
        orig_is_file = Path.is_file
        orig_is_symlink = Path.is_symlink

        def _patched_is_dir(path_obj: Path) -> bool:
            if path_obj.name == "conv-err":
                return True
            return orig_is_dir(path_obj)

        def _patched_is_file(path_obj: Path) -> bool:
            if path_obj.name == "unreadable_stat.md":
                return True
            return orig_is_file(path_obj)

        def _patched_is_symlink(path_obj: Path) -> bool:
            if path_obj.name in {"conv-err", "unreadable_stat.md"}:
                return False
            return orig_is_symlink(path_obj)

        with (
            mock.patch.object(Path, "stat", _patched_stat),
            mock.patch.object(Path, "iterdir", _patched_iterdir),
            mock.patch.object(Path, "is_dir", _patched_is_dir),
            mock.patch.object(Path, "is_file", _patched_is_file),
            mock.patch.object(Path, "is_symlink", _patched_is_symlink),
        ):
            res = agy_bridge.introspect_agy_sessions(self.config, agy_root=agy_root, limit=10)

        self.assertTrue(res["present"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["returned"], 2)
        by_id = {s["conversation_id"]: s for s in res["sessions"]}
        self.assertIn("conv-alpha", by_id)
        self.assertIn("conv-err", by_id)

        alpha = by_id["conv-alpha"]
        self.assertEqual(alpha["title"], "Clean Plan Title")
        self.assertTrue(alpha["has_plan_summary"])
        art_names = {a["name"] for a in alpha["artifacts"]}
        self.assertIn("implementation_plan.md", art_names)
        self.assertIn("notes.md", art_names)
        self.assertNotIn("antigravity-oauth-token", art_names)
        self.assertNotIn("creds.env", art_names)
        self.assertNotIn(".secret_dot.md", art_names)
        self.assertNotIn("alias_plan.md", art_names)

        err_sess = by_id["conv-err"]
        self.assertIsNone(err_sess["updated_at"])
        self.assertEqual(err_sess["artifacts_count"], 0)

    def test_introspect_agy_budgets_overflow_valid_and_corrupt(self) -> None:
        overflow_path = self.config.data_dir / "skills_overflow_catalog.json"

        # Valid overflow JSON.
        overflow_path.write_text(json.dumps({"overflow_count": 12}), encoding="utf-8")
        budgets_ok = agy_bridge.introspect_agy_budgets(
            self.config, self.registry, mcp_tool_names=("demo_tool",)
        )
        self.assertEqual(budgets_ok["overflow_catalog_count"], 12)
        self.assertEqual(budgets_ok["active_profile"], self.config.active_profile)

        # Corrupt JSON fallback -> 0.
        overflow_path.write_text("{corrupt json", encoding="utf-8")
        budgets_corrupt = agy_bridge.introspect_agy_budgets(self.config, self.registry)
        self.assertEqual(budgets_corrupt["overflow_catalog_count"], 0)

        # Invalid int value -> ValueError fallback -> 0.
        overflow_path.write_text(json.dumps({"overflow_count": "not-an-int"}), encoding="utf-8")
        budgets_bad_int = agy_bridge.introspect_agy_budgets(self.config, self.registry)
        self.assertEqual(budgets_bad_int["overflow_catalog_count"], 0)

    def test_introspect_agy_hooks_telemetry_blank_corrupt_oserror_and_rollup(self) -> None:
        # Missing telemetry file -> 0 events.
        empty = agy_bridge.introspect_agy_hooks_telemetry(self.config)
        self.assertEqual(empty["total_events"], 0)
        self.assertEqual(empty["blocked_count"], 0)

        tel_path = self.config.state_dir / "hooks" / "telemetry.jsonl"
        tel_path.parent.mkdir(parents=True, exist_ok=True)
        tel_path.write_text(
            "\n"
            + "   \n"
            + json.dumps({"event": "PreToolUse", "tool": "run_command", "elapsed_ms": 12.5, "blocked": True})
            + "\n"
            + "{corrupt json line\n"
            + json.dumps([1, 2, 3])
            + "\n"
            + json.dumps({"event": "PostToolUse", "tool": "edit_file", "elapsed_ms": 4.0, "blocked": False})
            + "\n",
            encoding="utf-8",
        )
        rolled = agy_bridge.introspect_agy_hooks_telemetry(self.config, limit=50, window_secs=60.0)
        self.assertEqual(rolled["total_events"], 2)
        self.assertEqual(rolled["blocked_count"], 1)
        self.assertEqual(rolled["by_event"], {"PostToolUse": 1, "PreToolUse": 1})
        self.assertEqual(rolled["by_tool"], {"edit_file": 1, "run_command": 1})

        # OSError reading telemetry file -> graceful empty rollup.
        orig_read_text = Path.read_text

        def _fail_tel_read(path_obj: Path, *args: Any, **kwargs: Any) -> str:
            if path_obj.name == "telemetry.jsonl":
                raise OSError("unreadable telemetry")
            return orig_read_text(path_obj, *args, **kwargs)

        with mock.patch.object(Path, "read_text", _fail_tel_read):
            errored = agy_bridge.introspect_agy_hooks_telemetry(self.config)
        self.assertEqual(errored["total_events"], 0)

    def test_run_agy_sync_dry_run_and_staged_apply(self) -> None:
        dry_res = agy_bridge.run_agy_sync(
            self.config, self.registry, dry_run=True, apply_live_hosts=False
        )
        self.assertTrue(dry_res["ok"])
        self.assertEqual(dry_res["direction"], "tqr->agy")
        self.assertTrue(dry_res["dry_run"])
        self.assertFalse(dry_res["mutated"])

        live_staged = agy_bridge.run_agy_sync(
            self.config, self.registry, dry_run=False, apply_live_hosts=False
        )
        self.assertTrue(live_staged["ok"])
        self.assertFalse(live_staged["dry_run"])
        self.assertIn("counts", live_staged)


# ===========================================================================
# 3. tqr.server.storage_sqlite
# ===========================================================================


class TestControlPlaneStorageSqliteCoverage(unittest.TestCase):
    """Cover every method, migration, filter, conflict, and fallback in ControlPlaneStorage."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tqr-storage-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_legacy_work_orders_migration_and_corrupt_json_fallback(self) -> None:
        # 1. Valid legacy work-orders.json including non-dict item and fallback fields.
        state_a = self.root / "state-legacy-ok"
        state_a.mkdir(parents=True, exist_ok=True)
        (state_a / "work-orders.json").write_text(
            json.dumps(
                [
                    "ignored-non-dict",
                    {
                        "order_id": "WO-LEG-01",
                        "title": "Legacy Migration One",
                        "stage": "build",
                        "status": "queued",
                        "owner": "builder",
                    },
                    {"id": "WO-LEG-02", "stage": "verify", "status": "done"},
                    {"title": "Auto Numbered Legacy"},
                ]
            ),
            encoding="utf-8",
        )
        store_a = storage_sqlite.ControlPlaneStorage(state_a, slug="demo")
        orders = store_a.list_work_orders()
        order_ids = [o["order_id"] for o in orders]
        self.assertEqual(order_ids, ["WO-0004", "WO-LEG-01", "WO-LEG-02"])

        # Re-opening existing DB does NOT re-seed or fail.
        store_a2 = storage_sqlite.ControlPlaneStorage(state_a, slug="demo")
        self.assertEqual(len(store_a2.list_work_orders()), 3)

        # 2. Corrupt legacy work-orders.json is caught and ignored cleanly.
        state_b = self.root / "state-legacy-corrupt"
        state_b.mkdir(parents=True, exist_ok=True)
        (state_b / "work-orders.json").write_text("{corrupt json", encoding="utf-8")
        store_b = storage_sqlite.ControlPlaneStorage(state_b, slug="demo")
        self.assertEqual(store_b.list_work_orders(), [])

    def test_adrs_forge_orgs_and_forge_repos_crud_and_sync_blank_name(self) -> None:
        store = storage_sqlite.ControlPlaneStorage(self.root / "state-forge", slug="demo")

        # ADRs create + upsert conflict + ordered list.
        adr1 = store.create_adr(
            adr_id="ADR-001",
            title="Initial Title",
            status="proposed",
            decision="Initial decision",
        )
        self.assertEqual(adr1["adr_id"], "ADR-001")
        store.create_adr(
            adr_id="ADR-001",
            title="Updated Title",
            status="accepted",
            decision="Accepted decision",
        )
        adrs = store.list_adrs()
        self.assertEqual(len(adrs), 1)
        self.assertEqual(adrs[0]["title"], "Updated Title")
        self.assertEqual(adrs[0]["status"], "accepted")

        # Seeded default orgs + upsert conflict.
        orgs_initial = store.list_forge_orgs()
        self.assertEqual(len(orgs_initial), 3)
        store.upsert_forge_org(slug="demo-lab", visibility="public", role="sandbox")
        store.upsert_forge_org(slug="demo-lab", visibility="private", role="updated")
        org_map = {o["slug"]: o for o in store.list_forge_orgs()}
        self.assertEqual(org_map["demo-lab"]["visibility"], "private")
        self.assertEqual(org_map["demo-lab"]["role"], "updated")

        # sync_forge_repos skips blank names (line 343) and upserts valid ones.
        synced = store.sync_forge_repos(
            [
                {"name": "   ", "org": "demo-lab"},
                {
                    "name": "demo-repo",
                    "org": "demo-lab",
                    "path": "/tmp/demo-repo",
                    "has_git": True,
                    "has_factory_yaml": False,
                },
            ]
        )
        self.assertEqual(len(synced), 1)
        self.assertEqual(synced[0]["name"], "demo-repo")
        self.assertTrue(synced[0]["has_git"])

        # Explicit upsert_forge_repo updates existing record.
        updated_repo = store.upsert_forge_repo(
            name="demo-repo",
            org="demo-lab",
            path="/tmp/demo-repo-v2",
            has_git=True,
            has_factory_yaml=True,
        )
        self.assertTrue(updated_repo["has_factory_yaml"])
        persisted = store.sync_forge_repos([])
        self.assertEqual(persisted[0]["path"], "/tmp/demo-repo-v2")

    def test_work_orders_status_filter_auto_id_and_corrupt_payload_fallback(self) -> None:
        store = storage_sqlite.ControlPlaneStorage(self.root / "state-wo", slug="demo")

        # Auto-generated order_id (lines 471-473).
        wo1 = store.create_work_order(title="First Auto Order", status="queued", payload={"k": 1})
        self.assertEqual(wo1["order_id"], "WO-0001")
        wo2 = store.create_work_order(
            order_id="WO-CUSTOM",
            title="Second Done Order",
            stage="ship",
            status="done",
            owner="ops",
            payload={"k": 2},
        )
        self.assertEqual(wo2["order_id"], "WO-CUSTOM")

        # Status filter branch (line 423).
        queued = store.list_work_orders(status="queued")
        self.assertEqual([w["order_id"] for w in queued], ["WO-0001"])
        done = store.list_work_orders(status="done")
        self.assertEqual([w["order_id"] for w in done], ["WO-CUSTOM"])

        # Corrupt payload_json inside SQLite row falls back cleanly to {} (lines 437-438).
        with contextlib.closing(sqlite3.connect(str(store.db_path))) as conn, conn:
            conn.execute(
                "UPDATE factory_work_orders SET payload_json = ? WHERE order_id = ?",
                ("{broken-json", "WO-0001"),
            )
        reloaded = store.list_work_orders(status="queued")
        self.assertEqual(reloaded[0]["payload"], {})

    def test_andon_holds_auto_id_status_filter_and_resolve(self) -> None:
        store = storage_sqlite.ControlPlaneStorage(self.root / "state-andon", slug="demo")

        # Auto-generated hold_id (lines 542-544).
        hold = store.create_andon_hold(
            stage="qa", severity="critical", reason="Gate failure", status="active"
        )
        self.assertEqual(hold["hold_id"], "ANDON-0001")
        self.assertIsNone(hold["resolved_at"])
        self.assertEqual(len(store.list_andon_holds(status="active")), 1)
        self.assertEqual(len(store.list_andon_holds(status="resolved")), 0)

        # Resolve same hold via upsert.
        resolved = store.create_andon_hold(
            hold_id="ANDON-0001",
            stage="qa",
            severity="critical",
            reason="Verified green",
            status="resolved",
        )
        self.assertIsNotNone(resolved["resolved_at"])
        self.assertEqual(len(store.list_andon_holds(status="resolved")), 1)
        self.assertEqual(len(store.list_andon_holds()), 1)

    def test_enterprise_issues_status_filter_auto_id_and_upsert(self) -> None:
        store = storage_sqlite.ControlPlaneStorage(self.root / "state-issues", slug="demo")

        # Seeded ENT-0001 exists -> auto-generated next issue_id is ENT-0002 (lines 605-607).
        issue = store.create_enterprise_issue(
            title="Track server coverage",
            status="in_progress",
            priority="high",
            assignee="qa-bot",
            guild="reliability",
        )
        self.assertEqual(issue["issue_id"], "ENT-0002")

        # Status filter branch (line 575).
        open_issues = store.list_enterprise_issues(status="open")
        self.assertEqual([i["issue_id"] for i in open_issues], ["ENT-0001"])
        in_prog = store.list_enterprise_issues(status="in_progress")
        self.assertEqual([i["issue_id"] for i in in_prog], ["ENT-0002"])

        # Update existing issue via conflict upsert.
        store.create_enterprise_issue(issue_id="ENT-0002", title="Closed issue", status="closed")
        self.assertEqual(len(store.list_enterprise_issues(status="closed")), 1)

    def test_enterprise_ledger_hash_chain_limits_and_duplicate_conflict(self) -> None:
        store = storage_sqlite.ControlPlaneStorage(self.root / "state-ledger", slug="demo")

        initial = store.list_enterprise_ledger()
        self.assertEqual(len(initial), 1)
        genesis_hash = initial[0]["record_hash"]

        e2 = store.append_enterprise_ledger(
            account="ops.compute",
            kind="debit",
            amount_cents=2500,
            currency="USD",
            memo="GPU batch",
        )
        self.assertEqual(e2["entry_id"], "LED-0002")
        self.assertEqual(e2["prev_hash"], genesis_hash)

        e3 = store.append_enterprise_ledger(
            entry_id="LED-CUSTOM-01",
            account="ops.compute",
            kind="credit",
            amount_cents=500,
            memo="Refund",
        )
        self.assertEqual(e3["prev_hash"], e2["record_hash"])

        # Duplicate entry_id violates UNIQUE constraint.
        with self.assertRaises(sqlite3.IntegrityError):
            store.append_enterprise_ledger(
                entry_id="LED-CUSTOM-01",
                account="ops.compute",
                amount_cents=100,
            )

        # Bounded limit returns earliest N rows.
        self.assertEqual(len(store.list_enterprise_ledger(limit=2)), 2)

    def test_events_topic_filter_corrupt_payload_bounds_and_summary_wal(self) -> None:
        store = storage_sqlite.ControlPlaneStorage(self.root / "state-events", slug="demo")

        ev = store.append_event(
            topic="demo.build.complete",
            source="ci",
            severity="warn",
            payload={"duration_ms": 42},
        )
        self.assertEqual(ev["event_id"], "EVT-0002")

        # Topic filter branch (line 722).
        filtered = store.list_events(topic="demo.build.complete", limit=10)
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["payload"], {"duration_ms": 42})

        # Duplicate event_id violates UNIQUE constraint.
        with self.assertRaises(sqlite3.IntegrityError):
            store.append_event(event_id="EVT-0002", topic="dup.topic")

        # Corrupt payload_json in os_events row falls back to {} (lines 737-738).
        with contextlib.closing(sqlite3.connect(str(store.db_path))) as conn, conn:
            conn.execute(
                "UPDATE os_events SET payload_json = ? WHERE event_id = ?",
                ("{bad-event-json", "EVT-0002"),
            )
        corrupt_loaded = store.list_events(topic="demo.build.complete")
        self.assertEqual(corrupt_loaded[0]["payload"], {})

        # Bounded listing + WAL summary.
        self.assertEqual(len(store.list_events(limit=1)), 1)
        summary = store.summary()
        self.assertEqual(summary["journal_mode"], "wal")
        self.assertEqual(summary["counts"]["os_events"], 2)
        self.assertEqual(summary["counts"]["forge_orgs"], 3)
        self.assertEqual(summary["counts"]["enterprise_ledger"], 1)

    def test_readonly_or_invalid_db_path_raises_cleanly(self) -> None:
        blocker = self.root / "not_a_directory"
        blocker.write_text("file-blocking-mkdir", encoding="utf-8")
        with self.assertRaises((OSError, sqlite3.Error)):
            storage_sqlite.ControlPlaneStorage(blocker / "nested", slug="demo")


# ===========================================================================
# 4. tqr.server.workbench_ui
# ===========================================================================


class TestWorkbenchUiCoverage(unittest.TestCase):
    """Cover every sanitizer, ring, icon, asset enqueue, HTML, and JS syntax branch."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tqr-workbench-ui-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        _, self.config = _write_isolated_workspace(self.root, slug="demo", display_name="Demo")

    def test_sanitize_url_all_schemes_and_empty_relative(self) -> None:
        self.assertEqual(workbench_ui.sanitize_url(""), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("   "), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("javascript:alert(1)"), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("JAVASCRIPT:void(0)"), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("data:text/html,hi"), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("vbscript:msgbox(1)"), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("file:///etc/hosts"), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("relative/no-leading-slash"), "#forge/repos")
        self.assertEqual(workbench_ui.sanitize_url("ftp://example.com/a"), "#forge/repos")

        self.assertEqual(workbench_ui.sanitize_url("#view=factory"), "#view=factory")
        self.assertEqual(workbench_ui.sanitize_url("/api/v1/packs"), "/api/v1/packs")
        self.assertEqual(workbench_ui.sanitize_url("http://127.0.0.1:8010/os"), "http://127.0.0.1:8010/os")
        self.assertEqual(workbench_ui.sanitize_url("https://example.invalid/doc"), "https://example.invalid/doc")

    def test_parse_int_order_bool_and_invalid_values(self) -> None:
        self.assertEqual(workbench_ui._parse_int_order(42, 100), 42)
        self.assertEqual(workbench_ui._parse_int_order("15", 100), 15)
        self.assertEqual(workbench_ui._parse_int_order(True, 77), 77)
        self.assertEqual(workbench_ui._parse_int_order(False, 77), 77)
        self.assertEqual(workbench_ui._parse_int_order("bad-int", 88), 88)
        self.assertEqual(workbench_ui._parse_int_order(None, 99), 99)

    def test_normalize_pack_view_dataclass_dict_invalid_and_private_detection(self) -> None:
        # Non-dict / non-WorkbenchView returns None (line 119).
        self.assertIsNone(workbench_ui._normalize_pack_view("not-a-dict"))
        self.assertIsNone(workbench_ui._normalize_pack_view(123))

        # Dict with empty or invalid id returns None (line 122).
        self.assertIsNone(workbench_ui._normalize_pack_view({"id": ""}))
        self.assertIsNone(workbench_ui._normalize_pack_view({"id": "BAD ID!"}))

        # WorkbenchView instance with bad ID, empty source/label, dangerous URLs, private source.
        bad_wv = workbench_ui.WorkbenchView(
            id="INVALID ID!",
            label="",
            route="javascript:alert(1)",
            endpoint="data:text/plain,x",
            source="",
            description="desc",
            private_quarantined=False,
            order=True,  # type: ignore[arg-type]
        )
        norm_wv = workbench_ui._normalize_pack_view(
            bad_wv, private_sources=frozenset({"pack"})
        )
        self.assertIsNotNone(norm_wv)
        assert norm_wv is not None
        self.assertEqual(norm_wv.id, "pack-view")
        self.assertEqual(norm_wv.label, "INVALID ID!")
        self.assertEqual(norm_wv.source, "pack")
        self.assertEqual(norm_wv.route, "#forge/repos")
        self.assertEqual(norm_wv.endpoint, "#forge/repos")
        self.assertTrue(norm_wv.private_quarantined)
        self.assertEqual(norm_wv.order, 100)

        # WorkbenchView instance with valid ID and "(Private)" label detection.
        priv_wv = workbench_ui.WorkbenchView(
            id="local-demo",
            label="Local Demo (Private)",
            route="#view=local-demo",
            endpoint="/api/v1/packs/local-demo/status",
            source="local-demo",
            order=35,
        )
        norm_priv = workbench_ui._normalize_pack_view(priv_wv)
        assert norm_priv is not None
        self.assertEqual(norm_priv.id, "local-demo")
        self.assertTrue(norm_priv.private_quarantined)
        self.assertEqual(norm_priv.order, 35)

        # Dict with "(Private)" label and order coercion.
        dict_priv = workbench_ui._normalize_pack_view(
            {
                "id": "demo-priv",
                "label": "Demo Studio (Private)",
                "hash": "#view=demo-priv",
                "endpoint": "/api/v1/packs/demo-priv/info",
                "pack": "demo-priv",
                "order": "25",
            }
        )
        assert dict_priv is not None
        self.assertTrue(dict_priv.private_quarantined)
        self.assertEqual(dict_priv.order, 25)

    def test_classify_sidebar_ring_all_six_rings_and_icon_for_view_branches(self) -> None:
        cases = [
            (
                workbench_ui.WorkbenchView("forge-repos", "Forge", "#forge/repos", "/api/v1/forge/repos"),
                "cognitive-os",
                ("F", "blue"),
            ),
            (
                workbench_ui.WorkbenchView("factory", "Factory", "#view=factory", "/api/v1/factory/lines"),
                "delivery-factory",
                ("C", "cyan"),
            ),
            (
                workbench_ui.WorkbenchView("demo-maintenance", "Maint", "#demo-maintenance", "/api/v1/os/maintenance/summary"),
                "enterprise-ops",
                ("M", "amber"),
            ),
            (
                workbench_ui.WorkbenchView(
                    "local-demo-view",
                    "Local Demo",
                    "#view=local-demo",
                    "/api/v1/packs/local-demo/x",
                    source="local-demo",
                    private_quarantined=True,
                ),
                "private-studios",
                ("L", "amber"),
            ),
            (
                workbench_ui.WorkbenchView(
                    "bat-demo-view",
                    "Battery Demo",
                    "#view=bat-demo",
                    "/api/v1/packs/battery-demo/x",
                    source="battery-demo",
                ),
                "starter-batteries",
                ("B", "cyan"),
            ),
            (
                workbench_ui.WorkbenchView(
                    "demo-studio",
                    "Demo Studio",
                    "#view=demo-studio",
                    "/api/v1/packs/demo-pack/x",
                    source="demo-pack",
                ),
                "domain-studios",
                ("D", "blue"),
            ),
            (
                workbench_ui.WorkbenchView(
                    "symbol-only",
                    "---",
                    "#view=symbol-only",
                    "/api/v1/packs/demo-pack/y",
                    source="demo-pack",
                ),
                "domain-studios",
                ("D", "blue"),
            ),
            (
                workbench_ui.WorkbenchView(
                    "alpha-custom",
                    "Quantum Lab",
                    "#view=alpha-custom",
                    "/api/v1/packs/demo-pack/z",
                    source="demo-pack",
                ),
                "domain-studios",
                ("Q", "blue"),
            ),
        ]
        for view, expected_ring, expected_icon in cases:
            self.assertEqual(workbench_ui._classify_sidebar_ring(view), expected_ring)
            self.assertEqual(workbench_ui._icon_for_view(view), expected_icon)

    def test_brand_monogram_fallbacks_and_safe_json_escaping(self) -> None:
        self.assertEqual(workbench_ui._brand_monogram("Demo OS", "demo"), "D")
        self.assertEqual(workbench_ui._brand_monogram("Atlas OS", "---"), "A")
        self.assertEqual(workbench_ui._brand_monogram("!!!", "---"), "O")

        escaped = workbench_ui._safe_json_for_script({"x": "</script>&<tag>"})
        self.assertNotIn("</script>", escaped)
        self.assertIn("\\u003c/script\\u003e", escaped)
        self.assertIn("\\u0026", escaped)

    def test_validate_pack_asset_url_all_rejection_and_accept_branches(self) -> None:
        active = {"demo-theme"}
        rejected = [
            123,
            None,
            "",
            "   ",
            "https://cdn.example.invalid/theme.css",
            "http://cdn.example.invalid/theme.css",
            "javascript:alert(1)",
            "data:text/css,body{}",
            "vbscript:x",
            "file:///etc/passwd",
            "//cdn.example.invalid/theme.css",
            "/api/v1/packs/demo-theme/../escape.css",
            "/api/v1/packs/demo-theme/bad\\slash.css",
            "/api/v1/packs/demo-theme/bad<tag>.css",
            "/api/v1/packs/demo-theme/bad'quote.css",
            "/api/v1/packs/other-pack/style.css",
            "/api/v1/packs/demo-theme/",
            "/api/v1/packs/demo-theme/has space.css",
        ]
        for candidate in rejected:
            self.assertIsNone(
                workbench_ui._validate_pack_asset_url(candidate, "demo-theme", active),
                f"Expected rejection for {candidate!r}",
            )

        # Inactive pack rejected.
        self.assertIsNone(
            workbench_ui._validate_pack_asset_url(
                "/api/v1/packs/inactive-pack/a.css", "inactive-pack", active
            )
        )

        # Valid asset URL accepted.
        valid_url = "/api/v1/packs/demo-theme/assets/theme.css"
        self.assertEqual(
            workbench_ui._validate_pack_asset_url(valid_url, "demo-theme", active),
            valid_url,
        )

    def test_resolve_enqueued_workbench_assets_nondict_inactive_string_and_priority(self) -> None:
        reg = PackRegistry(config=self.config)
        active = {"demo-theme"}
        fake_entries = [
            "not-a-dict-entry",
            {
                "pack": "inactive-pack",
                "stylesheets": ["/api/v1/packs/inactive-pack/skip.css"],
                "module_scripts": ["/api/v1/packs/inactive-pack/skip.js"],
            },
            {
                "pack": "demo-theme",
                "stylesheets": [
                    "/api/v1/packs/demo-theme/plain.css",
                    {"href": "/api/v1/packs/demo-theme/late.css", "priority": 50},
                    {"href": "/api/v1/packs/demo-theme/early.css", "priority": 5},
                    {"href": "/api/v1/packs/demo-theme/plain.css", "priority": 2},
                    "https://evil.example/cdn.css",
                ],
                "module_scripts": [
                    "/api/v1/packs/demo-theme/plain.js",
                    {"src": "/api/v1/packs/demo-theme/late.js", "priority": 50},
                    {"src": "/api/v1/packs/demo-theme/early.js", "priority": 5},
                    "/api/v1/packs/demo-theme/../bad.js",
                ],
            },
        ]
        with mock.patch.object(workbench_ui, "collect_workbench_assets", return_value=fake_entries):
            css, js, sources = workbench_ui._resolve_enqueued_workbench_assets(reg, active)

        self.assertEqual(
            [href for _, _, href in css],
            [
                "/api/v1/packs/demo-theme/plain.css",
                "/api/v1/packs/demo-theme/early.css",
                "/api/v1/packs/demo-theme/late.css",
            ],
        )
        self.assertEqual(
            [src for _, _, src in js],
            [
                "/api/v1/packs/demo-theme/early.js",
                "/api/v1/packs/demo-theme/plain.js",
                "/api/v1/packs/demo-theme/late.js",
            ],
        )
        self.assertEqual(sources, ["demo-theme"])

    def test_collect_views_dedup_render_html_assets_priority_and_node_js_syntax(self) -> None:
        reg = PackRegistry(config=self.config)

        class _DemoThemePack:
            name = "demo-theme"
            version = "1.0.0"
            tier = "public"
            pack_protocol = "harness-pack/v1.1"
            private_quarantined = False

            @hookimpl
            def register_workbench_views(self) -> list[Any]:
                return [
                    {"id": ""},  # normalized -> None (hits line 278)
                    {"id": "forge-repos", "label": "Dup Core"},  # already in seen_ids (hits line 278)
                    {
                        "id": "demo-theme-studio",
                        "label": "Demo Theme Studio",
                        "route": "#view=demo-theme-studio",
                        "endpoint": "/api/v1/packs/demo-theme/status",
                        "pack": "demo-theme",
                        "order": 35,
                    },
                ]

            @hookimpl
            def register_workbench_assets(self) -> dict[str, Any]:
                return {
                    "pack": "demo-theme",
                    "stylesheets": [
                        {"href": "https://cdn.example.invalid/blocked.css", "priority": 1},
                        {"href": "/api/v1/packs/demo-theme/../blocked.css", "priority": 2},
                        {"href": "/api/v1/packs/inactive-pack/blocked.css", "priority": 3},
                        {"href": "/api/v1/packs/demo-theme/assets/prio50.css", "priority": 50},
                        {"href": "/api/v1/packs/demo-theme/assets/prio10.css", "priority": 10},
                    ],
                    "module_scripts": [
                        {"src": "https://cdn.example.invalid/blocked.js", "priority": 1},
                        {"src": "/api/v1/packs/demo-theme/ui/prio50.js", "priority": 50},
                        {"src": "/api/v1/packs/demo-theme/ui/prio10.js", "priority": 10},
                    ],
                }

        reg.register_plugin(_DemoThemePack())
        views = workbench_ui.collect_workbench_views(self.config, reg)
        view_ids = [v.id for v in views]
        self.assertIn("demo-theme-studio", view_ids)
        self.assertEqual(view_ids.count("forge-repos"), 1)

        rendered = workbench_ui.render_workbench_html(self.config, reg)
        self.assertIn("PUBLIC CLEAN-ROOM", rendered)
        self.assertNotIn("blocked.css", rendered)
        self.assertNotIn("blocked.js", rendered)

        pos_css_10 = rendered.index("/api/v1/packs/demo-theme/assets/prio10.css")
        pos_css_50 = rendered.index("/api/v1/packs/demo-theme/assets/prio50.css")
        self.assertLess(pos_css_10, pos_css_50)

        pos_js_10 = rendered.index("/api/v1/packs/demo-theme/ui/prio10.js")
        pos_js_50 = rendered.index("/api/v1/packs/demo-theme/ui/prio50.js")
        self.assertLess(pos_js_10, pos_js_50)

        # Verify inline workbench JavaScript passes `node --check`.
        scripts = [
            block.strip()
            for block in re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", rendered, flags=re.DOTALL)
            if block.strip()
        ]
        self.assertGreaterEqual(len(scripts), 1)
        node_bin = shutil.which("node")
        if node_bin:
            js_file = self.root / "workbench_inline.js"
            js_file.write_text("\n;\n".join(scripts), encoding="utf-8")
            proc = subprocess.run(
                [node_bin, "--check", str(js_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"node --check failed: {proc.stderr}")


# ===========================================================================
# 5. tqr.server.readiness
# ===========================================================================


@unittest.skipUnless(_HAS_FASTAPI, "fastapi and httpx required")
class TestReadinessDocumentsCoverage(unittest.TestCase):
    """Verify RFC 9727, A2A agent card, SEP-1649 server card, and OAS 3.1.0 builders."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tqr-readiness-")
        self.addCleanup(self._tmp.cleanup)
        _, self.config = _write_isolated_workspace(Path(self._tmp.name), slug="demo", display_name="Demo")
        self.registry = PackRegistry(config=self.config)

    def test_readiness_agent_card_api_catalog_mcp_card_and_oas31(self) -> None:
        from tqr.mcp.server import create_mcp_server
        from tqr.server import app as app_mod
        from tqr.server import readiness

        mcp_server = create_mcp_server(config=self.config, registry=self.registry)
        app = app_mod.create_app(config=self.config, registry=self.registry)

        self.assertIn("ai-train=no", readiness.CONTENT_SIGNAL_HEADER)
        self.assertIn("api-catalog", readiness.LINK_DISCOVERY_HEADER)

        card = readiness.build_agent_card(self.config, self.registry, mcp_server)
        self.assertEqual(card["slug"], "demo")
        self.assertEqual(card["protocols"]["openapi_version"], "3.1.0")
        self.assertIn("mcp_http", card["endpoints"])

        catalog = readiness.build_api_catalog(self.config)
        self.assertIn("linkset", catalog)
        self.assertEqual(len(catalog["linkset"]), 1)
        self.assertTrue(catalog["linkset"][0]["anchor"].endswith("/api/v1"))

        mcp_card = readiness.build_mcp_server_card(self.config, mcp_server)
        self.assertEqual(mcp_card["transport"]["type"], "streamable-http")
        self.assertEqual(mcp_card["authentication"]["header"], "X-TQR-Capability-Token")

        oas = readiness.build_oas31_document(app, self.config)
        self.assertEqual(oas["openapi"], "3.1.0")
        self.assertEqual(oas["jsonSchemaDialect"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIn("Demo Cognitive OS", oas["info"]["title"])


# ===========================================================================
# 6. tqr.server.app helpers & dynamic pack router mounting
# ===========================================================================


@unittest.skipUnless(_HAS_FASTAPI, "fastapi and httpx required")
class TestServerAppHelpersAndRoutersCoverage(unittest.TestCase):
    """Cover pure helpers and all _mount_pack_routers descriptor variants in app.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tqr-app-helpers-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        _, self.config = _write_isolated_workspace(self.root, slug="demo", display_name="Demo")

    def test_pure_helpers_host_generations_wal_receipt_repos_and_hook_dicts(self) -> None:
        from tqr.server import app as app_mod

        # _extract_host_without_port (lines 353, 355-358, 360)
        self.assertEqual(app_mod._extract_host_without_port(""), "")
        self.assertEqual(app_mod._extract_host_without_port("   "), "")
        self.assertEqual(app_mod._extract_host_without_port("[::1]:8010"), "::1")
        self.assertEqual(app_mod._extract_host_without_port("[::1"), "[::1")
        self.assertEqual(app_mod._extract_host_without_port("127.0.0.1:8010"), "127.0.0.1")
        self.assertEqual(app_mod._extract_host_without_port("LOCALHOST"), "localhost")

        # _list_generations (lines 375-378, 383-391, 396-398)
        state_dir = self.config.state_dir
        gens_dir = state_dir / "generations"
        (gens_dir / "tmp-staging").mkdir(parents=True, exist_ok=True)
        (gens_dir / "stray.txt").write_text("ignore", encoding="utf-8")
        gen1 = gens_dir / "gen-0001"
        gen1.mkdir(parents=True, exist_ok=True)
        (gen1 / "manifest.json").write_text(
            json.dumps({"created_at": "2026-01-01T00:00:00Z", "merkle_root": "abc", "profile": "default"}),
            encoding="utf-8",
        )
        gen2 = gens_dir / "gen-0002"
        gen2.mkdir(parents=True, exist_ok=True)
        (gen2 / "manifest.json").write_text("{corrupt", encoding="utf-8")
        current_link = state_dir / "current"
        current_link.symlink_to(gen1)

        listed = app_mod._list_generations(state_dir)
        self.assertEqual(listed["current"], "gen-0001")
        self.assertEqual(listed["total"], 2)
        by_id = {g["id"]: g for g in listed["generations"]}
        self.assertTrue(by_id["gen-0001"]["active"])
        self.assertEqual(by_id["gen-0001"]["manifest"]["merkle_root"], "abc")
        self.assertTrue(by_id["gen-0002"]["manifest"]["unreadable"])

        # current_link.resolve() raising OSError -> current is None (lines 377-378).
        orig_resolve = Path.resolve

        def _fail_current_resolve(path_obj: Path, *args: Any, **kwargs: Any) -> Path:
            if path_obj.name == "current":
                raise OSError("broken symlink loop")
            return orig_resolve(path_obj, *args, **kwargs)

        with mock.patch.object(Path, "resolve", _fail_current_resolve):
            broken = app_mod._list_generations(state_dir)
        self.assertIsNone(broken["current"])

        # _count_wal_entries (lines 413-417)
        wal_path = state_dir / "wal.jsonl"
        wal_path.write_text('{"seq":1}\n\n{"seq":2}\n', encoding="utf-8")
        self.assertEqual(app_mod._count_wal_entries(state_dir), 2)
        orig_open = Path.open

        def _fail_wal_open(path_obj: Path, *args: Any, **kwargs: Any) -> Any:
            if path_obj.name == "wal.jsonl":
                raise OSError("wal unreadable")
            return orig_open(path_obj, *args, **kwargs)

        with mock.patch.object(Path, "open", _fail_wal_open):
            self.assertEqual(app_mod._count_wal_entries(state_dir), 0)

        # _read_install_receipt (lines 424-427, 435-437)
        receipt_path = state_dir / "install-receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "tx_id": "tx-1",
                    "generation": "gen-0001",
                    "slug": "demo",
                    "created_at": "2026-01-01T00:00:00Z",
                    "merkle_root": "abc",
                    "wal_entries": 2,
                }
            ),
            encoding="utf-8",
        )
        receipt = app_mod._read_install_receipt(state_dir)
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual(receipt["tx_id"], "tx-1")

        receipt_path.write_text(json.dumps(["not-a-dict"]), encoding="utf-8")
        self.assertIsNone(app_mod._read_install_receipt(state_dir))

        receipt_path.write_text("{bad-json", encoding="utf-8")
        self.assertIsNone(app_mod._read_install_receipt(state_dir))

        # _discover_umbrella_repos (lines 444, 465, 473)
        pub_pack = _create_clean_plugin_dir(
            self.config.packs_dir / "public", "demo-public-pack", tier="public"
        )
        _create_clean_plugin_dir(
            self.config.packs_dir / "private", "local-demo-pack", tier="private"
        )
        # Non-dir file inside search path -> hits line 473.
        (self.config.packs_dir / "public" / "README.txt").write_text("file", encoding="utf-8")
        # Include a missing search path (hits line 465) and duplicate search path (hits seen check line 473).
        self.config.packs_search_paths = (
            self.root / "missing-packs-dir",
            self.config.packs_dir / "public",
            self.config.packs_dir / "public",
            self.config.packs_dir / "private",
        )
        repos = app_mod._discover_umbrella_repos(self.config)
        repo_names = {r["name"] for r in repos}
        self.assertIn(pub_pack.name, repo_names)
        self.assertIn("local-demo-pack", repo_names)

        # Missing umbrella_src_dir -> [] (line 444).
        orig_umbrella = self.config.umbrella_src_dir
        try:
            self.config.umbrella_src_dir = self.root / "does-not-exist-umbrella"
            self.assertEqual(app_mod._discover_umbrella_repos(self.config), [])
        finally:
            self.config.umbrella_src_dir = orig_umbrella

        # _collect_hook_dicts & _to_jsonable (lines 492, 497-498)
        @dataclass
        class _SampleDc:
            label: str
            location: Path
            tags: tuple[str, ...]

        collected = app_mod._collect_hook_dicts(
            [
                None,
                [],
                [_SampleDc(label="dc-item", location=Path("/tmp/x"), tags=("a", "b"))],
                {"k": Path("/tmp/y")},
            ]
        )
        self.assertEqual(len(collected), 2)
        self.assertEqual(collected[0]["label"], "dc-item")
        self.assertEqual(collected[0]["location"], "/tmp/x")
        self.assertEqual(collected[0]["tags"], ["a", "b"])
        self.assertEqual(collected[1]["k"], "/tmp/y")

    def test_mount_pack_routers_tuple_dict_prefixed_tagged_empty_and_invalid(self) -> None:
        from tqr.server import app as app_mod

        reg = PackRegistry(config=self.config)

        class _EmptyRouterPack:
            name = "demo-empty-router"
            version = "1.0.0"
            tier = "public"
            pack_protocol = "harness-pack/v1.1"

            @hookimpl
            def register_fastapi_routers(self) -> list[Any]:
                return []  # hits line 515 (if not batch: continue)

        class _MultiVariantRouterPack:
            name = "demo-routers"
            version = "1.0.0"
            tier = "public"
            pack_protocol = "harness-pack/v1.1"

            @hookimpl
            def register_fastapi_routers(self) -> list[Any]:
                r_tuple = APIRouter()

                @r_tuple.get("/ping")
                def _t_ping() -> dict[str, Any]:
                    return {"variant": "tuple"}

                r_dict = APIRouter()

                @r_dict.get("/ping")
                def _d_ping() -> dict[str, Any]:
                    return {"variant": "dict"}

                r_prefixed = APIRouter(prefix="/api/v1/packs/demo-prefixed")

                @r_prefixed.get("/ping")
                def _p_ping() -> dict[str, Any]:
                    return {"variant": "prefixed"}

                r_tagged = APIRouter(tags=["demo_tagged"])

                @r_tagged.get("/ping")
                def _tag_ping() -> dict[str, Any]:
                    return {"variant": "tagged"}

                r_bad = APIRouter()

                @r_bad.get("/never")
                def _bad_ping() -> dict[str, Any]:
                    return {"variant": "bad"}

                return [
                    ("demo-tuple", r_tuple),
                    {"pack": "demo-dict", "router": r_dict},
                    r_prefixed,
                    r_tagged,
                    ("INVALID SLUG!!!", r_bad),
                    "not-a-router",
                ]

        reg.register_plugin(_EmptyRouterPack())
        reg.register_plugin(_MultiVariantRouterPack())
        app = app_mod.create_app(config=self.config, registry=reg)
        client = TestClient(app)

        self.assertEqual(client.get("/api/v1/packs/demo-tuple/ping").json(), {"variant": "tuple"})
        self.assertEqual(client.get("/api/v1/packs/demo-dict/ping").json(), {"variant": "dict"})
        self.assertEqual(client.get("/api/v1/packs/demo-prefixed/ping").json(), {"variant": "prefixed"})
        self.assertEqual(client.get("/api/v1/packs/demo-tagged/ping").json(), {"variant": "tagged"})
        mounted_names = {m["pack"] for m in app.state.mounted_pack_routers}
        self.assertEqual(
            mounted_names, {"demo-tuple", "demo-dict", "demo-prefixed", "demo-tagged"}
        )


# ===========================================================================
# 7. tqr.server.app security guards and full endpoint suite
# ===========================================================================


@unittest.skipUnless(_HAS_FASTAPI, "fastapi and httpx required")
class TestServerAppSecurityAndEndpointsCoverage(unittest.TestCase):
    """Test Host/CSRF guards and every core GET/POST/DELETE endpoint in app.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tqr-app-e2e-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.cfg_dir, self.config = _write_isolated_workspace(
            self.root, slug="tqr", display_name="Demo"
        )
        self.agy_root = self.root / "agy-isolated"
        (self.agy_root / "brain" / "conv-demo").mkdir(parents=True, exist_ok=True)
        (self.agy_root / "brain" / "conv-demo" / "task.md").write_text(
            "# Demo Session\nBody.\n", encoding="utf-8"
        )
        self.registry = PackRegistry(config=self.config)
        self.app = self._make_app()
        self.client = TestClient(self.app)

    def _make_app(
        self,
        *,
        config: TqrConfig | None = None,
        registry: PackRegistry | None = None,
        capability_token: str | None = "",
    ) -> Any:
        from tqr.server import app as app_mod

        return app_mod.create_app(
            config=config if config is not None else self.config,
            registry=registry if registry is not None else self.registry,
            capability_token=capability_token,
            agy_root=self.agy_root,
        )

    def test_loopback_host_guard_and_csrf_origin_referer_all_mutating_routes(self) -> None:
        # Non-loopback Host rejected -> 403; loopback hosts accepted -> 200.
        self.assertEqual(
            self.client.get("/health", headers={"Host": "evil.example.com"}).status_code, 403
        )
        self.assertEqual(
            self.client.get("/health", headers={"Host": "127.0.0.1:8010"}).status_code, 200
        )
        self.assertEqual(
            self.client.get("/health", headers={"Host": "[::1]:8010"}).status_code, 200
        )

        # Cross-origin Origin blocked with 403 on every mutating POST route.
        mutating_cases: list[tuple[str, dict[str, Any]]] = [
            ("/api/v1/plugins/install", {"source": "demo-pack", "dry_run": True}),
            ("/api/v1/plugins/demo/activate", {"dry_run": True}),
            ("/api/v1/plugins/demo/deactivate", {"dry_run": True}),
            ("/api/v1/plugins/demo/uninstall", {"dry_run": True}),
            ("/api/v1/plugins/update", {"all_plugins": True, "dry_run": True}),
            ("/api/v1/os/events", {"topic": "demo.csrf", "source": "test", "severity": "info"}),
            ("/api/v1/forge/orgs", {"slug": "demo-org", "visibility": "public", "role": "custom"}),
            ("/api/v1/forge/repos", {"name": "demo-repo", "org": "demo-org"}),
            ("/api/v1/factory/work-orders", {"title": "Build Demo"}),
            ("/api/v1/factory/andon", {"stage": "qa", "reason": "Check hold"}),
            ("/api/v1/enterprise/issues", {"title": "Governance Check"}),
            ("/api/v1/enterprise/ledger", {"account": "ops.main", "amount_cents": 100}),
            ("/api/v1/agy/sync", {"dry_run": True, "apply_live_hosts": False}),
        ]
        for path, payload in mutating_cases:
            blocked = self.client.post(
                path, json=payload, headers={"Origin": "https://evil.example"}
            )
            self.assertEqual(blocked.status_code, 403, f"Expected 403 Origin block on {path}")

        # Cross-origin Referer (without Origin) blocked with 403 (lines 633-635).
        ref_blocked = self.client.post(
            "/api/v1/os/events",
            json={"topic": "demo.referer", "source": "test", "severity": "info"},
            headers={"Referer": "https://evil.example/form"},
        )
        self.assertEqual(ref_blocked.status_code, 403)
        self.assertIn("Referer", ref_blocked.json()["detail"])

        # Loopback Origin and loopback Referer are allowed.
        ok_origin = self.client.post(
            "/api/v1/os/events",
            json={"topic": "demo.loopback.origin", "source": "test", "severity": "info"},
            headers={"Origin": "http://127.0.0.1:8010"},
        )
        self.assertEqual(ok_origin.status_code, 200)

        ok_referer = self.client.post(
            "/api/v1/os/events",
            json={"topic": "demo.loopback.referer", "source": "test", "severity": "info"},
            headers={"Referer": "http://localhost:8010/os"},
        )
        self.assertEqual(ok_referer.status_code, 200)

    def test_well_known_openapi_and_sse_events_stream_headers(self) -> None:
        agent_resp = self.client.get("/.well-known/agent.json")
        self.assertEqual(agent_resp.status_code, 200)
        self.assertIn("Link", agent_resp.headers)
        self.assertIn("Content-Signal", agent_resp.headers)
        self.assertEqual(agent_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(agent_resp.json()["slug"], "tqr")

        cat_resp = self.client.get("/.well-known/api-catalog")
        self.assertEqual(cat_resp.status_code, 200)
        self.assertIn("application/linkset+json", cat_resp.headers["content-type"])
        self.assertIn("linkset", cat_resp.json())

        card_resp = self.client.get("/.well-known/mcp/server-card.json")
        self.assertEqual(card_resp.status_code, 200)
        self.assertEqual(card_resp.json()["transport"]["endpoint"], "/api/v1/mcp")

        oas_resp = self.client.get("/api/v1/openapi.json")
        self.assertEqual(oas_resp.status_code, 200)
        self.assertEqual(oas_resp.json()["openapi"], "3.1.0")

        sse_resp = self.client.get("/api/v1/events/stream?limit=5")
        self.assertEqual(sse_resp.status_code, 200)
        self.assertTrue(sse_resp.headers["content-type"].startswith("text/event-stream"))
        self.assertEqual(sse_resp.headers.get("cache-control"), "no-cache")
        self.assertEqual(sse_resp.headers.get("x-accel-buffering"), "no")
        self.assertIn("event: ready", sse_resp.text)
        self.assertIn("event: spine", sse_resp.text)
        self.assertIn("event: heartbeat", sse_resp.text)

    def test_mcp_http_endpoints_v1_and_legacy_parse_error_notification_session(self) -> None:
        # GET & DELETE on both /mcp (lines 741, 745) and /api/v1/mcp.
        for path in ("/mcp", "/api/v1/mcp"):
            get_r = self.client.get(path)
            self.assertEqual(get_r.status_code, 200)
            self.assertEqual(get_r.json()["transport"], "streamable-http")
            self.assertIn("Mcp-Protocol-Version", get_r.headers)

            del_r = self.client.delete(path)
            self.assertEqual(del_r.status_code, 204)
            self.assertIn("Mcp-Protocol-Version", del_r.headers)

        # POST invalid JSON -> 400 -32700 parse error (lines 668-669).
        bad_json = self.client.post(
            "/api/v1/mcp",
            content=b"{broken-json",
            headers={"Content-Type": "application/json", "Mcp-Session-Id": "sess-demo-1"},
        )
        self.assertEqual(bad_json.status_code, 400)
        self.assertEqual(bad_json.json()["error"]["code"], -32700)
        # Incoming Mcp-Session-Id echoed back (line 665).
        self.assertEqual(bad_json.headers.get("Mcp-Session-Id"), "sess-demo-1")

        # POST initialize without session id -> generates Mcp-Session-Id header.
        init_r = self.client.post(
            "/api/v1/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        self.assertEqual(init_r.status_code, 200)
        self.assertTrue(bool(init_r.headers.get("Mcp-Session-Id")))

        # POST notification (no id) -> 202 accepted (line 686).
        notif_r = self.client.post(
            "/api/v1/mcp",
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        self.assertEqual(notif_r.status_code, 202)
        self.assertEqual(notif_r.json(), {"accepted": True})

        # POST unknown method -> 200 JSON-RPC error object.
        err_r = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 7, "method": "unknown/method", "params": {}},
        )
        self.assertEqual(err_r.status_code, 200)
        self.assertIn("error", err_r.json())

    def test_agy_endpoints_and_sync_capability_token_guard(self) -> None:
        self.assertEqual(self.client.get("/api/v1/agy/status").status_code, 200)
        sess_resp = self.client.get("/api/v1/agy/sessions?limit=5")
        self.assertEqual(sess_resp.status_code, 200)
        self.assertEqual(sess_resp.json()["total"], 1)

        self.assertEqual(self.client.get("/api/v1/agy/budgets").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/agy/hooks-telemetry?limit=10").status_code, 200)

        # Dry-run sync without live hosts succeeds.
        sync_dry = self.client.post(
            "/api/v1/agy/sync", json={"dry_run": True, "apply_live_hosts": False}
        )
        self.assertEqual(sync_dry.status_code, 200)
        self.assertTrue(sync_dry.json()["ok"])

        # apply_live_hosts=True without token -> 403.
        with mock.patch.dict(os.environ, {"TQR_CAPABILITY_TOKEN": ""}, clear=False):
            sync_denied = self.client.post(
                "/api/v1/agy/sync", json={"dry_run": True, "apply_live_hosts": True}
            )
            self.assertEqual(sync_denied.status_code, 403)

        # apply_live_hosts=True with valid capability token -> 200 (dry_run=True -> zero host writes).
        with mock.patch.dict(os.environ, {"TQR_CAPABILITY_TOKEN": "demo-sync-cap-42"}, clear=False):
            sync_ok = self.client.post(
                "/api/v1/agy/sync",
                json={"dry_run": True, "apply_live_hosts": True},
                headers={"X-TQR-Capability-Token": "demo-sync-cap-42"},
            )
            self.assertEqual(sync_ok.status_code, 200)
            self.assertTrue(sync_ok.json()["apply_live_hosts"])

    def test_os_status_overview_profiles_custom_gateway_telemetry_compute_containers(self) -> None:
        # Custom profile .toml triggers lines 882-889 in /api/v1/os/profiles.
        (self.cfg_dir / "profiles" / "custom-sandbox.toml").write_text(
            'schema_version = "1.0"\n\n[profile]\nname = "custom-sandbox"\n',
            encoding="utf-8",
        )

        self.assertEqual(self.client.get("/api/v1/os/status").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/os/overview").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/os/generations").status_code, 200)

        prof_resp = self.client.get("/api/v1/os/profiles")
        self.assertEqual(prof_resp.status_code, 200)
        self.assertIn("custom-sandbox", prof_resp.json()["available"])

        self.assertEqual(self.client.get("/api/v1/os/gateway").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/os/telemetry?window_secs=60").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/os/compute").status_code, 200)

        route_resp = self.client.post(
            "/api/v1/os/compute/route",
            json={
                "workload": "inference",
                "estimated_vram_gb": 4.0,
                "cu_remaining": 10.0,
                "privacy_level": "private",
            },
        )
        self.assertEqual(route_resp.status_code, 200)

        self.assertEqual(self.client.get("/api/v1/os/containers").status_code, 200)

    def test_os_backups_rollback_switch_profile_success_error_and_import_fallback(self) -> None:
        # Normal backups endpoint.
        self.assertEqual(self.client.get("/api/v1/os/backups").status_code, 200)

        # No committed generations + live rollback (dry_run=False) -> 400 (line 1085).
        rb_empty = self.client.post("/api/v1/os/rollback", json={"dry_run": False})
        self.assertEqual(rb_empty.status_code, 400)

        # With a generation dir present:
        gen_dir = self.config.state_dir / "generations" / "gen-0001"
        gen_dir.mkdir(parents=True, exist_ok=True)

        # Mocked successful rollback_generation -> hits lines 1058, 1063.
        with mock.patch(
            "tqr.lifecycle.rollback_generation",
            return_value={"committed": False, "target": "gen-0001", "dry_run": True},
        ):
            rb_mock_ok = self.client.post(
                "/api/v1/os/rollback", json={"target": "gen-0001", "dry_run": True}
            )
            self.assertEqual(rb_mock_ok.status_code, 200)
            self.assertEqual(rb_mock_ok.json()["result"]["target"], "gen-0001")

        # Failing rollback_generation: dry_run=False -> 400 (lines 1072-1074); dry_run=True -> fallback 200.
        with mock.patch(
            "tqr.lifecycle.rollback_generation",
            side_effect=RuntimeError("tampered merkle"),
        ):
            rb_fail = self.client.post("/api/v1/os/rollback", json={"dry_run": False})
            self.assertEqual(rb_fail.status_code, 400)
            self.assertIn("Rollback failed", rb_fail.json()["detail"])

            rb_fail_dry = self.client.post("/api/v1/os/rollback", json={"dry_run": True})
            self.assertEqual(rb_fail_dry.status_code, 200)
            self.assertFalse(rb_fail_dry.json()["mutated"])

        # Unknown profile -> 400 (lines 1115-1116).
        sp_bad = self.client.post(
            "/api/v1/os/switch-profile",
            json={"profile": "unknown-profile-xyz", "dry_run": True},
        )
        self.assertEqual(sp_bad.status_code, 400)
        self.assertIn("Profile switch failed", sp_bad.json()["detail"])

        # Valid dry-run profile switch -> 200.
        sp_ok = self.client.post(
            "/api/v1/os/switch-profile",
            json={"profile": "minimal", "dry_run": True},
        )
        self.assertEqual(sp_ok.status_code, 200)

        # Simulate ImportError for tqr.lifecycle -> hits lines 1040-1041, 1070-1071, 1107-1108.
        with mock.patch.dict(sys.modules, {"tqr.lifecycle": None}):
            bk_imp = self.client.get("/api/v1/os/backups")
            self.assertEqual(bk_imp.status_code, 200)
            self.assertEqual(bk_imp.json()["backups"], [])

            rb_imp = self.client.post("/api/v1/os/rollback", json={"dry_run": True})
            self.assertEqual(rb_imp.status_code, 200)
            self.assertFalse(rb_imp.json()["mutated"])

            sp_imp = self.client.post(
                "/api/v1/os/switch-profile",
                json={"profile": "minimal", "dry_run": False},
            )
            self.assertEqual(sp_imp.status_code, 200)
            self.assertIn("unavailable", sp_imp.json()["note"])

    def test_forge_factory_enterprise_and_events_get_post_and_ofs_errors(self) -> None:
        # Forge orgs & repos GET/POST.
        self.assertEqual(self.client.get("/api/v1/forge/orgs").status_code, 200)
        org_p = self.client.post(
            "/api/v1/forge/orgs",
            json={"slug": "demo-guild", "visibility": "public", "role": "sandbox"},
        )
        self.assertEqual(org_p.status_code, 200)
        self.assertTrue(org_p.json()["recorded"])

        self.assertEqual(self.client.get("/api/v1/forge/repos").status_code, 200)
        repo_p = self.client.post(
            "/api/v1/forge/repos",
            json={
                "name": "demo-service",
                "org": "demo-guild",
                "path": "/tmp/demo-service",
                "has_git": True,
                "has_factory_yaml": True,
            },
        )
        self.assertEqual(repo_p.status_code, 200)
        self.assertEqual(repo_p.json()["repo"]["name"], "demo-service")

        # Factory lines with valid core factory.yaml (lines 1369-1388), then corrupt YAML (lines 1399-1400).
        core_factory = self.config.core_dir / "factory.yaml"
        core_factory.write_text(
            textwrap.dedent(
                """\
                apiVersion: ofs/v1
                kind: SoftwareFactory
                metadata:
                  name: demo-core-factory
                  private_quarantined: false
                  allow_public_release: true
                """
            ),
            encoding="utf-8",
        )
        lines_ok = self.client.get("/api/v1/factory/lines")
        self.assertEqual(lines_ok.status_code, 200)
        self.assertEqual(lines_ok.json()["lines"][0]["name"], "demo-core-factory")

        core_factory.write_text("- not-a-mapping\n", encoding="utf-8")
        lines_bad = self.client.get("/api/v1/factory/lines")
        self.assertEqual(lines_bad.status_code, 200)
        self.assertTrue(any(line.get("unreadable") for line in lines_bad.json()["lines"]))

        # OFS validate error paths: invalid YAML -> 400 (lines 1409-1410); empty body -> 400 (line 1412).
        ofs_bad_yaml = self.client.post(
            "/api/v1/factory/ofs/validate", json={"yaml_text": "- not-a-mapping\n"}
        )
        self.assertEqual(ofs_bad_yaml.status_code, 400)
        ofs_empty = self.client.post("/api/v1/factory/ofs/validate", json={})
        self.assertEqual(ofs_empty.status_code, 400)

        # Work orders & Andon GET/POST.
        wo_p = self.client.post(
            "/api/v1/factory/work-orders",
            json={"title": "Demo Order", "stage": "intake", "status": "queued", "owner": "bot"},
        )
        self.assertEqual(wo_p.status_code, 200)
        self.assertEqual(
            self.client.get("/api/v1/factory/work-orders?status=queued").json()["total"], 1
        )

        andon_p = self.client.post(
            "/api/v1/factory/andon",
            json={"stage": "qa", "severity": "high", "reason": "Gate check", "status": "active"},
        )
        self.assertEqual(andon_p.status_code, 200)
        andon_g = self.client.get("/api/v1/factory/andon?status=active")
        self.assertEqual(andon_g.status_code, 200)
        self.assertEqual(andon_g.json()["active_count"], 1)

        # Enterprise issues & ledger GET/POST.
        iss_p = self.client.post(
            "/api/v1/enterprise/issues",
            json={"title": "Audit Policy", "status": "open", "priority": "high"},
        )
        self.assertEqual(iss_p.status_code, 200)
        self.assertGreaterEqual(
            self.client.get("/api/v1/enterprise/issues?status=open").json()["total"], 1
        )

        led_p = self.client.post(
            "/api/v1/enterprise/ledger",
            json={"account": "ops.budget", "kind": "credit", "amount_cents": 1500, "memo": "Init"},
        )
        self.assertEqual(led_p.status_code, 200)
        self.assertGreaterEqual(self.client.get("/api/v1/enterprise/ledger?limit=10").json()["total"], 2)

        # OS events GET/POST.
        ev_p = self.client.post(
            "/api/v1/os/events",
            json={"topic": "demo.custom.event", "source": "tests", "severity": "info", "payload": {"n": 1}},
        )
        self.assertEqual(ev_p.status_code, 200)
        ev_g = self.client.get("/api/v1/os/events?topic=demo.custom.event")
        self.assertEqual(ev_g.status_code, 200)
        self.assertEqual(ev_g.json()["total"], 1)

    def test_workflows_dedup_palace_vaults_and_jailed_search_rg_rga(self) -> None:
        # Workflows dedup: dir + symlink dir (line 1506), standalone yaml file (lines 1520-1522),
        # and duplicate pack hook workflows (line 1530).
        wf_dir = self.config.data_dir / "workflows"
        wf_sub = wf_dir / "alpha_flow"
        wf_sub.mkdir(parents=True, exist_ok=True)
        (wf_sub / "workflow_spec.json").write_text('{"id": "alpha_flow"}\n', encoding="utf-8")
        (wf_dir / "alpha_flow_dup").symlink_to(wf_sub, target_is_directory=True)
        (wf_dir / "beta_flow.yaml").write_text("id: beta_flow\n", encoding="utf-8")

        class _WorkflowAndPalacePack:
            name = "demo-palace-wf"
            version = "1.0.0"
            tier = "public"
            pack_protocol = "harness-pack/v1.1"

            @hookimpl
            def register_workflows(self) -> list[dict[str, Any]]:
                return [
                    {"id": "pack_dup_wf", "source": "demo-palace-wf"},
                    {"id": "pack_dup_wf", "source": "demo-palace-wf"},
                ]

            @hookimpl
            def register_palace_wings(self) -> list[dict[str, Any]]:
                return [
                    {
                        "id": "wing-alpha",
                        "name": "Alpha Wing",
                        "tunnels": ["wing-beta"],
                    },
                    {
                        "id": "wing-beta",
                        "name": "Beta Wing",
                        "tunnels": ["wing-alpha"],
                    },
                ]

        self.registry.register_plugin(_WorkflowAndPalacePack())

        wf_resp = self.client.get("/api/v1/workflows")
        self.assertEqual(wf_resp.status_code, 200)
        wf_ids = [w["id"] for w in wf_resp.json()["workflows"]]
        self.assertEqual(wf_ids.count("alpha_flow"), 1)
        self.assertIn("beta_flow", wf_ids)
        self.assertEqual(wf_ids.count("pack_dup_wf"), 1)

        # Palace wings, tunnels, traverse (GET & POST), search (GET & POST).
        self.assertEqual(self.client.get("/api/v1/palace/wings").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/palace/tunnels").status_code, 200)
        self.assertEqual(
            self.client.get("/api/v1/palace/traverse?seed_wing=wing-alpha&top_k=5").status_code, 200
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/palace/traverse",
                json={"seed_wing": "wing-alpha", "alpha": 0.85, "iterations": 10, "top_k": 5},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/api/v1/palace/search?q=alpha&seed_wing=wing-alpha&limit=5").status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/palace/search",
                json={"query": "alpha", "seed_wing": "wing-alpha", "limit": 5},
            ).status_code,
            200,
        )

        # Vaults overview & search (all + explicit index_id hits line 966).
        self.assertEqual(self.client.get("/api/v1/vaults").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/vaults/search?q=demo").status_code, 200)
        idx_search = self.client.get("/api/v1/vaults/search?q=demo&index_id=missing-index")
        self.assertEqual(idx_search.status_code, 200)
        self.assertFalse(idx_search.json()["mounted"])

        # Search rg & rga: success (200), PathJailError outside roots (403), FileNotFoundError (404).
        (self.config.core_dir / "needle_sample.txt").write_text(
            "demo_search_token_999\n", encoding="utf-8"
        )
        outside_dir = self.root / "outside_jail_dir"
        outside_dir.mkdir(parents=True, exist_ok=True)
        (outside_dir / "outside.txt").write_text("demo_search_token_999\n", encoding="utf-8")
        missing_path = self.config.core_dir / "nonexistent_subdir_xyz"

        for endpoint in ("/api/v1/search/rg", "/api/v1/search/rga"):
            ok_r = self.client.get(
                endpoint,
                params={"q": "demo_search_token_999", "path": str(self.config.core_dir), "limit": 10},
            )
            self.assertEqual(ok_r.status_code, 200)
            self.assertGreaterEqual(ok_r.json()["count"], 1)

            jailed_r = self.client.get(
                endpoint,
                params={"q": "demo_search_token_999", "path": str(outside_dir)},
            )
            self.assertEqual(jailed_r.status_code, 403)

            missing_r = self.client.get(
                endpoint,
                params={"q": "demo_search_token_999", "path": str(missing_path)},
            )
            self.assertEqual(missing_r.status_code, 404)

    def test_plugins_endpoints_catalog_search_missing_config_and_full_lifecycle(self) -> None:
        # 1. Missing config.toml branch in _current_plugin_config (line 1234).
        no_cfg_root = self.root / "no-cfg-ws"
        _, no_cfg = _write_isolated_workspace(
            no_cfg_root, slug="demo", display_name="Demo", write_config_toml=False
        )
        no_cfg_client = TestClient(self._make_app(config=no_cfg, registry=PackRegistry(config=no_cfg)))
        self.assertEqual(no_cfg_client.get("/api/v1/plugins").status_code, 200)

        # 2. Catalog discovery + filtered catalog search (line 1249).
        self.assertEqual(self.client.get("/api/v1/plugins").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/plugins/catalog").status_code, 200)
        cat_q = self.client.get("/api/v1/plugins/catalog?q=sdd&tier=battery")
        self.assertEqual(cat_q.status_code, 200)

        # 3. Install nonexistent source -> ok=False; install clean local pack -> activate/deactivate/update/uninstall.
        bad_inst = self.client.post(
            "/api/v1/plugins/install",
            json={"source": str(self.root / "does-not-exist-plugin"), "dry_run": True},
        )
        self.assertEqual(bad_inst.status_code, 200)
        self.assertFalse(bad_inst.json()["ok"])

        src_pack = _create_clean_plugin_dir(self.root / "staging-plugins", "demo-ext", version="1.0.0")

        inst_dry = self.client.post(
            "/api/v1/plugins/install",
            json={"source": str(src_pack), "activate": True, "dry_run": True},
        )
        self.assertEqual(inst_dry.status_code, 200)
        self.assertTrue(inst_dry.json()["ok"])

        inst_live = self.client.post(
            "/api/v1/plugins/install",
            json={"source": str(src_pack), "activate": True, "dry_run": False},
        )
        self.assertEqual(inst_live.status_code, 200)
        self.assertTrue(inst_live.json()["ok"], inst_live.text)

        deact = self.client.post("/api/v1/plugins/demo-ext/deactivate", json={"dry_run": False})
        self.assertEqual(deact.status_code, 200)
        self.assertTrue(deact.json()["ok"], deact.text)

        act = self.client.post("/api/v1/plugins/demo-ext/activate", json={"dry_run": False})
        self.assertEqual(act.status_code, 200)
        self.assertTrue(act.json()["ok"], act.text)

        # Error paths for missing plugins & invalid update request.
        self.assertFalse(self.client.post("/api/v1/plugins/missing-ext/activate").json()["ok"])
        self.assertFalse(self.client.post("/api/v1/plugins/missing-ext/deactivate").json()["ok"])
        self.assertFalse(self.client.post("/api/v1/plugins/update", json={}).json()["ok"])

        upd_dry = self.client.post(
            "/api/v1/plugins/update", json={"all_plugins": True, "dry_run": True}
        )
        self.assertEqual(upd_dry.status_code, 200)
        self.assertEqual(upd_dry.json()["action"], "update")

        uninst_dry = self.client.post(
            "/api/v1/plugins/demo-ext/uninstall", json={"purge_state": False, "dry_run": True}
        )
        self.assertEqual(uninst_dry.status_code, 200)
        self.assertTrue(uninst_dry.json()["ok"])

        uninst_live = self.client.post(
            "/api/v1/plugins/demo-ext/uninstall", json={"purge_state": True, "dry_run": False}
        )
        self.assertEqual(uninst_live.status_code, 200)
        self.assertTrue(uninst_live.json()["ok"], uninst_live.text)

        self.assertFalse(self.client.post("/api/v1/plugins/missing-ext/uninstall").json()["ok"])

    def test_workforce_and_maintenance_summary_with_dynamic_pack_agents(self) -> None:
        class _AgentsAndMaintPack:
            name = "tqr-maintenance"
            version = "2.0.0"
            tier = "public"
            pack_protocol = "harness-pack/v1.1"

            @hookimpl
            def register_agents(self) -> list[dict[str, Any]]:
                return [
                    {
                        "agent_id": "demo-auditor",
                        "role": "auditor",
                        "pack": "tqr-maintenance",
                        "read_only": True,
                    },
                    {
                        "agent_id": "demo-builder",
                        "role": "builder",
                        "pack": "tqr-maintenance",
                        "read_only": False,
                    },
                ]

        maint_info = PackInfo(
            name="tqr-maintenance",
            version="2.0.0",
            protocol="harness-pack/v1.1",
            tier="public",
            path=None,
            private_quarantined=False,
            allow_public_release=True,
            source="plugin",
        )
        self.registry.register_plugin(_AgentsAndMaintPack(), pack_info=maint_info)

        wf_resp = self.client.get("/api/v1/os/workforce/summary")
        self.assertEqual(wf_resp.status_code, 200)
        wf_data = wf_resp.json()
        self.assertEqual(wf_data["total_agents"], 2)
        self.assertEqual(wf_data["pods_count"], 1)
        self.assertEqual(wf_data["pods"][0]["read_only_count"], 1)

        maint_resp = self.client.get("/api/v1/os/maintenance/summary")
        self.assertEqual(maint_resp.status_code, 200)
        maint_data = maint_resp.json()
        self.assertTrue(maint_data["maintenance_pack_loaded"])
        self.assertEqual(maint_data["maintenance_pack_version"], "2.0.0")
        self.assertEqual(maint_data["external_plugins_count"], 1)


if __name__ == "__main__":
    unittest.main()
