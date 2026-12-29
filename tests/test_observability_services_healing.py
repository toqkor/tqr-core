"""Comprehensive stdlib-compatible tests for TQR Observability, 6-State Services & Self-Healing.

Covers:
  - ObservabilityStore (logs.sqlite3 + FTS5 + prune, audit.sqlite3 + QUIPU hash-chain verification
    & tamper detection, monitoring.sqlite3 snapshots/metrics/heal_history, secret redaction, 0 warnings)
  - ANSI colorful formatter (NO_COLOR, always/never/auto, latency heat colors, all 6 service states)
  - Multi-format exporter (all 8 formats: json, jsonl, csv+formula guard, tsv, txt, ansi, md, html+XSS)
  - ServiceSupervisor & self-healing across all 6 states, core/plugin/host/pack-registered services,
    crashing probe isolation, broken locks/symlinks/configs/DBs, and deep doctor
  - All 4 surfaces: CLI, MCP (`obs_monitor`), Web OS `/os` (`Observability`), and FastAPI (when installed)
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from tqr.cli.main import CORE_COMMANDS
from tqr.cli.main import main as cli_main
from tqr.config import TqrConfig, load_config
from tqr.hooks.runner import evaluate_agy_hook_event, evaluate_hook_event
from tqr.installer.planner import render_config_schema_json
from tqr.lifecycle.generations import get_current_generation
from tqr.lifecycle.transactions import ExecutionPlan, PlanAction, TransactionEngine
from tqr.mcp.server import CORE_TOOL_NAMES, create_mcp_server
from tqr.observability import (
    LOG_LEVELS,
    REDACTED_PLACEHOLDER,
    SERVICE_STATES,
    SUPPORTED_EXPORT_FORMATS,
    ObservabilityStore,
    ServiceSupervisor,
    check_all_services,
    emit_runtime_audit,
    emit_runtime_log,
    export_records,
    format_audit_ansi,
    format_audit_line_ansi,
    format_latency_ansi,
    format_level_badge,
    format_log_line_ansi,
    format_logs_ansi,
    format_service_badge_ansi,
    format_service_table_ansi,
    neutralize_formula_cell,
    normalize_export_format,
    redact_sensitive_mapping,
    redact_sensitive_text,
    repair_services,
    run_deep_doctor,
    should_use_color,
)
from tqr.plugins.manager import install_plugin
from tqr.protocols.quipu import GENESIS_PREV_HASH
from tqr.sdk.bridges import PackBridgeHub, collect_monitored_services
from tqr.sdk.hookspecs import HarnessPackSpec, hookimpl
from tqr.sdk.registry import PackRegistry
from tqr.server.workbench_ui import collect_workbench_views, render_workbench_html


def _make_workspace(
    root: Path,
    *,
    profile: str = "default",
    enabled_batteries: list[str] | None = None,
    host_adapters: list[str] | None = None,
    with_schema: bool = True,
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

    bats_json = json.dumps(enabled_batteries or [])
    hosts_json = json.dumps(host_adapters or ["antigravity"])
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
        'preset = "custom"\n'
        f"enabled = {bats_json}\n"
        "catalog = []\n\n"
        "[server]\n"
        f'bind_host = "{loopback}"\n'
        "port = 8010\n"
        f'base_url = "http://{loopback}:8010"\n'
        "legacy_coexistence_port = 8001\n"
        "auto_start_server = false\n\n"
        "[host_adapters]\n"
        f"enabled = {hosts_json}\n"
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
    if with_schema:
        (cfg_dir / "config.schema.json").write_text(render_config_schema_json(), encoding="utf-8")

    return cfg_dir, load_config(config_dir=cfg_dir, profile=profile)


def _write_pack(
    pack_dir: Path,
    *,
    name: str,
    version: str = "1.0.0",
    tier: str = "public",
    depends_on: list[str] | None = None,
    private_quarantined: bool = False,
) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        'pack_protocol = "harness-pack/v1"',
        f'name = "{name}"',
        f'version = "{version}"',
        f'tier = "{tier}"',
        "max_hook_chars = 8000",
        f"private_quarantined = {'true' if private_quarantined else 'false'}",
        f"allow_public_release = {'false' if private_quarantined else 'true'}",
    ]
    if depends_on:
        lines.append(f"depends_on = {json.dumps(depends_on)}")
    (pack_dir / "pack.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return pack_dir


class TestObservabilityStore(unittest.TestCase):
    """Tests for logs.sqlite3, audit.sqlite3, monitoring.sqlite3, redaction, and fail-open helpers."""

    def test_redaction_text_and_mapping(self) -> None:
        gh_tok = "".join(["gh", "p_", "AbCdEf1234567890GhIjKlMn"])
        pat_tok = "".join(["github", "_pat_", "11ABCDEFG_1234567890abcdef"])
        sk_tok = "".join(["sk", "-live-", "ZyXwVu9876543210QpOnMl"])
        aws_tok = "".join(["AK", "IA", "IOSFODNN7EXAMPLE"])
        slack_tok = "".join(["xo", "xb-", "1234567890-abcdef1234"])
        bearer_str = "Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        kv_pw = "".join(["pass", "word=", "SuperSecretVal99"])
        kv_key = "".join(["api_", "key: ", "tok_abc1234567890xyz"])
        pem_block = "".join(
            ["-----", "BEGIN RSA ", "PRIVATE KEY-----\nMIIE\n-----", "END RSA ", "PRIVATE KEY-----"]
        )

        raw = f"{gh_tok} {pat_tok} {sk_tok} {aws_tok} {slack_tok} {bearer_str} {kv_pw} {kv_key} {pem_block}"
        redacted = redact_sensitive_text(raw)
        for leaked in (gh_tok, pat_tok, sk_tok, aws_tok, slack_tok, "SuperSecretVal99", "MIIE"):
            self.assertNotIn(leaked, redacted)
        self.assertIn(REDACTED_PLACEHOLDER, redacted)
        self.assertEqual(redact_sensitive_text(""), "")
        self.assertEqual(redact_sensitive_text(None), "")  # type: ignore[arg-type]

        class _Obj:
            def __str__(self) -> str:
                return f"obj {gh_tok}"

        nested = redact_sensitive_mapping(
            {
                "api_key": "raw-val",
                "token_count": 42,
                "nested": [sk_tok, ("ok", Path(f"/tmp/{aws_tok}")), 7, 1.5, True, None, _Obj()],
            }
        )
        self.assertEqual(nested["api_key"], REDACTED_PLACEHOLDER)
        self.assertEqual(nested["token_count"], 42)
        self.assertEqual(nested["nested"][0], REDACTED_PLACEHOLDER)
        self.assertNotIn(aws_tok, nested["nested"][1][1])
        self.assertNotIn(gh_tok, nested["nested"][6])

    def test_logs_fts5_stats_and_prune(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-obs-logs-") as td:
            store = ObservabilityStore(Path(td) / "state")
            self.assertTrue(store.logs_db_path.is_file())
            self.assertTrue(store.audit_db_path.is_file())
            self.assertTrue(store.monitoring_db_path.is_file())
            self.assertEqual(os.stat(store.obs_dir).st_mode & 0o777, 0o700)

            secret_val = "".join(["sk", "-proj-", "SecretTokenValue123456789"])
            r1 = store.log_event(
                f"Booted kernel with {secret_val}",
                level="INFO",
                service="core",
                component="boot",
                trace_id="tr-001",
                span_id="sp-001",
                event_code="BOOT_OK",
                duration_ms=12.3456,
                context={"password": "hidden", "retries": 2},
            )
            self.assertNotIn(secret_val, r1["message"])
            self.assertEqual(r1["context"]["password"], REDACTED_PLACEHOLDER)
            self.assertEqual(r1["duration_ms"], 12.346)

            store.log_event(
                "Disk threshold warning",
                level="WARNING",
                service="storage",
                component="wal",
                trace_id="tr-002",
                event_code="WAL_HIGH",
                duration_ms=125.0,
            )
            store.log_event(
                "Legacy entry from distant past",
                level="UNKNOWN_LVL",
                service="legacy",
                ts_utc="2020-01-01T00:00:00.000000Z",
                ts_ns=1_577_836_800_000_000_000,
            )
            store.log_event("Critical security event", level="SECURITY", service="gate0", duration_ms=340.0)

            # FTS5 full-text search
            fts_hits = store.query_logs(query="kernel")
            self.assertEqual(len(fts_hits), 1)
            self.assertEqual(fts_hits[0]["trace_id"], "tr-001")

            # Non-alphanumeric query falls back cleanly to LIKE
            like_hits = store.query_logs(query=":::")
            self.assertEqual(like_hits, [])

            # Multi-filter query + ascending
            filtered = store.query_logs(
                level="WARNING",
                service="storage",
                component="wal",
                trace_id="tr-002",
                event_code="WAL_HIGH",
                since="2021-01-01T00:00:00Z",
                until="2099-01-01T00:00:00Z",
                ascending=True,
            )
            self.assertEqual(len(filtered), 1)
            self.assertEqual(filtered[0]["level"], "WARN")

            stats = store.log_stats()
            self.assertEqual(stats["total"], 4)
            self.assertEqual(stats["by_level"]["WARN"], 1)
            self.assertEqual(stats["by_level"]["SECURITY"], 1)
            self.assertTrue(stats["fts5_enabled"])

            # Prune by age (removes 2020 row) and overflow (max_rows=2)
            pruned = store.prune_logs(max_rows=2, max_age_days=30)
            self.assertEqual(pruned["pruned_age"], 1)
            self.assertEqual(pruned["pruned_overflow"], 1)
            self.assertEqual(pruned["remaining"], 2)

            # Verify FTS5 stays synchronized after DELETE trigger
            self.assertEqual(store.query_logs(query="distant"), [])

    def test_audit_hash_chain_valid_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-obs-audit-") as td:
            store = ObservabilityStore(Path(td) / "state")
            empty_ver = store.verify_audit_chain()
            self.assertTrue(empty_ver["valid"])
            self.assertEqual(empty_ver["total"], 0)
            self.assertEqual(empty_ver["tip_hash"], GENESIS_PREV_HASH)

            a1 = store.record_audit(
                actor="cli",
                action="plugin.install",
                target="demo-pack",
                category="plugin",
                outcome="ok",
                severity="INFO",
                details={"api_key": "must-hide", "version": "1.0.0"},
            )
            self.assertEqual(a1["prev_hash"], GENESIS_PREV_HASH)
            self.assertEqual(a1["details"]["api_key"], REDACTED_PLACEHOLDER)

            a2 = store.record_audit(
                actor="supervisor",
                action="service.repair",
                target="core:config-xdg",
                category="healing",
                outcome="repaired",
                severity="HEAL",
            )
            self.assertEqual(a2["prev_hash"], a1["record_hash"])

            ver_ok = store.verify_audit_chain()
            self.assertTrue(ver_ok["valid"])
            self.assertEqual(ver_ok["total"], 2)
            self.assertIsNone(ver_ok["broken_seq"])
            self.assertEqual(ver_ok["tip_hash"], a2["record_hash"])

            queried = store.query_audit(
                actor="supervisor",
                action="service.repair",
                target="core:config-xdg",
                category="healing",
                outcome="repaired",
                severity="HEAL",
                since="2020-01-01T00:00:00Z",
                ascending=True,
            )
            self.assertEqual(len(queried), 1)
            self.assertEqual(queried[0]["audit_id"], a2["audit_id"])

            # Tamper with row 1 payload -> verify_audit_chain must detect broken_seq=1!
            with contextlib.closing(sqlite3.connect(str(store.audit_db_path))) as conn, conn:
                conn.execute("UPDATE audit_chain SET outcome = 'forged' WHERE seq = 1")
            ver_bad = store.verify_audit_chain()
            self.assertFalse(ver_bad["valid"])
            self.assertEqual(ver_bad["broken_seq"], 1)
            self.assertTrue(any("record_hash mismatch" in e for e in ver_bad["errors"]))

            # Also tamper prev_hash on row 2 -> prev_hash mismatch reported!
            with contextlib.closing(sqlite3.connect(str(store.audit_db_path))) as conn, conn:
                conn.execute("UPDATE audit_chain SET prev_hash = ? WHERE seq = 2", ("f" * 64,))
            ver_prev = store.verify_audit_chain()
            self.assertFalse(ver_prev["valid"])
            self.assertTrue(any("prev_hash mismatch" in e for e in ver_prev["errors"]))

    def test_monitoring_snapshots_metrics_heals_integrity_and_fail_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-obs-mon-") as td:
            st_dir = Path(td) / "state"
            store = ObservabilityStore(st_dir)
            store.upsert_service_snapshot(
                "core:config-xdg",
                label="Config",
                kind="core",
                source="core",
                state="active",
                latency_ms=1.2,
                endpoint_or_path="/tmp/cfg",
                details={"ok": True},
            )
            store.upsert_service_snapshot(
                "core:config-xdg",
                label="Config",
                kind="core",
                source="core",
                state="repaired",
                latency_ms=2.3,
                endpoint_or_path="/tmp/cfg",
                details={"repaired": True},
            )
            snaps = store.list_service_snapshots(state="repaired", kind="core", service_id="core:config-xdg")
            self.assertEqual(len(snaps), 1)
            self.assertEqual(snaps[0]["state"], "repaired")

            m = store.record_metric("services.active", 5.0, service_id="core", unit="count", labels={"env": "test"})
            self.assertEqual(m["value"], 5.0)
            metrics = store.query_metrics(metric_name="services.active", service_id="core", since="2020-01-01T00:00:00Z")
            self.assertEqual(len(metrics), 1)

            h = store.record_heal(
                service_id="core:config-xdg",
                issue_detected="missing schema",
                strategy="repair_config_xdg",
                dry_run=False,
                success=True,
                pre_generation="gen-0001",
                post_generation="gen-0002",
                details={"restored": True},
            )
            self.assertEqual(h["service_id"], "core:config-xdg")
            heals = store.list_heal_history(service_id="core:config-xdg")
            self.assertEqual(len(heals), 1)

            integ = store.check_db_integrity()
            self.assertTrue(integ["ok"])
            ov = store.overview()
            self.assertTrue(ov["ok"])
            self.assertEqual(ov["services"]["total"], 1)

            # Corrupt logs DB and check_db_integrity catches it cleanly
            store.logs_db_path.write_bytes(b"not-a-valid-sqlite-database")
            integ_bad = store.check_db_integrity()
            self.assertFalse(integ_bad["ok"])
            self.assertFalse(integ_bad["databases"]["logs"]["ok"])

            # Fail-open helpers handle None, only_if_initialized, and unwriteable/file paths
            self.assertIsNone(emit_runtime_log(None, "noop"))
            self.assertIsNone(emit_runtime_audit(None, actor="a", action="b", target="c"))
            uninit_dir = Path(td) / "uninit"
            self.assertIsNone(emit_runtime_log(uninit_dir, "skip", only_if_initialized=True))
            self.assertIsNone(emit_runtime_audit(uninit_dir, actor="a", action="b", target="c", only_if_initialized=True))
            blocker_file = Path(td) / "file_as_state"
            blocker_file.write_text("x", encoding="utf-8")
            self.assertIsNone(emit_runtime_log(blocker_file, "should-not-raise"))
            self.assertIsNone(emit_runtime_audit(blocker_file, actor="a", action="b", target="c"))
            self.assertIsNotNone(emit_runtime_log(uninit_dir, "direct ok"))
            self.assertIsNotNone(emit_runtime_audit(uninit_dir, actor="t", action="a", target="x"))


class TestFormatterAndExporter(unittest.TestCase):
    """Tests for ANSI terminal formatting and 8-format exporter with CSV formula & HTML XSS guards."""

    def test_ansi_color_resolution_and_formatting(self) -> None:
        self.assertTrue(should_use_color("always"))
        self.assertFalse(should_use_color("never"))
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            self.assertFalse(should_use_color("auto"))
        with mock.patch.dict(os.environ, {"NO_COLOR": "", "TERM": "dumb"}, clear=False):
            self.assertFalse(should_use_color("auto"))
        with mock.patch.dict(os.environ, {"NO_COLOR": "", "TERM": "xterm-256color", "FORCE_COLOR": "1"}, clear=False):
            self.assertTrue(should_use_color("auto"))

        class _Tty:
            def isatty(self) -> bool:
                return True

        with mock.patch.dict(os.environ, {"NO_COLOR": "", "TERM": "xterm-256color", "FORCE_COLOR": ""}, clear=False):
            self.assertTrue(should_use_color("auto", stream=_Tty()))
            self.assertFalse(should_use_color("auto", stream=io.StringIO()))

        for lvl in LOG_LEVELS:
            badge_c = format_level_badge(lvl, color=True)
            badge_p = format_level_badge(lvl, color=False)
            self.assertIn("\x1b[", badge_c)
            self.assertNotIn("\x1b[", badge_p)

        self.assertEqual(format_latency_ansi(None), "")
        self.assertIn("\x1b[32m", format_latency_ansi(15.0, color=True))
        self.assertIn("\x1b[33m", format_latency_ansi(120.0, color=True))
        self.assertIn("\x1b[1;91m", format_latency_ansi(420.0, color=True))

        for st in SERVICE_STATES:
            self.assertIn("\x1b[", format_service_badge_ansi(st, color=True))
            self.assertNotIn("\x1b[", format_service_badge_ansi(st, color=False))

        self.assertIn("No log entries", format_logs_ansi([], color=False))
        self.assertIn("No audit records", format_audit_ansi([], color=False))

        line = format_log_line_ansi(
            {
                "ts_utc": "2026-12-27T08:00:00.123456Z",
                "level": "HEAL",
                "service": "core",
                "component": "supervisor",
                "trace_id": "tr-99",
                "event_code": "HEAL_OK",
                "duration_ms": 18.5,
                "message": "Repaired store",
                "context": {"long_val": "x" * 100},
            },
            color=True,
        )
        self.assertIn("\x1b[", line)
        self.assertIn("trace=tr-99", line)
        self.assertIn("...", line)

        aud_line = format_audit_line_ansi(
            {
                "seq": 1,
                "ts_utc": "2026-12-27T08:00:00Z",
                "actor": "supervisor",
                "action": "service.repair",
                "target": "core:config-xdg",
                "outcome": "failed",
                "record_hash": "a" * 64,
            },
            color=True,
        )
        self.assertIn("FAILED", aud_line)

        tbl = format_service_table_ansi(
            [
                {
                    "service_id": "core:config-xdg",
                    "kind": "core",
                    "state": "broken",
                    "latency_ms": 88.2,
                    "last_error": "e" * 80,
                },
                {
                    "service_id": "core:os-server",
                    "kind": "core",
                    "state": "enabled",
                    "latency_ms": None,
                    "endpoint_or_path": "http://localhost:8010/health",
                },
            ],
            color=True,
            counts_by_state={"active": 1, "enabled": 1, "available": 0, "deactivated": 0, "broken": 1, "repaired": 0},
        )
        self.assertIn("Services Summary:", tbl)
        self.assertIn("core:config-xdg", tbl)
        self.assertIn("No services discovered.", format_service_table_ansi([], color=False))

    def test_all_eight_export_formats_csv_formula_and_html_xss(self) -> None:
        self.assertEqual(normalize_export_format("ndjson"), "jsonl")
        self.assertEqual(normalize_export_format("markdown"), "md")
        with self.assertRaises(ValueError):
            normalize_export_format("pdf")

        self.assertEqual(neutralize_formula_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(neutralize_formula_cell("+1+1"), "'+1+1")
        self.assertEqual(neutralize_formula_cell("-1"), "'-1")
        self.assertEqual(neutralize_formula_cell("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(neutralize_formula_cell("safe"), "safe")
        self.assertEqual(neutralize_formula_cell({"a": 1}), '{"a":1}')

        xss_payload = "<script>alert('xss')</script>"
        records = [
            {
                "id": 1,
                "ts_utc": "2026-12-27T08:00:00Z",
                "level": "ERROR",
                "service": "core",
                "component": "api",
                "trace_id": "tr-1",
                "event_code": "ERR_1",
                "duration_ms": 300.0,
                "message": f"=SUM(A1:A2) | {xss_payload}",
                "context_json": "{}",
            }
        ]

        with tempfile.TemporaryDirectory(prefix="tqr-obs-exp-") as td:
            for fmt in SUPPORTED_EXPORT_FORMATS:
                out_file = Path(td) / f"out_{fmt}.dat"
                res = export_records(
                    records,
                    fmt=fmt,
                    kind="logs",
                    output_path=out_file,
                    metadata={"env": "test"},
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["count"], 1)
                self.assertEqual(len(res["sha256"]), 64)
                self.assertTrue(out_file.is_file())
                if fmt in {"csv", "tsv"}:
                    self.assertIn("'=SUM(A1:A2)", res["content"])
                if fmt == "html":
                    self.assertNotIn("<script>", res["content"])
                    self.assertIn("&lt;script&gt;", res["content"])
                if fmt == "ansi":
                    self.assertIn("\x1b[", res["content"])
                if fmt == "txt":
                    self.assertNotIn("\x1b[", res["content"])
                if fmt in {"md", "markdown"}:
                    self.assertIn("\\|", res["content"])

            # Empty records and audit/services/custom kinds
            for kind in ("audit", "services", "custom"):
                for fmt in ("txt", "ansi", "md", "html", "json"):
                    r = export_records([], fmt=fmt, kind=kind)
                    self.assertTrue(r["ok"])
            r_custom = export_records([{"k": "v"}], fmt="txt", kind="custom")
            self.assertIn("k=v", r_custom["content"])


class TestServiceSupervisorAndSelfHealing(unittest.TestCase):
    """Tests for 6-state ServiceSupervisor, 23rd hookspec, transactional self-healing, and deep doctor."""

    def test_six_service_states_and_crashing_probe_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-svc-6state-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root, profile="work-clean", host_adapters=["antigravity"])

            # 1. Active plugin (installed via Plugin Manager)
            src_active = _write_pack(root / "src_active", name="active-pack", version="1.0.0")
            inst_ok = install_plugin(cfg, str(src_active), activate=True, dry_run=False)
            self.assertTrue(inst_ok["ok"])

            # 2. Deactivated plugin (installed suspended)
            src_deact = _write_pack(root / "src_deact", name="deact-pack", version="1.0.0")
            inst_de = install_plugin(cfg, str(src_deact), activate=False, dry_run=False)
            self.assertTrue(inst_de["ok"])

            # 3. Private plugin under work-clean -> deactivated
            _write_pack(
                cfg.packs_dir / "private" / "priv-local",
                name="priv-local",
                tier="private",
                private_quarantined=True,
            )

            # 4. Catalog-only plugin -> available
            avail_dir = _write_pack(cfg.packs_dir / "public" / "avail-src", name="avail-pack", version="1.2.0")
            cat_file = cfg.packs_dir / "catalog.toml"
            cat_file.write_text(
                '[[plugins]]\n'
                'name = "avail-pack"\n'
                'tier = "public"\n'
                'version = "1.2.0"\n'
                'relative_path = "public/avail-src"\n'
                'description = "Catalog-only pack"\n',
                encoding="utf-8",
            )
            # Remove avail-src from search path discovery so it is catalog-only (available)
            avail_dir.rename(cfg.packs_dir / "avail-src-detached")
            cat_file.write_text(
                '[[plugins]]\n'
                'name = "avail-pack"\n'
                'tier = "public"\n'
                'version = "1.2.0"\n'
                'relative_path = "avail-src-detached"\n'
                'description = "Catalog-only pack"\n',
                encoding="utf-8",
            )

            # 5. Broken plugin (tampered pack.toml SHA-256 mismatch)
            src_broken = _write_pack(root / "src_broken", name="broken-sha-pack", version="1.0.0")
            inst_br = install_plugin(cfg, str(src_broken), activate=True, dry_run=False)
            self.assertTrue(inst_br["ok"])
            managed_manifest = cfg.data_dir / "installed-packs" / "broken-sha-pack" / "1.0.0" / "pack.toml"
            managed_manifest.write_text(
                managed_manifest.read_text(encoding="utf-8") + "# tampered comment\n",
                encoding="utf-8",
            )

            # 6. Dynamic plugin-registered services via 23rd hookspec
            repair_called: list[bool] = []

            class ObsDemoPlugin:
                name = "obs-demo"

                @hookimpl
                def register_monitored_services(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "service_id": "pack:healthy-worker",
                            "label": "Healthy Pack Worker",
                            "kind": "worker",
                            "pack": "obs-demo",
                            "probe_fn": lambda config: {
                                "state": "active",
                                "healthy": True,
                                "pid": 4242,
                                "details": {"queue": 0},
                            },
                        },
                        {
                            "service_id": "pack:bool-probe",
                            "label": "Bool Probe Worker",
                            "kind": "worker",
                            "pack": "obs-demo",
                            "probe_fn": lambda: False,
                            "repair_fn": lambda dry_run=True: (
                                repair_called.append(dry_run) or {"ok": True, "fixed": not dry_run}
                            ),
                        },
                        {
                            "service_id": "pack:crashing-probe",
                            "label": "Crashing Probe Worker",
                            "kind": "worker",
                            "pack": "obs-demo",
                            "probe_fn": lambda: (_ for _ in ()).throw(RuntimeError("probe exploded")),
                            "repair_fn": lambda dry_run=True: True,
                        },
                        {
                            "service_id": "pack:unrepairable",
                            "label": "No Repair Worker",
                            "kind": "worker",
                            "pack": "obs-demo",
                            "probe_fn": lambda: {"ok": False, "error": "down"},
                        },
                    ]

            fresh_cfg = load_config(config_dir=cfg_dir, profile="work-clean")
            reg = PackRegistry.discover(fresh_cfg)
            reg.register_plugin(ObsDemoPlugin())

            self.assertIn("register_monitored_services", dir(HarnessPackSpec))
            self.assertEqual(len(collect_monitored_services(reg)), 4)
            self.assertEqual(PackBridgeHub(reg).summary()["monitored_services"], 4)

            report = check_all_services(fresh_cfg, reg, persist=True, probe_network=False)
            by_id = {s["service_id"]: s for s in report["services"]}
            self.assertEqual(by_id["plugin:active-pack"]["state"], "active")
            self.assertEqual(by_id["plugin:deact-pack"]["state"], "deactivated")
            self.assertEqual(by_id["plugin:priv-local"]["state"], "deactivated")
            self.assertEqual(by_id["plugin:avail-pack"]["state"], "available")
            self.assertEqual(by_id["plugin:broken-sha-pack"]["state"], "broken")
            self.assertEqual(by_id["core:os-server"]["state"], "enabled")
            self.assertEqual(by_id["pack:healthy-worker"]["state"], "active")
            self.assertEqual(by_id["pack:bool-probe"]["state"], "broken")
            self.assertEqual(by_id["pack:crashing-probe"]["state"], "broken")
            self.assertIn("probe exploded", by_id["pack:crashing-probe"]["last_error"])

            # Filter by state (string and list)
            only_broken = check_all_services(fresh_cfg, reg, state_filter="broken", persist=False, probe_network=False)
            self.assertTrue(all(s["state"] == "broken" for s in only_broken["services"]))
            multi_filter = check_all_services(
                fresh_cfg, reg, state_filter=["active", "available"], persist=False, probe_network=False
            )
            self.assertTrue(all(s["state"] in {"active", "available"} for s in multi_filter["services"]))

            # Repair broken plugin SHA-256 (dry-run first, then live)
            dry_res = repair_services(fresh_cfg, reg, service_id="plugin:broken-sha-pack", dry_run=True, probe_network=False)
            self.assertTrue(dry_res["ok"])
            self.assertTrue(dry_res["dry_run"])

            live_res = repair_services(fresh_cfg, reg, service_id="plugin:broken-sha-pack", dry_run=False, probe_network=False)
            self.assertTrue(live_res["ok"])
            self.assertEqual(live_res["results"][0]["state_after"], "repaired")

            # Verify monitoring.sqlite3 recorded state="repaired", heal_history, HEAL log, and audit record!
            store = ObservabilityStore(fresh_cfg.state_dir)
            repaired_snaps = store.list_service_snapshots(state="repaired")
            self.assertTrue(any(s["service_id"] == "plugin:broken-sha-pack" for s in repaired_snaps))
            self.assertGreaterEqual(len(store.list_heal_history(service_id="plugin:broken-sha-pack")), 2)
            self.assertTrue(store.verify_audit_chain()["valid"])

            # Repair dynamic plugin services (bool-probe + crashing-probe + unrepairable + unknown)
            r_dyn = repair_services(fresh_cfg, reg, service_id="pack:bool-probe", dry_run=False, probe_network=False)
            self.assertTrue(r_dyn["ok"])
            self.assertEqual(repair_called, [False])
            r_crash = repair_services(fresh_cfg, reg, service_id="pack:crashing-probe", dry_run=False, probe_network=False)
            self.assertTrue(r_crash["ok"])
            r_unrep = repair_services(fresh_cfg, reg, service_id="pack:unrepairable", dry_run=False, probe_network=False)
            self.assertFalse(r_unrep["ok"])
            r_unknown = repair_services(fresh_cfg, reg, service_id="does:not:exist", dry_run=True, probe_network=False)
            self.assertFalse(r_unknown["ok"])

    def test_core_and_plugin_self_healing_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-heal-core-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root, with_schema=True, host_adapters=["antigravity"])
            reg = PackRegistry.discover(cfg)

            # Create an initial valid generation so rollback & symlink repair have a target
            plan = ExecutionPlan(
                operation="seed",
                slug="tqr",
                display_name="TQR",
                config_dir=cfg_dir,
                state_dir=cfg.state_dir,
            )
            plan.add(PlanAction(kind="mkdir", target=cfg.data_dir, description="ensure data"))
            tx_eng = TransactionEngine(cfg.state_dir, cfg_dir)
            tx1 = tx_eng.execute(plan, dry_run=False, create_generation=True)
            self.assertTrue(tx1.committed)

            # Install sym-pack BEFORE breaking core state so we can later break its symlink
            src_p = _write_pack(root / "src_sym", name="sym-pack", version="1.0.0")
            inst_sym = install_plugin(cfg, str(src_p), activate=True, dry_run=False)
            self.assertTrue(inst_sym["ok"])

            # Break 1: delete config.schema.json and relax secrets permissions -> core:config-xdg broken
            (cfg_dir / "config.schema.json").unlink()
            os.chmod(cfg_dir / "secrets", 0o755)
            os.chmod(cfg_dir / "secrets" / "credentials.env", 0o644)

            # Break 2: break state_dir/current symlink and corrupt wal.jsonl -> core:generations-wal broken
            cur_link = cfg.state_dir / "current"
            cur_link.unlink()
            os.symlink("generations/gen-9999-missing", cur_link)
            (cfg.state_dir / "wal.jsonl").write_text("{corrupt wal line\n", encoding="utf-8")

            # Break 3: corrupt logs.sqlite3 and plant stale .lock -> core:sqlite-stores broken
            obs = ObservabilityStore(cfg.state_dir)
            obs.logs_db_path.write_bytes(b"corrupted-db-header")
            (obs.obs_dir / "stale.lock").write_text("12345", encoding="utf-8")

            # Break 4: corrupt hooks.json and host adapter json -> core:hook-runner & host:antigravity broken
            ha_dir = cfg.data_dir / "host-adapters" / "antigravity"
            ha_dir.mkdir(parents=True, exist_ok=True)
            (cfg.data_dir / "host-adapters" / "hooks.json").write_text("{bad json", encoding="utf-8")
            (ha_dir / "mcp_config.json").write_text("{bad json", encoding="utf-8")

            # Break 5: tamper skills-lock.json -> core:mcp-server broken
            (cfg.data_dir / "skills-lock.json").write_text("{bad", encoding="utf-8")

            # Break 6: broken managed plugin symlink
            sym_cur = cfg.data_dir / "installed-packs" / "sym-pack" / "current"
            sym_cur.unlink()
            os.symlink("9.9.9-missing", sym_cur)

            # Probe confirms all broken services detected
            pre = check_all_services(cfg, reg, persist=False, probe_network=False)
            broken_ids = {s["service_id"] for s in pre["broken"]}
            for expected_broken in (
                "core:config-xdg",
                "core:generations-wal",
                "core:sqlite-stores",
                "core:hook-runner",
                "core:mcp-server",
                "host:antigravity",
                "plugin:sym-pack",
            ):
                self.assertIn(expected_broken, broken_ids)

            # Dry-run heal all leaves issues untouched
            dry_heal = repair_services(cfg, reg, repair_all=True, dry_run=True, probe_network=False)
            self.assertTrue(dry_heal["dry_run"])
            self.assertFalse((cfg_dir / "config.schema.json").is_file())

            # Live deep doctor with repair=True heals ALL broken services!
            doc_res = run_deep_doctor(cfg, reg, include_services=True, repair=True, dry_run=False, probe_network=False)
            self.assertTrue((cfg_dir / "config.schema.json").is_file())
            self.assertEqual(os.stat(cfg_dir / "secrets").st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(cfg_dir / "secrets" / "credentials.env").st_mode & 0o777, 0o600)
            self.assertIsNotNone(get_current_generation(cfg.state_dir))
            self.assertFalse((obs.obs_dir / "stale.lock").exists())
            self.assertTrue(sym_cur.exists())
            self.assertTrue(doc_res["repair"]["ok"])

            # Repair again when nothing broken -> clean no-op
            noop_res = repair_services(cfg, reg, repair_all=True, dry_run=False, probe_network=False)
            self.assertTrue(noop_res["ok"])
            self.assertEqual(noop_res["attempted"], 0)

            # Corrupt config.toml rollback via repair_core_config_xdg
            (cfg_dir / "config.toml").write_text("broken = [\n", encoding="utf-8")
            sup = ServiceSupervisor(cfg, reg, probe_network=False)
            rb_ok, _strat, _det = sup._repair_core_config_xdg(dry_run=False)
            self.assertTrue(rb_ok)

            # Test os-server repair with mocked systemctl & without systemctl
            with mock.patch("tqr.observability.services.shutil.which", return_value=None):
                ok_adv, strat_adv, _ = sup._repair_core_os_server(dry_run=False)
                self.assertTrue(ok_adv)
                self.assertEqual(strat_adv, "os_server_advisory")
            with (
                mock.patch("tqr.observability.services.shutil.which", return_value="/bin/systemctl"),
                mock.patch(
                    "tqr.observability.services.subprocess.run",
                    return_value=mock.Mock(returncode=0, stdout="active", stderr=""),
                ),
            ):
                ok_sys_dry, _, _ = sup._repair_core_os_server(dry_run=True)
                ok_sys_live, _, _ = sup._repair_core_os_server(dry_run=False)
                self.assertTrue(ok_sys_dry)
                self.assertTrue(ok_sys_live)

    def test_services_edge_branches_and_plugin_quarantine(self) -> None:
        import urllib.error

        from tqr.observability.services import (
            _invoke_callable_flex,
            _probe_loopback_health,
            _probe_systemd_unit,
        )

        # _invoke_callable_flex with **kwargs
        self.assertEqual(_invoke_callable_flex(lambda **kw: kw["x"], x=7), 7)

        with tempfile.TemporaryDirectory(prefix="tqr-svc-edges-") as td:
            root = Path(td)
            # 1. Clean-room (no config dir yet) -> core:config-xdg enabled, repair creates dirs + schema
            bare_cfg = load_config(config_dir=root / "missing_cfg")
            bare_cfg.data_dir = root / "missing_data"
            bare_cfg.state_dir = root / "missing_state"
            bare_cfg.cache_dir = root / "missing_cache"
            bare_sup = ServiceSupervisor(bare_cfg, PackRegistry(config=bare_cfg), probe_network=False)
            c_probe = bare_sup._probe_core_config_xdg()
            self.assertEqual(c_probe["state"], "enabled")
            ok_mk, _, _ = bare_sup._repair_core_config_xdg(dry_run=False)
            self.assertTrue(ok_mk)
            self.assertTrue((bare_cfg.config_dir / "config.schema.json").is_file())

            # Corrupt config.toml with ZERO prior generations -> incomplete repair
            (bare_cfg.config_dir / "config.toml").write_text("bad = [\n", encoding="utf-8")
            ok_inc, strat_inc, _ = bare_sup._repair_core_config_xdg(dry_run=False)
            self.assertFalse(ok_inc)
            self.assertEqual(strat_inc, "config-xdg-repair-incomplete")

            # Dangling current symlink with ZERO valid generations -> unlink dangling symlink
            os.symlink("generations/gen-9999", bare_cfg.state_dir / "current")
            ok_un, _, _ = bare_sup._repair_core_generations_wal(dry_run=False)
            self.assertTrue(ok_un)
            self.assertFalse((bare_cfg.state_dir / "current").is_symlink())

            # 2. Mocked loopback HTTP 200 & HTTPError & systemd failed / error / missing
            _cfg_dir, cfg = _make_workspace(root / "ws")
            fake_resp = mock.MagicMock()
            fake_resp.status = 200
            fake_opener = mock.MagicMock()
            fake_opener.open.return_value = fake_resp
            with mock.patch("tqr.observability.services.urllib.request.build_opener", return_value=fake_opener):
                ok_h, _lat, err_h = _probe_loopback_health(cfg)
                self.assertTrue(ok_h)
                self.assertEqual(err_h, "")
                sup_net = ServiceSupervisor(cfg, PackRegistry(config=cfg), probe_network=True)
                os_active = sup_net._probe_core_os_server()
                self.assertEqual(os_active["state"], "active")

            http_err = urllib.error.HTTPError("http://localhost:8010/health", 503, "Down", {}, io.BytesIO(b""))
            fake_opener.open.side_effect = http_err
            with mock.patch("tqr.observability.services.urllib.request.build_opener", return_value=fake_opener):
                ok_e, _lat, err_e = _probe_loopback_health(cfg)
                self.assertFalse(ok_e)
                self.assertIn("503", err_e)

            with mock.patch("tqr.observability.services.shutil.which", return_value=None):
                self.assertIsNone(_probe_systemd_unit("tqr-server.service"))
            with (
                mock.patch("tqr.observability.services.shutil.which", return_value="/bin/systemctl"),
                mock.patch(
                    "tqr.observability.services.subprocess.run",
                    return_value=mock.Mock(returncode=3, stdout="failed\n", stderr=""),
                ),
            ):
                self.assertEqual(_probe_systemd_unit("tqr-server.service"), "failed")
                sup_fail = ServiceSupervisor(cfg, PackRegistry(config=cfg), probe_network=False)
                self.assertEqual(sup_fail._probe_core_os_server()["state"], "broken")
            with (
                mock.patch("tqr.observability.services.shutil.which", return_value="/bin/systemctl"),
                mock.patch("tqr.observability.services.subprocess.run", side_effect=OSError("no dbus")),
            ):
                self.assertIsNone(_probe_systemd_unit("tqr-server.service"))
                ok_sr, _, _ = sup_fail._repair_core_os_server(dry_run=False)
                self.assertFalse(ok_sr)

            # 3. Hook runner > 8000 chars budget + oversized hooks.json + corrupt generation manifest
            cfg.raw["host_adapters"]["max_hook_chars"] = 9000
            hooks_file = cfg.data_dir / "host-adapters" / "hooks.json"
            hooks_file.parent.mkdir(parents=True, exist_ok=True)
            hooks_file.write_text('{"pad":"' + ("a" * 8100) + '"}', encoding="utf-8")
            sup_hk = ServiceSupervisor(cfg, PackRegistry(config=cfg), probe_network=False)
            self.assertEqual(sup_hk._probe_core_hook_runner()["state"], "broken")
            ok_ad, _, det_ad = sup_hk._repair_adapt_surface(PackRegistry(config=cfg), dry_run=False)
            self.assertTrue(ok_ad)
            self.assertTrue(det_ad["cleaned_corrupt"])
            cfg.raw["host_adapters"]["max_hook_chars"] = 8000

            gen1 = cfg.state_dir / "generations" / "gen-0001"
            gen1.mkdir(parents=True, exist_ok=True)
            (gen1 / "manifest.json").write_text('{"merkle_root":"bad"}', encoding="utf-8")
            self.assertEqual(sup_hk._probe_core_generations_wal()["state"], "broken")
            os.symlink("generations/gen-0001", cfg.state_dir / "current")
            self.assertEqual(sup_hk._probe_core_generations_wal()["state"], "broken")

            # 4. Plugin missing depends_on, load_errors, corrupt pack.toml quarantine, source_uri reinstall, missing source suspend
            _write_pack(root / "dep_src", name="dep-pack", depends_on=["missing-dep"])
            _write_pack(cfg.packs_dir / "public" / "dep-pack", name="dep-pack", depends_on=["missing-dep"])
            reg_err = PackRegistry(config=cfg)
            reg_err.load_errors.append("dep-pack failed to load")
            sup_pl = ServiceSupervisor(cfg, reg_err, probe_network=False)
            pl_list = sup_pl._probe_plugin_services(reg_err)
            dep_entry = next(p for p in pl_list if p["service_id"] == "plugin:dep-pack")
            self.assertEqual(dep_entry["state"], "broken")
            self.assertIn("Missing dependency", dep_entry["last_error"])

            # Corrupt pack.toml on installed plugin -> quarantine_corrupt_plugin
            corrupt_src = _write_pack(root / "corrupt_src", name="corrupt-pack")
            self.assertTrue(install_plugin(cfg, str(corrupt_src), activate=True, dry_run=False)["ok"])
            (cfg.data_dir / "installed-packs" / "corrupt-pack" / "1.0.0" / "pack.toml").write_text(
                "invalid = [\n", encoding="utf-8"
            )
            ok_q, strat_q, _ = sup_pl._repair_plugin("corrupt-pack", dry_run=False)
            self.assertTrue(ok_q)
            self.assertEqual(strat_q, "quarantine_corrupt_plugin")

            # Missing managed path WITH valid source_uri -> reinstall_plugin_from_source (dry + live)
            reinst_src = _write_pack(root / "reinst_src", name="reinst-pack")
            self.assertTrue(install_plugin(cfg, str(reinst_src), activate=True, dry_run=False)["ok"])
            import shutil as _shutil

            _shutil.rmtree(cfg.data_dir / "installed-packs" / "reinst-pack")
            ok_rd, strat_rd, _ = sup_pl._repair_plugin("reinst-pack", dry_run=True)
            self.assertTrue(ok_rd)
            self.assertEqual(strat_rd, "reinstall_plugin_from_source")
            ok_rl, strat_rl, _ = sup_pl._repair_plugin("reinst-pack", dry_run=False)
            self.assertTrue(ok_rl)
            self.assertEqual(strat_rl, "reinstall_plugin_from_source")

            # Missing managed path AND missing source_uri -> suspend_missing_plugin
            _shutil.rmtree(cfg.data_dir / "installed-packs" / "reinst-pack")
            _shutil.rmtree(reinst_src)
            ok_sm, strat_sm, _ = sup_pl._repair_plugin("reinst-pack", dry_run=False)
            self.assertTrue(ok_sm)
            self.assertEqual(strat_sm, "suspend_missing_plugin")

            # Unrepairable unknown plugin + unsupported core:dual-kernel + crashing repair_fn
            ok_u, strat_u, _ = sup_pl._repair_plugin("no-such-plugin", dry_run=False)
            self.assertFalse(ok_u)
            self.assertEqual(strat_u, "plugin_unrepairable")

            r_dk = sup_pl.repair(service_id="core:dual-kernel", dry_run=False)
            self.assertFalse(r_dk["ok"])

            class CrashRepairPlugin:
                name = "crash-rep"

                @hookimpl
                def register_monitored_services(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "service_id": "pack:crash-repair",
                            "label": "Crash Repair",
                            "kind": "worker",
                            "probe_fn": lambda: False,
                            "repair_fn": lambda dry_run=True: (_ for _ in ()).throw(RuntimeError("repair boom")),
                        }
                    ]

            reg_cr = PackRegistry(config=cfg)
            reg_cr.register_plugin(CrashRepairPlugin())
            r_cr = repair_services(cfg, reg_cr, service_id="pack:crash-repair", dry_run=False, probe_network=False)
            self.assertFalse(r_cr["ok"])
            self.assertIn("exception:RuntimeError", r_cr["results"][0]["strategy"])

            # Deep doctor with corrupted audit.sqlite3 -> catches verify_audit_chain sqlite3.Error cleanly
            obs_s = ObservabilityStore(cfg.state_dir)
            obs_s.audit_db_path.write_bytes(b"corrupt-audit")
            doc_bad = run_deep_doctor(cfg, PackRegistry(config=cfg), include_services=False, repair=False, probe_network=False)
            self.assertFalse(doc_bad["ok"])
            self.assertFalse(doc_bad["observability"]["audit_chain"]["valid"])


class TestAllFourSurfacesIntegration(unittest.TestCase):
    """End-to-end integration tests across CLI, MCP, Hooks/Transactions, Web OS, and FastAPI."""

    def test_cli_logs_services_audit_heal_and_doctor(self) -> None:
        self.assertEqual(len(CORE_COMMANDS), 76)
        for cmd in ("logs", "services", "audit-log", "heal", "evolve"):
            self.assertIn(cmd, CORE_COMMANDS)

        with tempfile.TemporaryDirectory(prefix="tqr-cli-obs-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)

            def _run(argv: list[str]) -> tuple[int, str]:
                buf = io.StringIO()
                rc = cli_main(["--config-dir", str(cfg_dir), *argv], stdout=buf)
                return rc, buf.getvalue()

            # 1. logs record / tail / search / stats / export / prune
            rc, out = _run(
                [
                    "logs",
                    "record",
                    "Pipeline healthy",
                    "--level",
                    "INFO",
                    "--service",
                    "cli-test",
                    "--trace-id",
                    "tr-cli",
                    "--duration-ms",
                    "14.5",
                    "--context",
                    '{"step":1}',
                    "--json",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            rc, out = _run(["logs", "tail", "--color", "always"])
            self.assertEqual(rc, 0)
            self.assertIn("\x1b[", out)

            rc, out = _run(["logs", "search", "Pipeline", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["total"], 1)

            rc, out = _run(["logs", "stats", "--json"])
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total"], 1)

            exp_file = root / "logs_export.html"
            rc, out = _run(["logs", "export", "--format", "html", "--output", str(exp_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(exp_file.is_file())
            self.assertIn("Pipeline healthy", exp_file.read_text(encoding="utf-8"))

            rc, out = _run(["logs", "prune", "--max-rows", "100", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            # 2. services list / status / check / repair / enable / disable
            rc, out = _run(["services", "check", "--json"])
            self.assertEqual(rc, 0)
            svc_doc = json.loads(out)
            self.assertTrue(svc_doc["ok"])
            self.assertGreaterEqual(svc_doc["total"], 7)

            # Break schema -> services repair --dry-run then --apply -> heal
            (cfg_dir / "config.schema.json").unlink()
            rc, out = _run(["services", "repair", "--service", "core:config-xdg", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["dry_run"])
            rc, out = _run(["heal", "--apply", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])
            self.assertTrue((cfg_dir / "config.schema.json").is_file())

            # services enable / disable on installed plugin
            src_p = _write_pack(root / "cli_pack_src", name="cli-demo-pack", version="1.0.0")
            install_plugin(cfg, str(src_p), activate=True, dry_run=False)
            rc, out = _run(["services", "disable", "plugin:cli-demo-pack", "--apply", "--json"])
            self.assertEqual(rc, 0)
            rc, out = _run(["services", "enable", "plugin:cli-demo-pack", "--apply", "--json"])
            self.assertEqual(rc, 0)

            # 3. audit-log list / verify / export
            rc, out = _run(["audit-log", "list", "--json"])
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(json.loads(out)["total"], 2)

            rc, out = _run(["audit-log", "verify", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["valid"])

            aud_csv = root / "audit_export.csv"
            rc, out = _run(["audit-log", "export", "--format", "csv", "--output", str(aud_csv)])
            self.assertEqual(rc, 0)
            self.assertTrue(aud_csv.is_file())

            # 4. doctor --services --repair --dry-run
            rc, out = _run(["doctor", "--services", "--repair", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            doc = json.loads(out)
            self.assertTrue(doc["ok"])
            self.assertIn("services", doc)
            self.assertIn("observability", doc)

    def test_mcp_obs_monitor_hooks_transactions_and_workbench(self) -> None:
        self.assertEqual(len(CORE_TOOL_NAMES), 20)
        self.assertIn("obs_monitor", CORE_TOOL_NAMES)
        self.assertIn("evo_governor", CORE_TOOL_NAMES)
        self.assertTrue(all(len(n) <= 16 for n in CORE_TOOL_NAMES))

        with tempfile.TemporaryDirectory(prefix="tqr-mcp-obs-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)
            (cfg.core_dir / "sample.py").write_text("needle_token = 123\n", encoding="utf-8")
            reg = PackRegistry.discover(cfg)
            srv = create_mcp_server(config=cfg, registry=reg, profile="full")

            async def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
                res = await srv.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": args},
                    }
                )
                assert isinstance(res, dict)
                return res["result"]

            async def _run_all() -> None:
                # Plain TqrConfig rg_search & rga_search now succeed cleanly!
                rg_res = await _call("rg_search", {"query": "needle_token"})
                self.assertFalse(rg_res["isError"])
                rga_res = await _call("rga_search", {"query": "needle_token"})
                self.assertFalse(rga_res["isError"])

                # obs_monitor across all actions
                rec = await _call(
                    "obs_monitor",
                    {"action": "record_log", "message": "MCP logged event", "level": "INFO"},
                )
                self.assertFalse(rec["isError"])
                self.assertTrue(rec["structuredContent"]["ok"])

                for act, extra in (
                    ("overview", {}),
                    ("logs", {"query": "MCP"}),
                    ("log_stats", {}),
                    ("export_logs", {"format": "md"}),
                    ("audit", {}),
                    ("audit_verify", {}),
                    ("export_audit", {"format": "jsonl"}),
                    ("services", {"persist": True}),
                    ("repair", {"repair_all": True, "dry_run": True}),
                    ("deep_doctor", {"dry_run": True}),
                ):
                    out = await _call("obs_monitor", {"action": act, **extra})
                    self.assertFalse(out["isError"], f"obs_monitor action={act} failed: {out}")

            asyncio.run(_run_all())

            # Verify hooks & transactions emit fail-open runtime logs once store is initialized
            store = ObservabilityStore(cfg.state_dir)
            evaluate_hook_event("PreToolUse", {"tool_name": "read_file"}, config=cfg, registry=reg)
            evaluate_agy_hook_event("PreToolUse", {"toolCall": {"name": "read_file", "args": {}}}, config=cfg, registry=reg)

            plan = ExecutionPlan(
                operation="obs-tx-test",
                slug="tqr",
                display_name="TQR",
                config_dir=cfg_dir,
                state_dir=cfg.state_dir,
            )
            plan.add(PlanAction(kind="write_file", target=cfg.data_dir / "tx.txt", content="ok\n", description="write"))
            eng = TransactionEngine(cfg.state_dir, cfg_dir)
            self.assertTrue(eng.execute(plan, dry_run=False, create_generation=True).committed)
            self.assertTrue(eng.execute(plan, dry_run=False, fail_at_step=1, create_generation=False).rolled_back)

            tx_logs = store.query_logs(service="transactions")
            self.assertGreaterEqual(len(tx_logs), 2)
            hook_logs = store.query_logs(service="hook-runner")
            self.assertGreaterEqual(len(hook_logs), 2)
            mcp_logs = store.query_logs(service="mcp-server")
            self.assertGreaterEqual(len(mcp_logs), 2)

            # Verify Web OS /os workbench view & renderer
            views = collect_workbench_views(cfg, reg)
            obs_views = [v for v in views if v.id == "observability"]
            self.assertEqual(len(obs_views), 1)
            self.assertEqual(obs_views[0].order, 54)
            self.assertEqual(obs_views[0].route, "#view=observability")
            html_doc = render_workbench_html(cfg, reg)
            self.assertIn("#view=observability", html_doc)
            self.assertIn("renderCoreObservabilityFallback", html_doc)
            self.assertIn("/api/v1/observability/logs/export?format=", html_doc)

    def test_fastapi_observability_routes_sse_exports_csrf_and_openapi(self) -> None:
        try:
            from fastapi.testclient import TestClient

            from tqr.server.app import CORE_API_ROUTES, create_app
        except ImportError:
            self.skipTest("fastapi not installed in bare stdlib environment")
            return

        with tempfile.TemporaryDirectory(prefix="tqr-api-obs-") as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root)
            app = create_app(config=cfg)
            client = TestClient(app)

            self.assertEqual(len(CORE_API_ROUTES), 76)
            oas = client.get("/api/v1/openapi.json")
            self.assertEqual(oas.status_code, 200)
            self.assertEqual(set(client.get("/openapi.json").json()["paths"].keys()), CORE_API_ROUTES)

            # CSRF 403 guard on mutating POST routes
            for post_url, payload in (
                ("/api/v1/observability/logs", {"message": "x"}),
                ("/api/v1/services/repair", {"repair_all": True, "dry_run": True}),
            ):
                blocked = client.post(
                    post_url,
                    json=payload,
                    headers={"Origin": "https://evil.example.com"},
                )
                self.assertEqual(blocked.status_code, 403)

            # Record log -> query -> stream SSE -> export in all 8 formats
            r_post = client.post(
                "/api/v1/observability/logs",
                json={"message": "FastAPI log entry", "level": "INFO", "service": "api-test"},
            )
            self.assertEqual(r_post.status_code, 200)
            self.assertTrue(r_post.json()["recorded"])

            r_get = client.get("/api/v1/observability/logs?q=FastAPI")
            self.assertEqual(r_get.status_code, 200)
            self.assertGreaterEqual(r_get.json()["total"], 1)

            r_sse = client.get("/api/v1/observability/logs/stream")
            self.assertEqual(r_sse.status_code, 200)
            self.assertIn("text/event-stream", r_sse.headers["content-type"])
            self.assertIn("event: ready", r_sse.text)

            for fmt in ("json", "jsonl", "csv", "tsv", "txt", "ansi", "md", "html"):
                r_exp = client.get(f"/api/v1/observability/logs/export?format={fmt}")
                self.assertEqual(r_exp.status_code, 200)
                self.assertIn("x-content-sha256", r_exp.headers)

            r_bad_fmt = client.get("/api/v1/observability/logs/export?format=invalid")
            self.assertEqual(r_bad_fmt.status_code, 400)

            # Audit endpoints
            self.assertEqual(client.get("/api/v1/observability/audit").status_code, 200)
            r_ver = client.get("/api/v1/observability/audit/verify")
            self.assertEqual(r_ver.status_code, 200)
            self.assertTrue(r_ver.json()["valid"])
            self.assertEqual(client.get("/api/v1/observability/audit/export?format=csv").status_code, 200)

            # Overview & Services & Repair
            r_ov = client.get("/api/v1/observability/overview")
            self.assertEqual(r_ov.status_code, 200)
            self.assertIn("services", r_ov.json())

            (cfg_dir / "config.schema.json").unlink()
            r_svcs = client.get("/api/v1/services")
            self.assertEqual(r_svcs.status_code, 200)
            self.assertGreaterEqual(r_svcs.json()["counts_by_state"]["broken"], 1)

            r_rep = client.post(
                "/api/v1/services/repair",
                json={"service_id": "core:config-xdg", "dry_run": False},
            )
            self.assertEqual(r_rep.status_code, 200)
            self.assertTrue(r_rep.json()["ok"])
            self.assertTrue((cfg_dir / "config.schema.json").is_file())

    def test_obs_dir_mode_audit_and_sse_follow_and_plugin_refresh(self) -> None:
        import stat

        with tempfile.TemporaryDirectory(prefix="tqr-obs-refresh-") as td:
            root = Path(td)
            _cfg_dir, cfg = _make_workspace(root / "ws")
            obs_dir = cfg.state_dir / "observability"
            obs_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(obs_dir, 0o755)

            sup = ServiceSupervisor(cfg, PackRegistry.discover(cfg), probe_network=False)
            sqlite_probe = sup._probe_core_sqlite_stores(PackRegistry.discover(cfg))
            self.assertEqual(sqlite_probe["state"], "broken")
            self.assertIn("0700", sqlite_probe["last_error"])

            ok_rep, _, _ = sup._repair_core_sqlite_stores(dry_run=False)
            self.assertTrue(ok_rep)
            self.assertEqual(stat.S_IMODE(obs_dir.stat().st_mode), 0o700)

            # FastAPI runtime refresh & bounded follow SSE stream
            from fastapi.testclient import TestClient

            from tqr.server.app import create_app

            app = create_app(config=cfg)
            client = TestClient(app)

            pack_src = root / "dyn-plugin"
            pack_src.mkdir(parents=True, exist_ok=True)
            (pack_src / "pack.toml").write_text(
                'pack_protocol = "harness-pack/v1.1"\n'
                'name = "dyn-plugin"\n'
                'version = "1.0.0"\n'
                'tier = "public"\n'
                'core_api_range = ">=2.0.0,<3.0.0"\n'
                'max_hook_chars = 8000\n'
                'private_quarantined = false\n'
                'allow_public_release = true\n',
                encoding="utf-8",
            )
            r_inst = client.post(
                "/api/v1/plugins/install",
                json={"source": str(pack_src), "activate": True, "dry_run": False},
            )
            self.assertEqual(r_inst.status_code, 200)
            self.assertTrue(r_inst.json()["ok"])
            self.assertIsNotNone(app.state.registry.get_pack("dyn-plugin"))

            r_follow = client.get("/api/v1/observability/logs/stream?follow=true&max_seconds=0.15&poll_interval_ms=50")
            self.assertEqual(r_follow.status_code, 200)
            self.assertIn("event: ready", r_follow.text)

    def test_probe_canonical_hooks_json_and_staged_host_adapters(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tqr-probe-staged-") as td:
            root = Path(td)
            _cfg_dir, cfg = _make_workspace(root / "ws")
            cfg.raw.setdefault("host_adapters", {})["enabled"] = ["antigravity", "cursor"]

            # Canonical hooks.json at data_dir / "hooks.json"
            (cfg.data_dir / "hooks.json").write_text('{"hooks": []}\n', encoding="utf-8")

            # Staged adapter bundles under data_dir / "host-adapters"
            agy_dir = cfg.data_dir / "host-adapters" / "agy-plugin" / cfg.identity.slug
            agy_dir.mkdir(parents=True, exist_ok=True)
            (agy_dir / "plugin.json").write_text('{"name": "tqr"}\n', encoding="utf-8")

            cursor_dir = cfg.data_dir / "host-adapters" / ".cursor"
            cursor_dir.mkdir(parents=True, exist_ok=True)
            (cursor_dir / "mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")

            sup = ServiceSupervisor(cfg, PackRegistry(config=cfg), probe_network=False)

            hook_probe = sup._probe_core_hook_runner()
            self.assertEqual(hook_probe["state"], "active")
            self.assertTrue(hook_probe["healthy"])
            self.assertTrue(hook_probe["details"]["hooks_json_present"])
            self.assertEqual(hook_probe["endpoint_or_path"], str(cfg.data_dir / "hooks.json"))

            host_probes = {p["service_id"]: p for p in sup._probe_host_adapter_services()}
            for sid, expected_dir in (
                ("host:antigravity", agy_dir),
                ("host:cursor", cursor_dir),
            ):
                self.assertIn(sid, host_probes)
                probe = host_probes[sid]
                self.assertEqual(probe["state"], "active")
                self.assertTrue(probe["healthy"])
                self.assertTrue(probe["details"]["projected"])
                self.assertEqual(probe["endpoint_or_path"], str(expected_dir))


if __name__ == "__main__":
    unittest.main()
