"""Comprehensive tests for Wave-11 VaultMountService, Palace v2, Sibling Bridges, SQLite Control Plane, and Extended CLI."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tqr.bridges.siblings import (
    DEFAULT_SIBLING_SPECS,
    bridge_cortex_status,
    bridge_eloquence_audit,
    bridge_orthography_check,
    bridge_pause_effect_extract,
    bridge_qloom_verify,
    bridge_qualitas_spc,
    bridge_quipu_attest,
    bridge_roster_list,
    bridge_rostra_adjudicate,
    bridge_statefuzz_verify,
    probe_sibling_bridges,
    register_sibling_bridge,
    unregister_sibling_bridge,
)
from tqr.cli.commands_extended import EXTENDED_CORE_COMMANDS
from tqr.cli.main import CORE_COMMANDS, build_parser
from tqr.cli.main import main as cli_main
from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.palace.graph import PalaceGraph, fsrs_schedule, normalize_wing_id
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.registry import PackRegistry
from tqr.server.app import CORE_API_ROUTES, create_app
from tqr.server.storage_sqlite import ControlPlaneStorage
from tqr.vaults.service import (
    VaultMountService,
    build_readonly_sqlite_uri,
    discover_fts5_tables,
)


def _make_workspace(tmp_path: Path, *, slug: str = "tqr") -> tuple[Path, TqrConfig]:
    home = tmp_path / "home"
    cfg_dir = home / ".config" / slug
    data_dir = home / ".local" / "share" / slug
    state_dir = home / ".local" / "state" / slug
    cache_dir = home / ".cache" / slug
    umbrella = home / "src" / slug
    packs_dir = umbrella / f"{slug}-packs"
    legacy_ai = home / ".ai"

    for d in (
        cfg_dir / "conf.d",
        cfg_dir / "profiles",
        cfg_dir / "secrets",
        data_dir / "vaults",
        data_dir / "indexes",
        data_dir / "workflows",
        state_dir / "generations",
        state_dir / "logs",
        cache_dir,
        umbrella / f"{slug}-core",
        umbrella / f"{slug}-genesis",
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        legacy_ai,
    ):
        d.mkdir(parents=True, exist_ok=True)

    env_prefix = slug.upper().replace("-", "_")
    (cfg_dir / "identity.toml").write_text(
        textwrap.dedent(
            f"""\
            schema_version = "1.0"

            [framework]
            slug = "{slug}"
            display_name = "{slug.upper()}"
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

    search_toml = ", ".join(
        json.dumps(str(p))
        for p in (packs_dir / "batteries", packs_dir / "public", packs_dir / "private")
    )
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
            core_dir = "{umbrella / f'{slug}-core'}"
            genesis_dir = "{umbrella / f'{slug}-genesis'}"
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
            enabled = ["battery-sdd"]

            [server]
            bind_host = "{DEFAULT_LOOPBACK_HOST}"
            port = 8010
            base_url = "http://{DEFAULT_LOOPBACK_HOST}:8010"

            [host_adapters]
            enabled = ["antigravity"]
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
    return cfg_dir, load_config(config_dir=cfg_dir)


def _create_sample_fts5_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.execute(
                "CREATE VIRTUAL TABLE docs_fts USING fts5(doc_id, title, content)"
            )
            conn.execute(
                "INSERT INTO docs_fts (doc_id, title, content) VALUES (?, ?, ?)",
                (
                    "DOC-1",
                    "Popperian Falsifiability",
                    "Refutation criteria enforce empirical hypothesis testing and error control.",
                ),
            )
            conn.execute(
                "INSERT INTO docs_fts (doc_id, title, content) VALUES (?, ?, ?)",
                (
                    "DOC-2",
                    "Bernstein Disjointness",
                    "Parallel workers must keep disjoint write sets across execution waves.",
                ),
            )
    finally:
        conn.close()


def _create_sample_plain_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.execute("CREATE TABLE symbols (name TEXT, kind TEXT, summary TEXT)")
            conn.execute(
                "INSERT INTO symbols VALUES (?, ?, ?)",
                ("verify_weave", "function", "Checks Kahn DAG and Bernstein write sets."),
            )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. VaultMountService (Read-Only mode=ro&immutable=1, FTS5, Fallback)
# ---------------------------------------------------------------------------


def test_vault_mount_service_readonly_fts5_like_fallback_and_zero_source_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TQR_LEGACY_ROOT", raising=False)
    _cfg_dir, config = _make_workspace(tmp_path)
    legacy_root = config.legacy_ai_path

    # Populate synthetic legacy FTS5 DB, plain SQLite DB, and domain-nested FTS DB.
    fts_db = legacy_root / "var" / "indexes" / "science_library_fts.db"
    plain_db = legacy_root / "var" / "state" / "codegraph.sqlite"
    nested_db = legacy_root / "domains" / "alpha" / "archive" / "alpha_worldview_fts.sqlite3"
    _create_sample_fts5_db(fts_db)
    _create_sample_plain_db(plain_db)
    _create_sample_fts5_db(nested_db)

    class _VaultPack:
        name = "demo-vault-pack"
        version = "1.0.0"
        tier = "public"

        @hookimpl
        def register_data_vaults(self) -> list[dict[str, Any]]:
            return [
                {
                    "vault_id": "science-corpus",
                    "pack": "demo-vault-pack",
                    "tier": "public",
                    "relative_path": "vaults/science-corpus",
                    "read_only": True,
                    "source_index": "science_library_fts",
                }
            ]

    reg = PackRegistry(config=config)
    reg.register_plugin(_VaultPack())

    # Snapshot source directory state & SHA-256 before mounting/querying.
    before_entries = sorted(p.name for p in fts_db.parent.iterdir())
    before_sha = hashlib.sha256(fts_db.read_bytes()).hexdigest()

    uri = build_readonly_sqlite_uri(fts_db)
    assert uri.startswith("file:")
    assert "mode=ro&immutable=1" in uri
    assert discover_fts5_tables(fts_db) == ["docs_fts"]

    svc = VaultMountService(config=config, registry=reg)
    mount_report = svc.mount_vaults(materialize=True)
    assert mount_report["vault_count"] == 1
    assert mount_report["index_count"] >= 3
    assert config.vaults_dir.is_dir()
    assert not (config.vaults_dir / "science-corpus").exists()
    assert (config.indexes_dir / "science_library_fts.db").is_symlink()
    assert (config.indexes_dir / "alpha_worldview_fts.db").is_symlink()

    # Exact FTS5 query, prefix stem query, + short alias query ("science" -> "science_library_fts").
    res_fts = svc.search_index("science_library_fts", "falsifiability", limit=5)
    assert res_fts["mounted"] is True
    assert res_fts["read_only"] is True
    assert res_fts["mode"] == "ro+immutable"
    assert res_fts["engine"] == "fts5"
    assert res_fts["count"] == 1
    assert res_fts["hits"][0]["fields"]["doc_id"] == "DOC-1"

    res_prefix = svc.search_index("science_library_fts", "falsif", limit=5)
    assert res_prefix["mounted"] is True
    assert res_prefix["engine"] == "fts5"
    assert res_prefix["count"] == 1
    assert res_prefix["hits"][0]["fields"]["doc_id"] == "DOC-1"

    res_alias = svc.search_index("science", "Bernstein", limit=5)
    assert res_alias["mounted"] is True
    assert res_alias["count"] == 1
    assert res_alias["hits"][0]["fields"]["doc_id"] == "DOC-2"

    # LIKE fallback on non-FTS5 SQLite DB.
    res_like = svc.search_index("codegraph", "verify_weave", limit=5)
    assert res_like["mounted"] is True
    assert res_like["engine"] == "like_fallback"
    assert res_like["count"] == 1

    # Aggregated search_all across FTS5 indexes.
    res_all = svc.search_all("Bernstein", limit=5)
    assert res_all["mounted"] is True
    assert res_all["count"] >= 1

    # Confirm ZERO WAL/SHM files or byte mutations in legacy source dir!
    after_entries = sorted(p.name for p in fts_db.parent.iterdir())
    after_sha = hashlib.sha256(fts_db.read_bytes()).hexdigest()
    assert after_entries == before_entries
    assert after_sha == before_sha

    # Standalone empty machine fallback (absent index returns mounted=False, hits=[]).
    empty_svc = VaultMountService(
        config=config,
        registry=PackRegistry(config=config),
        legacy_root=tmp_path / "nonexistent_legacy",
        vaults_dir=tmp_path / "empty_vaults",
        indexes_dir=tmp_path / "empty_indexes",
    )
    missing = empty_svc.search_index("missing_index", "anything")
    assert missing["mounted"] is False
    assert missing["hits"] == []
    assert empty_svc.search_all("anything")["hits"] == []


# ---------------------------------------------------------------------------
# 2. Durable SQLite Control Plane (Survives Fresh create_app() Restarts)
# ---------------------------------------------------------------------------


def test_durable_sqlite_control_plane_persists_across_create_app_restarts(tmp_path: Path) -> None:
    _cfg_dir, config = _make_workspace(tmp_path)

    # First server lifecycle: write records across all durable control-plane domains.
    app1 = create_app(config=config)
    client1 = TestClient(app1)

    assert set(client1.get("/openapi.json").json()["paths"].keys()) == CORE_API_ROUTES
    db_file = config.state_dir / "control_plane.sqlite3"
    assert db_file.is_file()
    assert ControlPlaneStorage(config.state_dir).summary()["journal_mode"] == "wal"

    assert (
        client1.post(
            "/api/v1/os/kaizen/adr",
            json={
                "adr_id": "ADR-W11-01",
                "title": "Durable SQLite Control Plane",
                "status": "accepted",
                "decision": "Persist OS state in control_plane.sqlite3 WAL mode.",
            },
        ).status_code
        == 200
    )
    assert (
        client1.post(
            "/api/v1/forge/orgs",
            json={"slug": "custom-org", "visibility": "public", "role": "labs"},
        ).status_code
        == 200
    )
    assert (
        client1.post(
            "/api/v1/forge/repos",
            json={"name": "demo-repo", "org": "custom-org", "has_git": True},
        ).status_code
        == 200
    )
    assert (
        client1.post(
            "/api/v1/factory/work-orders",
            json={"order_id": "WO-100", "title": "Build Wave 11", "stage": "implement"},
        ).status_code
        == 200
    )
    assert (
        client1.post(
            "/api/v1/factory/andon",
            json={"hold_id": "ANDON-100", "stage": "holdout-qa", "severity": "high", "reason": "Gate check"},
        ).status_code
        == 200
    )
    assert (
        client1.post(
            "/api/v1/enterprise/issues",
            json={"issue_id": "ENT-100", "title": "Audit release allowlist", "priority": "high"},
        ).status_code
        == 200
    )
    led_resp = client1.post(
        "/api/v1/enterprise/ledger",
        json={"entry_id": "LED-100", "account": "ops.compute", "kind": "debit", "amount_cents": 2500},
    )
    assert led_resp.status_code == 200
    assert (
        client1.post(
            "/api/v1/os/events",
            json={"event_id": "EVT-100", "topic": "wave11.verified", "source": "builder"},
        ).status_code
        == 200
    )

    # Fresh create_app() restart against the exact same state_dir -> ALL records survive!
    app2 = create_app(config=config)
    client2 = TestClient(app2)

    assert any(a["adr_id"] == "ADR-W11-01" for a in client2.get("/api/v1/os/kaizen/adr").json()["adrs"])
    assert any(o["slug"] == "custom-org" for o in client2.get("/api/v1/forge/orgs").json()["orgs"])
    assert any(r["name"] == "demo-repo" for r in client2.get("/api/v1/forge/repos").json()["repos"])
    assert any(
        w["order_id"] == "WO-100"
        for w in client2.get("/api/v1/factory/work-orders").json()["work_orders"]
    )
    assert any(h["hold_id"] == "ANDON-100" for h in client2.get("/api/v1/factory/andon").json()["holds"])
    assert any(
        i["issue_id"] == "ENT-100"
        for i in client2.get("/api/v1/enterprise/issues").json()["issues"]
    )
    ledger_entries = client2.get("/api/v1/enterprise/ledger").json()["entries"]
    assert len(ledger_entries) >= 2
    assert ledger_entries[-1]["entry_id"] == "LED-100"
    assert ledger_entries[-1]["prev_hash"] == ledger_entries[-2]["record_hash"]
    assert any(e["event_id"] == "EVT-100" for e in client2.get("/api/v1/os/events").json()["events"])

    # Cross-origin POST blocked on new mutating endpoints too.
    for path, body in (
        ("/api/v1/factory/andon", {"stage": "qa", "reason": "cross origin test"}),
        ("/api/v1/enterprise/issues", {"title": "cross origin issue"}),
        ("/api/v1/os/events", {"topic": "evil.event"}),
    ):
        resp = client2.post(path, json=body, headers={"Origin": "https://evil.example"})
        assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 3. Knowledge Palace v2 (8-Field Tunnels, Dedup, Anchors, PPR, FSRS v5, Search)
# ---------------------------------------------------------------------------


def test_palace_v2_tunnels_anchors_ppr_fsrs_and_corpus_lending(tmp_path: Path) -> None:
    assert normalize_wing_id("Alpha-Wing") == "alpha_wing"

    _cfg_dir, config = _make_workspace(tmp_path)
    fts_db = config.legacy_ai_path / "var" / "indexes" / "science_library_fts.db"
    _create_sample_fts5_db(fts_db)

    # Create synthetic pack directories & anchor files including cross-root okf & `_and_` fallback.
    alpha_root = tmp_path / "packs" / "alpha_wing"
    beta_root = tmp_path / "packs" / "beta_wing"
    okf_root = tmp_path / "packs" / "okf"
    (alpha_root / "standards").mkdir(parents=True)
    (beta_root / "ccm" / "standards").mkdir(parents=True)
    (okf_root / "standards").mkdir(parents=True)

    (alpha_root / "standards" / "alpha_anchor.md").write_text("# Alpha\n", encoding="utf-8")
    (beta_root / "ccm" / "standards" / "executive_decision_systems.md").write_text(
        "# Executive Decisions\n", encoding="utf-8"
    )
    (okf_root / "standards" / "shared_gate.md").write_text("# Shared Gate\n", encoding="utf-8")

    tunnel_shared = {
        "id": "tunnel_alpha_beta_01",
        "domain_a": "alpha-wing",
        "domain_b": "beta_wing",
        "type": "operational_bridge",
        "hall": "methodological",
        "weight": 0.92,
        "bidirectional": True,
        "corpus_lending": ["science"],
        "boundary_object": "Deterministic Verification Matrix",
        "node_a": "domains/alpha_wing/standards/alpha_anchor.md",
        "node_b": "domains/beta_wing/ccm/standards/prefix_and_executive_decision_systems.md",
    }
    tunnel_cross_okf = {
        "id": "tunnel_alpha_okf_02",
        "domain_a": "alpha_wing",
        "domain_b": "okf",
        "type": "governance_gate",
        "hall": "verification_gate",
        "weight": 0.55,
        "bidirectional": True,
        "corpus_lending": ["science"],
        "boundary_object": "Cross-Root Anchor Gate",
        "node_a": "okf/standards/shared_gate.md",
        "node_b": "okf/standards/shared_gate.md",
    }

    wings_payload = [
        {
            "id": "alpha_wing",
            "name": "Alpha Wing",
            "aliases": ["alpha-wing"],
            "tunnels": [tunnel_shared, tunnel_cross_okf],
        },
        {
            "id": "beta_wing",
            "name": "Beta Wing",
            # Duplicate bilateral declaration must deduplicate cleanly by `id`!
            "tunnels": [dict(tunnel_shared)],
        },
        {
            "id": "okf",
            "name": "OKF Wing",
            "tunnels": [],
        },
    ]

    vault_svc = VaultMountService(config=config, registry=PackRegistry(config=config))
    graph = PalaceGraph.from_wings(
        wings_payload,
        pack_roots={"alpha-wing": alpha_root, "beta_wing": beta_root, "okf": okf_root},
        vault_service=vault_svc,
    )

    tunnels = graph.list_tunnels(resolve_anchors=True)
    assert len(tunnels) == 2
    wings_list = {w["id"]: w for w in graph.list_wings()}
    assert "alpha-wing" in wings_list["alpha_wing"]["aliases"]
    assert len(wings_list["alpha_wing"]["tunnels"]) == 2
    assert len(wings_list["beta_wing"]["tunnels"]) == 1
    anchors = graph.verify_anchors()
    assert anchors["all_resolved"] is True
    assert anchors["node_a_resolved"] == 2
    assert anchors["node_b_resolved"] == 2

    # PPR traversal from alpha-wing (normalized to alpha_wing): seed #1, beta_wing outranks okf (0.92 > 0.55).
    ppr = graph.ppr_traverse("alpha-wing", alpha=0.85, iterations=25, top_k=5)
    assert ppr["seed_wing"] == "alpha_wing"
    ranked_ids = [r["wing"] for r in ppr["ranked_wings"]]
    assert ranked_ids[0] == "alpha_wing"
    assert ranked_ids.index("beta_wing") < ranked_ids.index("okf")

    # Cross-wing corpus_lending FTS5 search via VaultMountService.
    search_res = graph.search("falsifiability", seed_wing="alpha-wing", limit=5)
    assert search_res["corpus_mounted"] is True
    assert search_res["corpus_hits_count"] == 1
    assert "science" in search_res["lending_corpora"]

    # FSRS v5 scheduler checks (initial, review Good/Easy, lapse Again, validation).
    init_good = fsrs_schedule(0.0, 5.0, 3)
    assert init_good["algorithm"] == "fsrs-v5"
    assert init_good["scheduled_days"] >= 1
    review_good = fsrs_schedule(init_good["next_stability"], init_good["next_difficulty"], 3, elapsed_days=3.0)
    assert review_good["next_stability"] > init_good["next_stability"]
    lapse = fsrs_schedule(review_good["next_stability"], review_good["next_difficulty"], 1, elapsed_days=5.0)
    assert lapse["scheduled_days"] == 1
    assert lapse["state"] == "relearning"
    with pytest.raises(ValueError):
        fsrs_schedule(1.0, 5.0, 9)

    # FastAPI Palace traverse & search routes work cleanly.
    app = create_app(config=config)
    client = TestClient(app)
    assert client.get("/api/v1/palace/traverse", params={"seed_wing": "okf"}).status_code == 200
    assert (
        client.post("/api/v1/palace/traverse", json={"seed_wing": "okf", "iterations": 10}).status_code
        == 200
    )
    assert client.get("/api/v1/palace/search", params={"q": "falsifiability"}).status_code == 200
    assert client.post("/api/v1/palace/search", json={"query": "Bernstein"}).status_code == 200


# ---------------------------------------------------------------------------
# 4. Optional Sibling Bridges (Probe, Dynamic Registration, Masked-Import Fallback)
# ---------------------------------------------------------------------------


def test_sibling_bridges_probe_dynamic_register_and_masked_import_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert len(DEFAULT_SIBLING_SPECS) == 10

    # Mask every default sibling module in sys.modules -> all degrade cleanly to pure stdlib!
    for spec in DEFAULT_SIBLING_SPECS:
        monkeypatch.setitem(sys.modules, spec.module_name, None)

    probed = probe_sibling_bridges()
    assert len(probed) >= 10
    for spec in DEFAULT_SIBLING_SPECS:
        assert probed[spec.alias]["installed"] is False
        assert probed[spec.alias]["mode"] == "fallback"
        assert probed[spec.alias]["fallback_available"] is True

    # All 10 facade helpers execute deterministically under masked imports.
    assert bridge_quipu_attest("subj", "hello")["backend"] == "stdlib"
    assert bridge_qloom_verify([{"task_id": "a", "write_set": ["x.py"]}])["valid"] is True
    assert bridge_rostra_adjudicate(["a", "b"], [["a", "b"]])["accepted"] == ["a"]
    assert bridge_qualitas_spc(10.5, 9.5, 10.0, 0.1)["capable"] is True
    assert bridge_eloquence_audit("Write clear active sentences cleanly.")["passed"] is True
    md_ok = (
        "# Title\n\n"
        "[![Badge](https://example.invalid/b.svg)](LICENSE)\n\n"
        "---\n\n"
        "| Col | Value |\n| :--- | :--- |\n| A | `code` |\n\n"
        "Read [the guide](docs/GUIDE.md) for `command` usage.\n\n"
        "```markdown\n*Diataxis register: Explanation.*\n```\n"
    )
    assert bridge_eloquence_audit(md_ok, force_fallback=True)["passed"] is True
    md_banner = bridge_eloquence_audit(
        "# Title\n\n*Diataxis register: Explanation.*\n\nClean prose.\n",
        force_fallback=True,
    )
    assert md_banner["passed"] is False
    assert md_banner["meta_banners"] == 1
    md_em = bridge_eloquence_audit("Write clear prose\u2014avoid em-dashes.", force_fallback=True)
    assert md_em["passed"] is False
    assert md_em["em_dashes"] == 1
    assert bridge_orthography_check("Clean typography text.")["passed"] is True
    assert bridge_cortex_status()["status"] == "ready"
    assert bridge_roster_list()["backend"] == "stdlib"
    assert bridge_pause_effect_extract("Clause one. Clause two.", max_chars=256)["segment_count"] == 2
    assert bridge_statefuzz_verify(["s0", "s1"], [["s0", "s1"]], "s0")["valid"] is True

    # Dynamic runtime bridge registration (supports private pack bridges without core edits).
    reg_info = register_sibling_bridge("custom_philology", "json", extra_group="custom")
    assert reg_info["alias"] == "custom_philology"
    try:
        probed_dyn = probe_sibling_bridges()
        assert probed_dyn["custom_philology"]["installed"] is True
        assert probed_dyn["custom_philology"]["mode"] == "sibling"
    finally:
        assert unregister_sibling_bridge("custom_philology") is True


# ---------------------------------------------------------------------------
# 5. Extended Generic CLI Parity (71 Core Commands, Zero Collisions)
# ---------------------------------------------------------------------------


def test_extended_generic_cli_commands_and_json_outputs(tmp_path: Path) -> None:
    cfg_dir, config = _make_workspace(tmp_path)
    parser, _, _ = build_parser(config=config)

    sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
    registered = set(sub_actions[0].choices.keys())
    assert len(CORE_COMMANDS) == 76
    assert "plugin" in CORE_COMMANDS
    assert "logs" in CORE_COMMANDS
    assert "services" in CORE_COMMANDS
    assert "audit-log" in CORE_COMMANDS
    assert "heal" in CORE_COMMANDS
    assert "evolve" in CORE_COMMANDS
    assert len(EXTENDED_CORE_COMMANDS) == 53
    assert registered == set(CORE_COMMANDS)

    # Smoke-execute representative extended generic commands with --json.
    cases: list[list[str]] = [
        ["palace", "status", "--json"],
        ["palace", "fsrs", "--stability", "2.0", "--difficulty", "5.0", "--rating", "3", "--json"],
        ["vault", "status", "--json"],
        ["search", "doctor", "--json"],
        ["agent", "--json"],
        ["roster", "--force-fallback", "--json"],
        ["team", "status", "--json"],
        ["fleet", "status", "--json"],
        ["convoy", "status", "--json"],
        ["concurrency", "--json"],
        ["skill", "list", "--json"],
        ["skill-chain", "--json"],
        ["workflow", "list", "--json"],
        ["quipu", "attest", "--text", "sample", "--json"],
        ["qloom", "verify", "--json"],
        ["container", "profiles", "--json"],
        ["compute", "route", "--task", "unit test", "--json"],
        ["triad", "--json"],
        ["security-gate", "--text", "clean text", "--json"],
        ["secgate", "--text", "clean text", "--json"],
        ["cortex", "status", "--json"],
        ["bridge", "status", "--force-fallback", "--json"],
        ["exec-compact", "--text", "hello", "--json"],
        ["pause-effect", "--text", "Sentence one. Sentence two.", "--json"],
        ["fsm", "--json"],
        ["harness", "status", "--json"],
        ["enterprise", "status", "--json"],
        ["dashboard", "status", "--json"],
        ["bench", "--json"],
        ["audit", "--json"],
        ["maintain", "--json"],
        ["test", "--json"],
        ["compute", "status", "--json"],
        ["quota", "status", "--json"],
        ["wsl", "status", "--json"],
        ["colab", "status", "--json"],
        ["drive", "status", "--json"],
        ["catalog", "--json"],
        ["resources", "--json"],
        ["mcp-resources", "--json"],
        ["lexicon", "rag", "--json"],
        ["ai-lexicon", "--json"],
        ["it-lexicon", "tls", "--json"],
        ["commands", "--json"],
        ["advise", "--json"],
        ["domain", "--json"],
        ["info", "--json"],
        ["status", "--json"],
        ["version", "--json"],
        ["init", "--dry-run", "--json"],
        ["install", "--dry-run", "--json"],
        ["update", "--dry-run", "--json"],
        ["migrate", "--dry-run", "--json"],
        ["rollback", "--dry-run", "--json"],
        ["switch-profile", "minimal", "--dry-run", "--json"],
        ["server", "--dry-run"],
    ]
    for argv in cases:
        buf = io.StringIO()
        rc = cli_main(["--config-dir", str(cfg_dir), *argv], stdout=buf)
        assert rc == 0, f"Command failed: {argv} -> {buf.getvalue()}"
        parsed = json.loads(buf.getvalue())
        assert isinstance(parsed, dict)
