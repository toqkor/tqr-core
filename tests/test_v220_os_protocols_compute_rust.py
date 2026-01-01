"""Comprehensive v2.2.0 tests: PackGateway, publish-audit, protocols, Rust FFI, OS/AGY, compute, profiles, budget."""

from __future__ import annotations

import asyncio
import io
import json
import textwrap
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tqr import __version__
from tqr.bridges.compute import (
    load_container_profiles,
    probe_compute_status,
    probe_container_status,
    route_compute,
)
from tqr.cli.main import main as cli_main
from tqr.config import DEFAULT_LOOPBACK_HOST, VALID_PROFILES, TqrConfig, load_config
from tqr.hooks.prevention_triad import (
    ngram_overlap_ratio,
    redact_sensitive_text,
    stage_prevention_triad,
)
from tqr.hooks.runner import evaluate_agy_hook_event
from tqr.installer.planner import (
    AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET,
    AGY_MAX_MCP_TOOL_NAME_CHARS,
    adapt_workspace,
    estimate_agy_budgets,
    render_config_schema_json,
)
from tqr.installer.updater import run_update
from tqr.kernel import FallbackPythonKernel, get_kernel
from tqr.kernel.fast_search import PathJailError, bounded_fast_search, bounded_rga_search
from tqr.kernel.fsm_pdd import (
    FSMOracle,
    FuzzStateMachineEngine,
    ProductCapability,
    ProductEntity,
    ProductModel,
    ProductRule,
    TaskState,
)
from tqr.lifecycle.publish_audit import run_publish_audit
from tqr.mcp.server import CORE_TOOL_NAMES, MCP_PROTOCOL_VERSION, create_mcp_server
from tqr.protocols.qloom import (
    project_qloom_level,
    seal_qloom_packet,
    verify_qloom_packet,
)
from tqr.protocols.quipu import quipu_to_openapi_31, verify_quipu_v21_document
from tqr.protocols.toon import decode_toon, encode_toon
from tqr.sdk.bridges import PackGateway
from tqr.sdk.client import TqrClient
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.registry import PackRegistry
from tqr.server.agy_bridge import (
    introspect_agy_budgets,
    introspect_agy_hooks_telemetry,
    introspect_agy_sessions,
    introspect_agy_status,
)
from tqr.server.app import CORE_API_ROUTES, create_app
from tqr.vaults.service import VaultMountService


def _make_workspace(tmp_path: Path, *, profile: str = "default") -> tuple[Path, Path, TqrConfig]:
    home = tmp_path / "home"
    cfg_dir = home / ".config" / "tqr"
    data_dir = home / ".local" / "share" / "tqr"
    state_dir = home / ".local" / "state" / "tqr"
    cache_dir = home / ".cache" / "tqr"
    umbrella = home / "src" / "tqr"
    packs_dir = umbrella / "tqr-packs"
    legacy_ai = home / ".ai"

    for d in (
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
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        legacy_ai,
    ):
        d.mkdir(parents=True, exist_ok=True)

    (cfg_dir / "identity.toml").write_text(
        textwrap.dedent(
            """\
            schema_version = "1.0"

            [framework]
            slug = "tqr"
            display_name = "TQR"
            cli_binary = "tqr"
            env_prefix = "TQR"
            mode = "standard"
            pack_protocol = "harness-pack/v1"
            accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "tqr-pack/v1"]
            mcp_server_name = "tqr-mcp"
            hook_binary_name = "tqr-hook"
            plugin_namespace = "tqr"
            upstream_origin = "none"
            """
        ),
        encoding="utf-8",
    )
    (cfg_dir / "config.toml").write_text(
        textwrap.dedent(
            f"""\
            schema_version = "1.0"

            [profile]
            active = "{profile}"
            available = ["default", "minimal", "legacy-ai", "home-private", "work-clean"]
            mode = "modular"
            legacy_ai_path = "{legacy_ai}"
            preserve_legacy_ai = true
            legacy_ai_read_only_guard = true

            [paths]
            umbrella_src_dir = "{umbrella}"
            core_dir = "{umbrella / 'tqr-core'}"
            genesis_dir = "{umbrella / 'tqr-genesis'}"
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
            packs_search_paths = [
              "{packs_dir / 'batteries'}",
              "{packs_dir / 'public'}",
              "{packs_dir / 'private'}",
            ]
            default_pack_install_dir = "{packs_dir / 'public'}"

            [batteries]
            preset = "minimal"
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
    (cfg_dir / "config.schema.json").write_text(render_config_schema_json(), encoding="utf-8")
    return home, cfg_dir, load_config(config_dir=cfg_dir, profile=profile)


# ---------------------------------------------------------------------------
# 1. Opaque PackGateway & publish-audit opaque token firewall
# ---------------------------------------------------------------------------


def test_opaque_pack_gateway_mounts_codecs_without_core_coupling(tmp_path: Path) -> None:
    _home, _cfg_dir, config = _make_workspace(tmp_path)

    class _CodecPackPlugin:
        name = "codec-demo-pack"
        version = "1.0.0"
        tier = "public"
        pack_protocol = "harness-pack/v1.1"

        @hookimpl
        def register_context_codecs(self) -> list[dict[str, Any]]:
            return [
                {
                    "codec_id": "compact-wire",
                    "pack": "codec-demo-pack",
                    "version": "1.0",
                    "media_type": "text/x-compact-wire",
                    "extensions": [".cw"],
                    "description": "Opaque test codec mounted by external pack.",
                    "encode": lambda payload: f"CW<{payload}>",
                    "decode": lambda text: text.removeprefix("CW<").removesuffix(">"),
                    "verify": lambda text: {"valid": text.startswith("CW<")},
                }
            ]

    reg = PackRegistry(config=config)
    reg.register_plugin(_CodecPackPlugin())

    gw = PackGateway(reg)
    listed = gw.list_codecs()
    assert len(listed) == 1
    assert listed[0].codec_id == "compact-wire"
    assert listed[0].capabilities() == ["encode", "decode", "verify"]

    encoded = gw.invoke_codec("compact-wire", "encode", "hello")
    assert encoded == "CW<hello>"
    assert gw.invoke_codec("compact-wire", "decode", encoded) == "hello"
    assert gw.invoke_codec("compact-wire", "verify", encoded)["valid"] is True

    # MCP `gateway_codecs` tool surfaces the mounted opaque codec
    srv = create_mcp_server(config=config, registry=reg)
    assert all(len(name) <= AGY_MAX_MCP_TOOL_NAME_CHARS for name in CORE_TOOL_NAMES)
    resp = asyncio.run(
        srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "gateway_codecs", "arguments": {}},
            }
        )
    )
    assert isinstance(resp, dict)
    sc = resp["result"]["structuredContent"]
    assert sc["codecs_count"] == 1
    assert sc["codecs"][0]["codec_id"] == "compact-wire"


def test_publish_audit_blocks_private_codec_and_vault_tokens_without_self_trigger(
    tmp_path: Path,
) -> None:
    # Synthesize prohibited tokens from hex so test file contains zero literal leaks
    tok_codec = bytes.fromhex("73796e2d746578").decode("ascii")
    tok_vault = bytes.fromhex("6c6f63616c73656e64").decode("ascii")

    repo_a = tmp_path / "repo_a"
    repo_a.mkdir()
    (repo_a / "sample.py").write_text(f'LABEL = "{tok_codec}"\n', encoding="utf-8")
    res_a = run_publish_audit(repo_a, strict=True, require_allowlist=False)
    assert res_a.passed is False
    assert any(f.rule_id == "PRIV-TOKEN" for f in res_a.findings)

    repo_b = tmp_path / "repo_b"
    repo_b.mkdir()
    (repo_b / "sample.py").write_text(f'VAULT = "{tok_vault}"\n', encoding="utf-8")
    res_b = run_publish_audit(repo_b, strict=True, require_allowlist=False)
    assert res_b.passed is False
    assert any(f.rule_id == "PRIV-TOKEN" for f in res_b.findings)


# ---------------------------------------------------------------------------
# 2. Ported Generic Protocols, FSM/PDD, Fast Search, Prevention Triad, TqrClient
# ---------------------------------------------------------------------------


def test_quipu_v21_qloom_v20_toon_fsm_pdd_prevention_triad_and_client(tmp_path: Path) -> None:
    # TOON roundtrip
    rows = [{"id": "n1", "score": 10, "ok": True}, {"id": "n2", "score": 20, "ok": False}]
    assert decode_toon(encode_toon(rows)) == rows

    # QUIPU/2.1 QLAW_11 + QLAW_12 + OpenAPI 3.1.0 synthesis
    q21_doc = {
        "@info": {"title": "Core Telemetry Contract", "version": "2.2.0"},
        "$defs": {
            "Item": {
                "type": "object",
                "properties": {"id": {"type": "string"}, "count": {"type": "integer"}},
                "required": ["id"],
            }
        },
        "@schema": {
            "type": "object",
            "properties": {"item": {"$ref": "#/$defs/Item"}},
            "required": ["item"],
        },
        "@data": {"item": {"id": "ok-1", "count": 4}},
    }
    res_q21 = verify_quipu_v21_document(q21_doc)
    assert res_q21["valid"] is True
    oas = quipu_to_openapi_31(q21_doc)
    assert oas["openapi"] == "3.1.0"
    assert "Item" in oas["components"]["schemas"]

    bad_ref_doc = {
        "@info": {"title": "Broken", "version": "1.0.0"},
        "@schema": {"type": "object", "properties": {"x": {"$ref": "#/$defs/Missing"}}},
    }
    res_bad_ref = verify_quipu_v21_document(bad_ref_doc)
    assert res_bad_ref["valid"] is False
    assert any(f["law"] == "QLAW_12_REF_INTEGRITY" for f in res_bad_ref["findings"])

    # QLOOM/2.0 6-plane sealing, verification, tamper detection, and L4..L0 projection
    packet = seal_qloom_packet(
        {
            "@pulse": {"goal": "verify-core", "phase": "wave1"},
            "@loom": {"notes": ["keep zero domain"]},
            "@weave": {
                "tasks": [
                    {"task_id": "a", "write_set": ["src/a.py"]},
                    {"task_id": "b", "write_set": ["src/b.py"]},
                ]
            },
            "@contracts": {"max_chars": 8000},
            "@vault": {"tainted_blob": "isolated"},
        }
    )
    assert verify_qloom_packet(packet)["valid"] is True
    l0 = project_qloom_level(packet, level="L0")
    assert set(l0.keys()) == {"version", "@pulse", "@seal", "projection_level"}
    l4 = project_qloom_level(packet, level="L4")
    assert "@vault" in l4

    tampered = dict(packet)
    tampered["@pulse"] = {"goal": "mutated"}
    tampered_res = verify_qloom_packet(tampered)
    assert tampered_res["valid"] is False
    assert any(f["law"] == "LAW_01_KNOT_SEAL" for f in tampered_res["findings"])

    # FSM + PDD
    ok_seq, verdict = FSMOracle.validate_sequence(
        [
            TaskState.REASONING,
            TaskState.SANDBOX_COMPUTE,
            TaskState.CRITIQUE_GATE,
            TaskState.MUTATION_PREPARE,
            TaskState.SYNTHESIS,
        ],
        is_mutation_task=True,
    )
    assert ok_seq is True and verdict == "VALID_SEQUENCE"

    bad_seq, _ = FSMOracle.validate_sequence(
        [TaskState.REASONING, TaskState.MUTATION_PREPARE, TaskState.SYNTHESIS],
        is_mutation_task=False,
    )
    assert bad_seq is False

    fuzzed = FuzzStateMachineEngine(seed=7).generate_fuzz_sequences(
        intent_type="refactoring", is_mutation=True, trials=15
    )
    assert len(fuzzed) >= 1

    model = ProductModel(
        name="tqr-core",
        version="2.2.0",
        entities=[ProductEntity(name="Pack", description="Plugin unit")],
        capabilities=[ProductCapability(name="Verify", description="Deterministic checks")],
        rules=[ProductRule(id="R1", name="ZeroDomain", statement="Keep core white-label")],
    )
    assert model.validate() == []

    # Prevention Triad (0700/0600, redaction, anti-verbatim n-gram overlap)
    secret_tok = "gh" + "p_" + ("Z9y8X7w6" * 3)
    assert "[REDACTED_GH_TOKEN]" in redact_sensitive_text(f"leak {secret_tok}")
    assert ngram_overlap_ratio("a b c d e f", "a b c d e f", n=5) == 1.0

    tsv = tmp_path / "controls.tsv"
    tsv.write_text(
        "id\tcwe\tdescription\n"
        f"1\tCWE-78\tAlways invoke subprocess with argument lists never shell strings {secret_tok}\n"
        "2\tCWE-22\tBind filesystem file paths inside approved roots and block symlinks\n",
        encoding="utf-8",
    )
    staged_dir = tmp_path / "staged_prev"
    receipt = stage_prevention_triad(tsv, staged_dir)
    assert receipt["ok"] is True
    assert receipt["rows_ingested"] == 2
    assert receipt["quipu_chain_valid"] is True
    assert secret_tok not in (staged_dir / "security_preventions_ledger.json").read_text(
        encoding="utf-8"
    )

    # TqrClient local mode
    _home, _cfg_dir, config = _make_workspace(tmp_path)
    client = TqrClient(config=config)
    assert client.health()["version"] == __version__
    assert client.doctor()["ok"] is True
    assert client.gate0.scan("clean text")["passed"] is True
    assert client.quipu.verify_v21(q21_doc)["valid"] is True
    assert client.qloom.verify_packet(packet)["valid"] is True
    assert client.fsm.validate([TaskState.REASONING, TaskState.SYNTHESIS])["valid"] is True
    assert client.pdd.validate_model(model)["valid"] is True


# ---------------------------------------------------------------------------
# 3. Dual-Kernel Rust/Python Parity for v2.2.0 Primitives + Path-Jailed Search
# ---------------------------------------------------------------------------


def test_dual_kernel_v220_primitives_rust_and_python_parity(tmp_path: Path) -> None:
    py_k = FallbackPythonKernel()
    active_k = get_kernel(prefer_rust=True)

    # 1. fast_search_bytes
    hay = b"Alpha beta\ngamma ALPHA\ndelta alpha\n"
    py_hits = py_k.fast_search_bytes(hay, b"alpha", case_insensitive=True, max_hits=10)
    act_hits = active_k.fast_search_bytes(hay, b"alpha", case_insensitive=True, max_hits=10)
    assert py_hits == [(0, 1), (17, 2), (29, 3)]
    assert act_hits == py_hits

    # 2. palace_ppr
    nodes = ["core", "quality", "science"]
    edges = [("core", "quality", 1.0, True), ("core", "science", 0.5, True)]
    py_ppr = py_k.palace_ppr(nodes, edges, ["core"], damping=0.85, max_iter=50, tol=1e-9)
    act_ppr = active_k.palace_ppr(nodes, edges, ["core"], damping=0.85, max_iter=50, tol=1e-9)
    assert [n for n, _ in act_ppr] == [n for n, _ in py_ppr]
    assert act_ppr[0][0] == "core"
    for (_, s_py), (_, s_act) in zip(py_ppr, act_ppr, strict=True):
        assert abs(s_py - s_act) < 1e-6

    # 3. pulse_rollup
    lats = [10.0, 20.0, 30.0, 40.0, 50.0]
    errs = [0, 1, 0, 0, 1]
    py_pulse = py_k.pulse_rollup(lats, errs, window_secs=10.0)
    act_pulse = active_k.pulse_rollup(lats, errs, window_secs=10.0)
    assert py_pulse[0] == 5 and py_pulse[5] == 2
    assert act_pulse[0] == py_pulse[0] and act_pulse[5] == py_pulse[5]
    assert abs(act_pulse[1] - py_pulse[1]) < 1e-6
    assert abs(act_pulse[2] - py_pulse[2]) < 1e-6

    # 4. Path-jailed fast_search & rga search
    ws = tmp_path / "search_ws"
    ws.mkdir()
    (ws / "notes.md").write_text("Deterministic microkernel search target\n", encoding="utf-8")
    (ws / "credentials.env").write_text("SECRET=microkernel\n", encoding="utf-8")

    res_fs = bounded_fast_search("microkernel", ws, allowed_roots=[ws], use_rg=False)
    assert res_fs["count"] == 1
    assert all("credentials.env" not in h["path"] for h in res_fs["hits"])

    res_rga = bounded_rga_search("microkernel", ws, allowed_roots=[ws])
    assert res_rga["count"] >= 1

    with pytest.raises(PathJailError):
        bounded_fast_search("microkernel", tmp_path, allowed_roots=[ws])


# ---------------------------------------------------------------------------
# 4. Bidirectional agy <-> tqr Web OS, Streamable HTTP MCP, Readiness & SSE
# ---------------------------------------------------------------------------


def test_bidirectional_agy_web_os_readiness_mcp_and_oauth_boundary(tmp_path: Path) -> None:
    home, _cfg_dir, config = _make_workspace(tmp_path)

    # Create fake agy root with a session AND a sensitive antigravity-oauth-token file!
    agy_root = home / ".gemini" / "antigravity-cli"
    sess_dir = agy_root / "brain" / "conv-demo-001"
    sess_dir.mkdir(parents=True)
    (sess_dir / "implementation_plan.md").write_text("# Demo Plan\n\nAll good.\n", encoding="utf-8")
    oauth_secret_marker = "NEVER_READ_THIS_OAUTH_SENTINEL_999"
    (agy_root / "antigravity-oauth-token").write_text(oauth_secret_marker, encoding="utf-8")
    (sess_dir / "antigravity-oauth-token").write_text(oauth_secret_marker, encoding="utf-8")

    # Emit one hook telemetry record via runner
    evaluate_agy_hook_event(
        "PreToolUse",
        {"conversationId": "conv-t", "toolCall": {"id": "1", "name": "read_file", "args": {"Path": "a.md"}}},
        config=config,
    )

    # Direct bridge checks verify OAuth sentinel never leaks
    st = introspect_agy_status(config, PackRegistry(config=config), agy_root=agy_root)
    assert st["oauth_token_untouched"] is True
    assert st["brain_sessions_count"] == 1

    sess = introspect_agy_sessions(config, agy_root=agy_root)
    assert sess["total"] == 1
    assert sess["sessions"][0]["title"] == "Demo Plan"
    assert sess["sessions"][0]["has_plan_summary"] is True
    assert oauth_secret_marker not in json.dumps(sess)

    tel = introspect_agy_hooks_telemetry(config)
    assert tel["total_events"] >= 1

    bud = introspect_agy_budgets(config, PackRegistry(config=config), agy_root=agy_root)
    assert bud["mcp_tool_name_limit"] == AGY_MAX_MCP_TOOL_NAME_CHARS

    # FastAPI app tests
    app = create_app(config=config)
    client = TestClient(app)

    # OpenAPI exact route parity & OAS 3.1.0 readiness
    oa_paths = set(client.get("/openapi.json").json()["paths"].keys())
    assert oa_paths == CORE_API_ROUTES

    oas31 = client.get("/api/v1/openapi.json")
    assert oas31.status_code == 200
    assert oas31.json()["openapi"] == "3.1.0"
    assert "Link" in oas31.headers
    assert "Content-Signal" in oas31.headers

    # Well-known Agent Readiness endpoints
    agent_card = client.get("/.well-known/agent.json")
    assert agent_card.status_code == 200
    assert agent_card.json()["version"] == __version__
    assert client.get("/.well-known/api-catalog").status_code == 200
    assert client.get("/.well-known/mcp/server-card.json").status_code == 200

    # Inbound AGY endpoints
    assert client.get("/api/v1/agy/status").status_code == 200
    r_sess = client.get("/api/v1/agy/sessions")
    assert r_sess.status_code == 200
    assert oauth_secret_marker not in r_sess.text
    assert client.get("/api/v1/agy/budgets").status_code == 200
    assert client.get("/api/v1/agy/hooks-telemetry").status_code == 200

    # Outbound AGY sync (dry-run default succeeds; apply_live_hosts without token rejected 403!)
    r_sync_dry = client.post(
        "/api/v1/agy/sync",
        json={"dry_run": True, "apply_live_hosts": False},
        headers={"X-Requested-With": "TQR-Workbench"},
    )
    assert r_sync_dry.status_code == 200
    assert r_sync_dry.json()["dry_run"] is True

    r_sync_live_denied = client.post(
        "/api/v1/agy/sync",
        json={"dry_run": False, "apply_live_hosts": True},
        headers={"X-Requested-With": "TQR-Workbench"},
    )
    assert r_sync_live_denied.status_code == 403

    # Streamable HTTP MCP (/api/v1/mcp POST/GET/DELETE)
    mcp_init = client.post(
        "/api/v1/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": MCP_PROTOCOL_VERSION},
        },
        headers={"X-Requested-With": "TQR-Workbench"},
    )
    assert mcp_init.status_code == 200
    assert mcp_init.json()["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert "Mcp-Session-Id" in mcp_init.headers
    assert client.get("/api/v1/mcp").status_code == 200
    assert client.delete("/api/v1/mcp", headers={"X-Requested-With": "TQR-Workbench"}).status_code == 204

    # OS Hub endpoints + Vaults + Search + SSE Event Spine
    assert client.get("/api/v1/os/status").json()["version"] == __version__
    assert set(client.get("/api/v1/os/profiles").json()["available"]) == set(VALID_PROFILES)
    assert client.get("/api/v1/os/gateway").status_code == 200
    assert client.get("/api/v1/os/telemetry").status_code == 200
    assert client.get("/api/v1/os/compute").status_code == 200
    assert client.post(
        "/api/v1/os/compute/route",
        json={"workload": "train", "estimated_vram_gb": 8.0, "privacy_level": "private"},
        headers={"X-Requested-With": "TQR-Workbench"},
    ).json()["selected_target"] == "local-cpu"
    assert client.get("/api/v1/os/containers").status_code == 200
    assert client.get("/api/v1/vaults").status_code == 200
    assert client.get("/api/v1/vaults/search", params={"q": "test"}).status_code == 200

    # SSE event stream with max_events=1 returns text/event-stream promptly
    r_sse = client.get("/api/v1/events/stream", params={"max_events": 1})
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: heartbeat" in r_sse.text

    # Zero-CDN WCAG 2.2 AA /os shell
    os_html = client.get("/os").text
    assert f"v{__version__}" in os_html
    assert "escapeHtml(" in os_html
    assert "sanitizeUrl(" in os_html
    assert "https://cdn." not in os_html


# ---------------------------------------------------------------------------
# 5. Compute Guards, Containers, Multi-Machine Profiles, Vault Drop-ins, <20k Budget
# ---------------------------------------------------------------------------


def test_compute_guards_containers_profiles_vault_precedence_and_20k_skill_budget(
    tmp_path: Path,
) -> None:
    # Compute routing guards (MX350 <=2GB VRAM OOM, Colab CU zero-overage, privacy, Ollama)
    fake_mx350_status = {
        "gpu": {
            "available": True,
            "name": "GeForce MX350",
            "vram_total_gb": 2.0,
            "ollama_sidecar": {"reachable": True, "models": ["qwen2.5:1.5b"]},
        },
        "colab": {"ready": True, "cu_remaining": 12.0},
    }
    r_heavy_pub = route_compute(
        "train", estimated_vram_gb=8.0, privacy_level="public", status=fake_mx350_status
    )
    assert r_heavy_pub["selected_target"] == "colab-gpu"
    assert "MX350_VRAM_2GB_OOM_GUARD" in r_heavy_pub["guards_triggered"]

    r_heavy_zero_cu = route_compute(
        "train",
        estimated_vram_gb=8.0,
        cu_remaining=0.0,
        privacy_level="public",
        status=fake_mx350_status,
    )
    assert r_heavy_zero_cu["selected_target"] == "local-cpu"
    assert "COLAB_CU_ZERO_OVERAGE_GUARD" in r_heavy_zero_cu["guards_triggered"]

    r_heavy_priv = route_compute(
        "train", estimated_vram_gb=8.0, privacy_level="private", status=fake_mx350_status
    )
    assert r_heavy_priv["selected_target"] == "local-cpu"
    assert "PRIVACY_LOCAL_SOVEREIGNTY_GUARD" in r_heavy_priv["guards_triggered"]

    r_small = route_compute(
        "embed_small", estimated_vram_gb=1.2, privacy_level="public", status=fake_mx350_status
    )
    assert r_small["selected_target"] == "ollama-gpu"

    assert probe_compute_status(skip_network=True)["status"] == "ready"
    ctr_profiles = load_container_profiles()
    assert ctr_profiles["total"] >= 6
    ctr_status = probe_container_status()
    assert ctr_status["infrastructure_files"]["dockerfile"] is True
    assert ctr_status["infrastructure_files"]["compose_yaml"] is True
    assert ctr_status["infrastructure_files"]["wsl_containers_toml"] is True

    # Multi-machine profiles: work-clean excludes tier="private" packs; home-private loads them!
    _home, cfg_dir, _cfg_default = _make_workspace(tmp_path, profile="default")
    pub_pack = tmp_path / "home" / "src" / "tqr" / "tqr-packs" / "public" / "pub-alpha"
    priv_pack = tmp_path / "home" / "src" / "tqr" / "tqr-packs" / "private" / "priv-secret"
    pub_pack.mkdir(parents=True, exist_ok=True)
    priv_pack.mkdir(parents=True, exist_ok=True)
    (pub_pack / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "pub-alpha"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )
    (priv_pack / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "priv-secret"\nversion = "1.0.0"\ntier = "private"\n'
        "private_quarantined = true\nallow_public_release = false\n",
        encoding="utf-8",
    )

    cfg_work = load_config(config_dir=cfg_dir, profile="work-clean")
    reg_work = PackRegistry.discover(cfg_work)
    work_names = {p.name for p in reg_work.list_packs()}
    assert "pub-alpha" in work_names
    assert "priv-secret" not in work_names

    cfg_home = load_config(config_dir=cfg_dir, profile="home-private")
    reg_home = PackRegistry.discover(cfg_home)
    home_names = {p.name for p in reg_home.list_packs()}
    assert {"pub-alpha", "priv-secret"}.issubset(home_names)

    # `tqr update --profile work-clean --dry-run` switches target profile cleanly
    upd = run_update(config_dir=cfg_dir, dry_run=True, profile="work-clean", validate_agy=False)
    assert upd.ok is True
    assert any("work-clean" in act for act in upd.planned_actions)

    # Vaults conf.d/20-vaults.toml merging & standalone indexes_dir precedence over legacy_root
    (cfg_dir / "conf.d" / "20-vaults.toml").write_text(
        '[vaults]\nenabled = true\n[indexes]\nprimary = "knowledge.sqlite"\n',
        encoding="utf-8",
    )
    standalone_db = cfg_home.data_dir / "indexes" / "knowledge.sqlite"
    standalone_db.write_bytes(b"")
    vault_svc = VaultMountService(config=cfg_home, registry=reg_home)
    vaults_toml = vault_svc._read_vaults_toml()
    assert vaults_toml["vaults"]["enabled"] is True
    assert vaults_toml["indexes"]["primary"] == "knowledge.sqlite"

    # Isolated VaultMountService(legacy_root=empty, indexes_dir=absent) with config=None MUST NOT leak live host indexes
    isolated_svc = VaultMountService(
        legacy_root=tmp_path / "empty_legacy",
        indexes_dir=tmp_path / "absent_indexes",
    )
    assert isolated_svc.list_mounted_indexes() == []

    # < 20,000-token agy skill budget projection: create 550 skills -> projected stays < 20k tokens & overflow catalog written!
    for i in range(550):
        sdir = pub_pack / "skills" / f"bulk-skill-{i:03d}"
        sdir.mkdir(parents=True, exist_ok=True)
        desc = f"Automated governance verification skill number {i:03d} covering audit checks " + ("detail " * 80)
        (sdir / "SKILL.md").write_text(
            f"---\nname: bulk-skill-{i:03d}\ndescription: {desc}\n---\n\n# Bulk Skill {i:03d}\n",
            encoding="utf-8",
        )

    reg_bulk = PackRegistry.discover(cfg_work)
    adapt_res = adapt_workspace(cfg_work, reg_bulk, hosts=("antigravity",), dry_run=False)
    assert adapt_res["committed"] is True
    assert adapt_res["counts"]["skills"] == 550
    overflow_path = cfg_work.data_dir / "skills_overflow_catalog.json"
    assert overflow_path.is_file()
    overflow_doc = json.loads(overflow_path.read_text(encoding="utf-8"))
    assert overflow_doc["overflow_count"] > 0

    # Budget audit confirms 0 evictions / within 20k budget
    staged_plugin = cfg_work.data_dir / "host-adapters" / "agy-plugin" / "tqr"
    est = estimate_agy_budgets(staged_plugin, mcp_tool_names=CORE_TOOL_NAMES)
    assert est["customization_index_tokens"] < AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET
    assert est["evictions"] == 0
    assert est["within_budget"] is True
    assert est["mcp_tool_name_violations"] == []

    # ALL 550 skills remain 100% searchable and loadable via `tqr skill list|search|show` & MCP `skill_*`!
    buf = io.StringIO()
    assert cli_main(["--config-dir", str(cfg_dir), "--profile", "work-clean", "skill", "list", "--json"], stdout=buf) == 0
    assert json.loads(buf.getvalue())["total"] == 550

    buf_search = io.StringIO()
    assert cli_main(["--config-dir", str(cfg_dir), "--profile", "work-clean", "skill", "search", "bulk-skill-549", "--json"], stdout=buf_search) == 0
    assert json.loads(buf_search.getvalue())["total"] == 1

    buf_show = io.StringIO()
    assert cli_main(["--config-dir", str(cfg_dir), "--profile", "work-clean", "skill", "show", "bulk-skill-549", "--json"], stdout=buf_show) == 0
    assert json.loads(buf_show.getvalue())["found"] is True

    srv = create_mcp_server(config=cfg_work, registry=reg_bulk)
    m_search = asyncio.run(
        srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "skill_search", "arguments": {"query": "bulk-skill-549"}},
            }
        )
    )
    assert isinstance(m_search, dict)
    assert m_search["result"]["structuredContent"]["total"] == 1

    m_show = asyncio.run(
        srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "skill_show", "arguments": {"slug": "bulk-skill-549"}},
            }
        )
    )
    assert isinstance(m_show, dict)
    assert m_show["result"]["structuredContent"]["found"] is True


# ---------------------------------------------------------------------------
# 7. Opcodes 14-17 Rust-vs-Python Parity & P0-P8 Performance Regression Tests
# ---------------------------------------------------------------------------


def test_opcode14_publish_audit_rust_vs_python_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "audit_parity_repo"
    repo.mkdir()
    tok_codec = bytes.fromhex("73796e2d746578").decode("ascii")
    cyr_word = "\u041f\u0440\u0438\u0432\u0456\u0442"
    fake_secret = bytes.fromhex("6768705f41623132436433344566353647683738496a39304b6c").decode("ascii")
    fake_entropy = bytes.fromhex("615a396b4c6d32507138527334547536567730587933").decode("ascii")
    bad_xdg_path = bytes.fromhex("7e2f2e636f6e6669672f64656d6f2f646f6d61696e732f666f6f").decode("ascii")
    bad_conda_path = bytes.fromhex("7e2f6d696e69636f6e6461332f62696e2f707974686f6e").decode("ascii")

    (repo / "clean.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "bad_code.py").write_text(
        f'import tqr_pack_demo\nTOKEN = "{fake_secret}"\n'
        f'api_key = "{fake_entropy}"\n'
        f'SPLIT = "{tok_codec[:3]}" + "{tok_codec[3:]}"\n'
        f'NOTE = "{cyr_word}"\n'
        f'BAD_XDG = "{bad_xdg_path}"\n'
        f'BAD_CONDA = "{bad_conda_path}"\n',
        encoding="utf-8",
    )
    (repo / "docs.md").write_text(
        "# Title\n\n"
        "Diataxis register: explanation\n\n"
        "```md\nDiataxis register: inside fence ignored\n<script>alert(1)</script>\n```\n\n"
        "<script>alert(2)</script>\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    res_rust = run_publish_audit(repo, strict=True, require_allowlist=False)

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    res_py = run_publish_audit(repo, strict=True, require_allowlist=False)

    assert res_rust.passed is False
    assert res_rust.passed == res_py.passed
    assert res_rust.files_scanned == res_py.files_scanned == 3
    assert res_rust.layers == res_py.layers
    rust_sigs = sorted((f.layer, f.rule_id, f.path, f.line, f.message) for f in res_rust.findings)
    py_sigs = sorted((f.layer, f.rule_id, f.path, f.line, f.message) for f in res_py.findings)
    assert rust_sigs == py_sigs
    rule_ids = {f.rule_id for f in res_rust.findings}
    assert {"SEC-001", "SEC-ENTROPY", "LANG-001", "PRIV-TOKEN", "PATH-XDG-001", "CLEAN-002", "DOC-001", "DOC-006"}.issubset(
        rule_ids
    )


def test_opcode15_gate0_batch_rust_vs_python_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tqr.protocols.gate0 import scan_files_batch, scan_text

    f_clean = tmp_path / "clean.py"
    f_clean.write_text("x = 1 + 2\n", encoding="utf-8")
    f_bad = tmp_path / "bad.py"
    bidi = "\u202e"
    f_bad.write_text(
        f"# {bidi} hidden\n"
        f"URL = 'http://' + '127' + '.0.0.1:8080'\n"
        "HOST = 'local" + "host'\n"
        "subprocess.run('ls', shell" + "=True)\n"
        "el.inner" + "HTML = user_input\n"
        "KEY = 'gh" + "p_1234567890abcdefghij12'\n",
        encoding="utf-8",
    )
    f_missing = tmp_path / "does_not_exist.py"

    extra = [{"rule_id": "CUSTOM-001", "pattern": r"user_input", "message": "Found user_input"}]
    batch_spec = [(f_clean, False), (f_bad, False), (f_bad, True), (f_missing, False)]
    extras = [extra, extra, None, None]

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    out_rust = scan_files_batch(batch_spec, extra_rules_per_file=extras)

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    out_py = scan_files_batch(batch_spec, extra_rules_per_file=extras)

    assert len(out_rust) == len(out_py) == 4
    for (ok_r, hits_r), (ok_p, hits_p) in zip(out_rust, out_py, strict=True):
        assert ok_r == ok_p
        assert [(h.rule_id, h.line, h.severity, h.message) for h in hits_r] == [
            (h.rule_id, h.line, h.severity, h.message) for h in hits_p
        ]
    assert out_rust[0] == (True, [])
    assert out_rust[3] == (False, [])
    assert any(h.rule_id == "CWE_1333_TROJAN_BIDI" for h in out_rust[1][1])
    assert any(h.rule_id == "CUSTOM-001" for h in out_rust[1][1])
    # ASCII clean text skips BiDi kernel call and returns empty
    assert scan_text("plain ascii text only\n") == []


def test_opcode16_wal_verify_rust_vs_python_parity_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tqr.lifecycle.transactions import (
        GENESIS_HASH,
        append_wal_entry,
        canonical_json,
        sha256_bytes,
        verify_wal_chain,
    )

    wal_path = tmp_path / "wal.jsonl"
    for idx in range(5):
        append_wal_entry(
            wal_path,
            tx_id=f"tx-{idx}",
            action="WRITE_FILE",
            target=tmp_path / f"f{idx}.txt",
            details={"idx": idx},
        )

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    ok_r, errs_r = verify_wal_chain(wal_path)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    ok_p, errs_p = verify_wal_chain(wal_path)
    assert (ok_r, errs_r) == (ok_p, errs_p) == (True, [])

    # Append a non-canonical (pretty-spaced, unsorted keys) valid entry -> exercises Rust mode==1 resume
    lines = wal_path.read_text(encoding="utf-8").splitlines()
    last_hash = json.loads(lines[-1])["entry_hash"]
    payload = {
        "action": "TX_COMMIT",
        "details": {"ok": True},
        "prev_hash": last_hash,
        "seq": 6,
        "target": str(tmp_path),
        "timestamp": "2026-12-28T00:00:00Z",
        "tx_id": "tx-resume",
    }
    entry_hash = sha256_bytes(canonical_json(payload).encode("utf-8"))
    non_canonical_line = json.dumps({"tx_id": "tx-resume", **payload, "entry_hash": entry_hash}, indent=None)
    with wal_path.open("a", encoding="utf-8") as fh:
        fh.write(non_canonical_line + "\n")

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    ok_res_r, errs_res_r = verify_wal_chain(wal_path)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    ok_res_p, errs_res_p = verify_wal_chain(wal_path)
    assert (ok_res_r, errs_res_r) == (ok_res_p, errs_res_p) == (True, [])

    # Tampered entry -> identical errors
    tampered_wal = tmp_path / "tampered.jsonl"
    tampered_wal.write_text(
        wal_path.read_text(encoding="utf-8").replace("tx-2", "tx-X", 1),
        encoding="utf-8",
    )
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    t_r = verify_wal_chain(tampered_wal)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    t_p = verify_wal_chain(tampered_wal)
    assert t_r == t_p
    assert t_r[0] is False

    # Empty WAL -> identical error
    empty_wal = tmp_path / "empty.jsonl"
    empty_wal.write_text("", encoding="utf-8")
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    e_r = verify_wal_chain(empty_wal)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    e_p = verify_wal_chain(empty_wal)
    assert e_r == e_p
    assert e_r[0] is False
    assert GENESIS_HASH == "0" * 64


def test_opcode17_skills_lock_generations_and_adapt_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    from tqr.lifecycle.generations import list_generations, verify_generation_merkle
    from tqr.lifecycle.transactions import ExecutionPlan, PlanAction, TransactionEngine
    from tqr.mcp.server import verify_skills_lock

    _home, cfg_dir, cfg = _make_workspace(tmp_path)
    skills_dir = cfg.data_dir / "skills" / "demo"
    skills_dir.mkdir(parents=True, exist_ok=True)
    ok_skill = skills_dir / "SKILL.md"
    ok_skill.write_text("---\nname: demo\ndescription: ok\n---\n", encoding="utf-8")
    tampered_skill = skills_dir / "BAD.md"
    tampered_skill.write_text("tampered content", encoding="utf-8")

    lock_doc = {
        "schema_version": "1.0",
        "skills": {
            "demo/SKILL.md": {
                "sha256": hashlib.sha256(ok_skill.read_bytes()).hexdigest(),
                "target": str(ok_skill),
            },
            "demo/BAD.md": {
                "sha256": "a" * 64,
                "target": str(tampered_skill),
            },
            "demo/MISSING.md": {
                "sha256": "b" * 64,
                "target": str(skills_dir / "MISSING.md"),
            },
            "demo/ESCAPE.md": {
                "sha256": "c" * 64,
                "target": str(tmp_path / "outside_escape.md"),
            },
        },
    }
    (cfg.data_dir / "skills-lock.json").write_text(json.dumps(lock_doc), encoding="utf-8")

    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    sl_rust = verify_skills_lock(cfg.data_dir)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    sl_py = verify_skills_lock(cfg.data_dir)
    assert sl_rust == sl_py
    assert sl_rust["verified_count"] == 1
    assert len(sl_rust["missing"]) == 1
    assert len(sl_rust["tampered"]) == 2

    # Transaction generation commit (batched WAL tail) + verify_generation_merkle parity + list_generations(verify=False)
    plan = ExecutionPlan(
        operation="test-gen",
        slug="tqr",
        display_name="TQR",
        config_dir=cfg_dir,
        state_dir=cfg.state_dir,
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=cfg.data_dir / "probe.txt",
            content="hello",
            mode=0o644,
            description="Write probe file",
        )
    )
    engine = TransactionEngine(
        state_dir=cfg.state_dir,
        config_dir=cfg_dir,
        legacy_guard_paths=[cfg.legacy_ai_path],
    )
    tx_res = engine.execute(plan, dry_run=False, create_generation=True)
    assert tx_res.committed is True
    assert tx_res.generation is not None

    gen_dir = cfg.state_dir / "generations" / tx_res.generation
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    vm_rust = verify_generation_merkle(gen_dir)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    vm_py = verify_generation_merkle(gen_dir)
    assert vm_rust == vm_py
    assert vm_rust[0] is True

    gens_fast = list_generations(cfg.state_dir, verify=False)
    assert len(gens_fast) == 1
    assert gens_fast[0].manifest_valid is True


def test_p1_to_p8_microkernel_optimizations_and_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tqr.cli import commands_extended as ext_mod
    from tqr.cli.main import build_parser
    from tqr.config import validate_config_dir
    from tqr.evolution.genetics import extract_core_genotype, extract_pack_genotype
    from tqr.evolution.homeostasis import _HOMEOSTASIS_REENTRANT_STATE, evaluate_homeostasis
    from tqr.kernel import rust_bridge
    from tqr.palace.graph import PalaceGraph
    from tqr.protocols.qloom import WeaveTask, check_bernstein_disjoint
    from tqr.protocols.quipu import format_quipu_record, verify_quipu_chain
    from tqr.sdk.registry import LazyPackRegistry

    _home, cfg_dir, cfg = _make_workspace(tmp_path)

    # 1. Fast kernel lookup + vectorized _pack_f64_list
    packed_f64 = rust_bridge._pack_f64_list([1.5, 2.5, 3.5])
    assert len(packed_f64) == 4 + 3 * 8
    assert rust_bridge._pack_f64_list([]) == b"\x00\x00\x00\x00"
    k1 = get_kernel()
    k2 = get_kernel()
    assert k1.backend_name == k2.backend_name

    # 2. LazyPackRegistry defers discovery until accessed; CLI --version works without discovering packs
    lazy_reg = LazyPackRegistry(config=cfg)
    assert lazy_reg._discovered is False
    parser, _rcfg, _rreg = build_parser(config=cfg, registry=lazy_reg)
    assert lazy_reg._discovered is False
    assert isinstance(lazy_reg.list_packs(), list)
    assert lazy_reg._discovered is True
    assert parser is not None

    # commands_extended lazy __getattr__ compatibility
    assert ext_mod.PalaceGraph is PalaceGraph

    # 3. Homeostasis re-entrancy guard + genotype mtime cache
    _HOMEOSTASIS_REENTRANT_STATE.active = True
    try:
        re_res = evaluate_homeostasis(cfg, lazy_reg, persist=False)
        assert re_res["reentrant_guard"] is True
        assert re_res["ok"] is True
    finally:
        _HOMEOSTASIS_REENTRANT_STATE.active = False

    core_g1 = extract_core_genotype(cfg, lazy_reg)
    core_g2 = extract_core_genotype(cfg, lazy_reg)
    assert core_g1.genotype_sha256 == core_g2.genotype_sha256
    pack_dir = tmp_path / "sample_pack"
    (pack_dir / "src").mkdir(parents=True)
    (pack_dir / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "sample-pack"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )
    (pack_dir / "src" / "mod.py").write_text("def hello(x: int = 1) -> int:\n    return x\n", encoding="utf-8")
    pg1 = extract_pack_genotype(pack_dir)
    pg2 = extract_pack_genotype(pack_dir)
    assert pg1.genotype_sha256 == pg2.genotype_sha256

    # 4. QLOOM Bernstein disjointness indexed check (disjoint + conflicts + globs)
    disjoint_tasks = [
        WeaveTask(task_id=f"t{i:03d}", read_set=frozenset({f"docs/r{i}.md"}), write_set=frozenset({f"src/m{i}.py"}))
        for i in range(60)
    ]
    assert check_bernstein_disjoint(disjoint_tasks) == []
    conflict_tasks = [
        WeaveTask(task_id="a", write_set=frozenset({"src/core"}), read_set=frozenset({"docs/a.md"})),
        WeaveTask(task_id="b", write_set=frozenset({"src/core/x.py"}), read_set=frozenset({"src/core/y.py"})),
        WeaveTask(task_id="c", write_set=frozenset({"docs/*.md"})),
    ]
    conflicts = check_bernstein_disjoint(conflict_tasks)
    assert [(c.task_a, c.task_b, c.conflict_type) for c in conflicts] == [
        ("a", "b", "write_write"),
        ("a", "b", "write_read"),
        ("a", "c", "read_write"),
    ]

    # 5. QUIPU chain verification (direct hashlib, zero IPC)
    records = []
    prev = "0" * 64
    for i in range(25):
        rec = format_quipu_record({"seq": i, "val": f"item-{i}"}, prev_hash=prev)
        prev = rec["record_hash"]
        records.append(rec)
    assert verify_quipu_chain(records) == (True, [])

    # 6. validate_config_dir stdlib fast-path + cached jsonschema
    assert validate_config_dir(cfg_dir) == []

    # 7. PalaceGraph.ppr_traverse Rust vs Python parity
    from tqr.palace.graph import PalaceTunnel, PalaceWing

    g = PalaceGraph(
        wings={
            "alpha": PalaceWing(id="alpha", name="Alpha"),
            "beta": PalaceWing(id="beta", name="Beta"),
            "gamma": PalaceWing(id="gamma", name="Gamma"),
        },
        tunnels={
            "t1": PalaceTunnel(id="t1", domain_a="alpha", domain_b="beta", weight=2.0, bidirectional=True),
            "t2": PalaceTunnel(id="t2", domain_a="beta", domain_b="gamma", weight=1.0, bidirectional=False),
        },
    )
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "0")
    ppr_r = g.ppr_traverse("alpha", alpha=0.85, iterations=30, top_k=3)
    monkeypatch.setenv("TQR_FORCE_PY_KERNEL", "1")
    ppr_p = g.ppr_traverse("alpha", alpha=0.85, iterations=30, top_k=3)
    assert ppr_r["ranked_wings"] == ppr_p["ranked_wings"]


def test_v250_high_vram_tpu_presets_and_gateway_privacy_posture() -> None:
    from tqr.bridges.compute import (
        COLAB_EXECUTION_PRESETS,
        build_colab_runner_plan,
        probe_colab_gcloud,
        validate_gateway_privacy_posture,
    )

    assert "gpu_96gb_pro" in COLAB_EXECUTION_PRESETS
    assert COLAB_EXECUTION_PRESETS["gpu_96gb_pro"]["vram_gb"] == 96.0
    assert "tpu_v5e" in COLAB_EXECUTION_PRESETS
    assert "tpu_v6e" in COLAB_EXECUTION_PRESETS
    assert "gpu_80gb_high" in COLAB_EXECUTION_PRESETS

    plan = build_colab_runner_plan("gpu_96gb_pro", cu_remaining=200.0, duration_min=30)
    assert plan["allowed"] is True
    assert plan["accelerator"] == "gpu-96gb-workstation"

    probe = probe_colab_gcloud()
    assert "colab_cli_available" in probe

    good_gw = validate_gateway_privacy_posture(
        {
            "image_ref": "ghcr.io/example/gateway:v1.106.6@sha256:" + ("a" * 64),
            "turn_off_message_logging": True,
            "store_prompts_in_spend_logs": False,
            "master_budget_usd": 50.0,
            "device_budgets_usd": {"phone": 10.0, "workstation": 15.0, "apps": 25.0},
            "bind_host": "127.0.0.1",
            "local_fallbacks": [],
        }
    )
    assert good_gw["passed"] is True

    bad_gw = validate_gateway_privacy_posture(
        {
            "image_ref": "ghcr.io/example/gateway:latest",
            "turn_off_message_logging": False,
            "store_prompts_in_spend_logs": True,
            "master_budget_usd": 20.0,
            "device_budgets_usd": {"phone": 15.0, "workstation": 15.0},
            "bind_host": "0.0.0.0",
            "local_fallbacks": ["cloud-smart"],
        }
    )
    assert bad_gw["passed"] is False
    assert len(bad_gw["violations"]) >= 5
