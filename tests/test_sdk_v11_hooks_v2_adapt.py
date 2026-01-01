"""Comprehensive tests for harness-pack/v1.1 SDK (18 hookspecs, schemas), tqr-hook v2 (15 events, 18 capabilities), and transactional `tqr adapt`."""

from __future__ import annotations

import hashlib
import io
import json
import textwrap
from pathlib import Path
from typing import Any

import pytest

from tqr.cli.main import main as cli_main
from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.hooks import (
    HOOK_V2_CAPABILITIES,
    LIFECYCLE_EVENTS,
    MAX_HOOK_OUTPUT_CHARS,
    evaluate_hook_event,
)
from tqr.hooks.runner import main as hook_main
from tqr.identity import (
    DEFAULT_PACK_PROTOCOL,
    PACK_PROTOCOL_V1_1,
    BrandProfile,
    default_accepted_protocols,
)
from tqr.installer.planner import render_config_schema_json, render_host_hooks_json
from tqr.installer.presets import InstallerSelection
from tqr.kernel import get_kernel
from tqr.sdk import (
    AgentPersonaSpec,
    CommandAdvisorEntry,
    DataVaultSpec,
    FactoryLineSpec,
    HarnessPackSpec,
    HostAssetSpec,
    McpResourceSpec,
    OrgTopologySpec,
    PackBridgeHub,
    PackRegistry,
    PalaceTunnelSpec,
    PalaceWingSpec,
    PostToolVerifierSpec,
    PreToolMiddlewareSpec,
    SecurityProfileSpec,
    SkillChainSpec,
    WorkflowFormulaSpec,
    canonical_ast_cyclomatic,
    canonical_merkle_root,
    hookimpl,
    load_pack_manifest,
    normalize_data_vault,
    normalize_factory_line,
    normalize_host_asset,
    normalize_palace_tunnel,
    normalize_palace_wing,
)


def _setup_isolated_env(
    tmp_path: Path,
    *,
    slug: str = "tqr",
    packs_search_paths: list[Path] | None = None,
) -> tuple[Path, Path, TqrConfig]:
    home = tmp_path / "home"
    cfg_dir = home / ".config" / slug
    data_dir = home / ".local" / "share" / slug
    state_dir = home / ".local" / "state" / slug
    cache_dir = home / ".cache" / slug
    umbrella = home / "src" / slug
    packs_dir = umbrella / f"{slug}-packs"
    legacy_ai = home / ".ai"

    for directory in (
        cfg_dir / "conf.d",
        cfg_dir / "profiles",
        cfg_dir / "secrets",
        data_dir,
        state_dir / "generations",
        state_dir / "logs",
        cache_dir,
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        legacy_ai,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    search_paths = (
        packs_search_paths
        if packs_search_paths is not None
        else [packs_dir / "batteries", packs_dir / "public", packs_dir / "private"]
    )
    env_prefix = slug.upper().replace("-", "_")
    accepted = list(default_accepted_protocols(slug))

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
            accepted_protocols = {json.dumps(accepted)}
            mcp_server_name = "{slug}-mcp"
            hook_binary_name = "{slug}-hook"
            plugin_namespace = "{slug}"
            upstream_origin = "none"
            """
        ),
        encoding="utf-8",
    )

    search_toml = ", ".join(json.dumps(str(p)) for p in search_paths)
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
            preset = "minimal"
            enabled = ["battery-sdd"]

            [server]
            bind_host = "{DEFAULT_LOOPBACK_HOST}"
            port = 8010
            base_url = "http://{DEFAULT_LOOPBACK_HOST}:8010"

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
    (cfg_dir / "config.schema.json").write_text(render_config_schema_json(), encoding="utf-8")
    return home, cfg_dir, load_config(config_dir=cfg_dir)


# ---------------------------------------------------------------------------
# 1. Protocol harness-pack/v1.1 & 18 Typed Hookspecs + Schemas
# ---------------------------------------------------------------------------


def test_v11_protocol_compat_and_schemas_normalization(tmp_path: Path) -> None:
    profile = BrandProfile.for_slug("nova")
    assert profile.pack_protocol == DEFAULT_PACK_PROTOCOL
    assert profile.accepted_protocols == (
        "harness-pack/v1",
        "harness-pack/v1.1",
        "nova-pack/v1",
        "nova-pack/v1.1",
    )

    # Both v1 and v1.1 manifests validate cleanly.
    for idx, proto in enumerate((DEFAULT_PACK_PROTOCOL, PACK_PROTOCOL_V1_1, "tqr-pack/v1.1")):
        pdir = tmp_path / f"pack-{idx}"
        pdir.mkdir()
        manifest = pdir / "pack.toml"
        manifest.write_text(
            f'pack_protocol = "{proto}"\nname = "demo-pack-{idx}"\nversion = "2.1.0"\ntier = "public"\n',
            encoding="utf-8",
        )
        info = load_pack_manifest(manifest)
        assert info.protocol == proto

    # Legacy v1-only identity.toml still discovers v1.1 packs cleanly via PackRegistry expansion.
    _home, cfg_dir, _cfg = _setup_isolated_env(tmp_path / "legacy_v1_cfg")
    id_text = (cfg_dir / "identity.toml").read_text(encoding="utf-8")
    id_text = id_text.replace(
        json.dumps(list(default_accepted_protocols("tqr"))),
        '["harness-pack/v1", "tqr-pack/v1"]',
    )
    (cfg_dir / "identity.toml").write_text(id_text, encoding="utf-8")
    legacy_cfg = load_config(config_dir=cfg_dir)
    v11_pack = legacy_cfg.packs_search_paths[1] / "v11-pack"
    v11_pack.mkdir(parents=True)
    (v11_pack / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "v11-pack"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )
    reg = PackRegistry.discover(legacy_cfg)
    assert [p.name for p in reg.list_packs()] == ["v11-pack"]
    assert reg.load_errors == []

    # HostAssetSpec normalizes legacy battery key & list[dict] variants.
    host_spec = normalize_host_asset(
        {
            "battery": "battery-doc-publishing",
            "skills": [{"path": "skills/doc/SKILL.md", "chars": 500}],
            "rules": ["rules/doc.md"],
            "agents": ["agents/editor.md"],
            "workflows": ["workflows/doc.yaml"],
            "hooks": ["hooks/doc.json"],
        }
    )
    assert isinstance(host_spec, HostAssetSpec)
    assert host_spec.pack == "battery-doc-publishing"
    assert host_spec.skills == ("skills/doc/SKILL.md",)
    assert host_spec.agents == ("agents/editor.md",)

    # DataVaultSpec enforces mandatory non-empty relative_path and blocks traversal.
    vault = normalize_data_vault(
        {"id": "v1", "storage_root": "vaults/alpha", "read_only_default": True}
    )
    assert isinstance(vault, DataVaultSpec)
    assert vault.relative_path == "vaults/alpha"
    assert vault.read_only is True
    with pytest.raises(ValueError, match="relative_path"):
        normalize_data_vault({"vault_id": "empty-vault", "relative_path": ""})
    with pytest.raises(ValueError, match="traversal"):
        DataVaultSpec(vault_id="bad-vault", relative_path="../escape")

    # PalaceTunnelSpec supports all 11 palace.tunnels/2.0 metadata fields + string shorthand.
    tunnel = normalize_palace_tunnel(
        {
            "id": "tun-coding-quality-01",
            "type": "methodological_bridge",
            "hall": "engineering_quality",
            "domain_a": "coding",
            "domain_b": "quality",
            "weight": 0.92,
            "bidirectional": True,
            "corpus_lending": True,
            "boundary_object": "crap_fmea_matrix",
            "node_a": "coding:ast_metrics",
            "node_b": "quality:fmea_ap",
        }
    )
    assert isinstance(tunnel, PalaceTunnelSpec)
    td = tunnel.to_dict()
    for field_name in (
        "id",
        "type",
        "hall",
        "domain_a",
        "domain_b",
        "weight",
        "bidirectional",
        "corpus_lending",
        "boundary_object",
        "node_a",
        "node_b",
    ):
        assert field_name in td
    assert td["weight"] == 0.92
    assert td["corpus_lending"] is True

    wing = normalize_palace_wing(
        {"id": "wing-coding", "name": "Coding Wing", "tunnels": ["wing-quality", td]}
    )
    assert isinstance(wing, PalaceWingSpec)
    assert len(wing.tunnels) == 2

    # FactoryLineSpec normalizes ofs_version="1.0" -> "ofs/v1" and enforces quarantine invariant.
    line = normalize_factory_line({"id": "line-1", "spec": "factory.yaml", "ofs_version": "1.0"})
    assert isinstance(line, FactoryLineSpec)
    assert line.ofs_version == "ofs/v1"
    with pytest.raises(ValueError, match="private_quarantined"):
        FactoryLineSpec(line_id="bad", private_quarantined=True, allow_public_release=True)

    # Canonical shared helpers: Merkle parity & AST cyclomatic parity.
    leaves = ["alpha", "beta", "gamma"]
    assert canonical_merkle_root(leaves) == get_kernel().merkle_root(leaves)
    assert canonical_merkle_root([]) == get_kernel().merkle_root([])

    sample_py = textwrap.dedent(
        """\
        def complex_fn(items, flag):
            res = [x for x in items if x > 0 and flag]
            if res or flag:
                for item in res:
                    match item:
                        case 1:
                            return 1
                        case _:
                            pass
            return 0
        """
    )
    # 1 base + 1 comprehension if + 1 BoolOp(and) + 1 If + 1 BoolOp(or) + 1 For + 2 match_case = 8
    assert canonical_ast_cyclomatic(sample_py) == 8


def test_all_22_hookspecs_and_typed_bridges(tmp_path: Path) -> None:
    hook_methods = {name for name in dir(HarnessPackSpec) if name.startswith("register_")}
    assert len(hook_methods) == 24

    class FullV11Plugin:
        name = "full-v11"
        version = "1.1.0"
        pack_protocol = PACK_PROTOCOL_V1_1
        tier = "public"

        @hookimpl
        def register_cli_commands(self, subparsers: Any) -> list[str]:
            subparsers.add_parser("v11-ping")
            return ["v11-ping"]

        @hookimpl
        def register_mcp_tools(self) -> list[dict[str, Any]]:
            return [{"name": "v11_tool", "description": "v1.1 tool"}]

        @hookimpl
        def register_fastapi_routers(self) -> list[Any]:
            return [{"pack": "full-v11", "prefix": "/v11"}]

        @hookimpl
        def register_workbench_views(self) -> list[dict[str, Any]]:
            return [{"id": "v11-view", "label": "V11"}]

        @hookimpl
        def register_gate0_rules(self) -> list[Any]:
            return [{"rule_id": "V11_RULE", "pattern": "V11_FORBIDDEN", "message": "Forbidden"}]

        @hookimpl
        def register_host_assets(self) -> dict[str, Any]:
            return {"pack": "full-v11", "skills": ["skills/v11/SKILL.md"]}

        @hookimpl
        def register_palace_wings(self) -> list[dict[str, Any]]:
            return [{"id": "wing-v11", "title": "V11 Wing"}]

        @hookimpl
        def register_factory_lines(self) -> list[dict[str, Any]]:
            return [{"line_id": "v11-line", "pack": "full-v11", "factory_spec": "factory.yaml"}]

        @hookimpl
        def register_workflows(self) -> list[dict[str, Any]]:
            return [{"id": "v11_flow", "pack": "full-v11"}]

        @hookimpl
        def register_data_vaults(self) -> list[dict[str, Any]]:
            return [{"vault_id": "v11-vault", "relative_path": "vaults/v11", "read_only": True}]

        @hookimpl
        def register_agents(self) -> list[dict[str, Any]]:
            return [{"agent_id": "v11-auditor", "role": "Auditor", "pack": "full-v11", "read_only": True}]

        @hookimpl
        def register_skill_chains(self) -> list[dict[str, Any]]:
            return [
                {
                    "chain_id": "v11-review-chain",
                    "pack": "full-v11",
                    "skills": ["classic-tdd", "evidence-review"],
                    "trigger_keywords": ["audit-v11"],
                }
            ]

        @hookimpl
        def register_pretool_middleware(self) -> list[Any]:
            return [
                {
                    "middleware_id": "v11-mw",
                    "pack": "full-v11",
                    "priority": 10,
                    "events": ["PreToolUse"],
                    "handler": lambda _ev, payload, _ctx: (
                        {"advisory": "v11 middleware advisory"}
                        if payload.get("trigger_v11_mw")
                        else None
                    ),
                }
            ]

        @hookimpl
        def register_posttool_verifiers(self) -> list[Any]:
            return [
                {
                    "verifier_id": "v11-ver",
                    "pack": "full-v11",
                    "extensions": [".txt"],
                    "handler": lambda path, text, _p: (
                        [{"rule_id": "V11_TXT_BAD", "message": f"Bad txt in {path}"}]
                        if "BAD_TXT_SENTINEL" in text
                        else []
                    ),
                }
            ]

        @hookimpl
        def register_security_profiles(self) -> list[dict[str, Any]]:
            return [{"profile_id": "v11-sec", "pack": "full-v11", "invariant_count": 29}]

        @hookimpl
        def register_command_advisor(self) -> list[dict[str, Any]]:
            return [
                {
                    "command_id": "ban-raw-grep",
                    "command": "grep -rn",
                    "quarantined": True,
                    "replacement": "rg --json",
                }
            ]

        @hookimpl
        def register_org_topology(self) -> list[dict[str, Any]]:
            return [
                {
                    "org_id": "v11-org",
                    "guilds": ["engineering", "qa"],
                    "veto_roles": ["qa-reliability"],
                }
            ]

        @hookimpl
        def register_mcp_resources(self) -> list[dict[str, Any]]:
            return [{"uri": "tqr://v11/spec", "name": "V11 Spec", "mime_type": "text/markdown"}]

        @hookimpl
        def register_workbench_assets(self) -> dict[str, Any]:
            return {
                "pack": "full-v11",
                "stylesheets": [{"href": "/api/v1/packs/full-v11/assets/v11.css", "priority": 20}],
                "module_scripts": [{"src": "/api/v1/packs/full-v11/ui/v11.js", "priority": 20}],
            }

        @hookimpl
        def register_audit_extensions(self) -> dict[str, Any]:
            return {
                "pack": "full-v11",
                "binary_extensions": [".woff2"],
            }

        @hookimpl
        def register_plugin_lifecycle(self) -> dict[str, Any]:
            return {
                "pack": "full-v11",
                "on_install": lambda config=None, pack_info=None: {"ok": True},
            }

        @hookimpl
        def register_monitored_services(self) -> list[dict[str, Any]]:
            return [
                {
                    "service_id": "v11:health",
                    "label": "V11 Health Service",
                    "kind": "pack-service",
                    "pack": "full-v11",
                    "probe_fn": lambda: {"state": "active", "healthy": True},
                }
            ]

    _home, _cfg_dir, config = _setup_isolated_env(tmp_path)
    reg = PackRegistry(config=config)
    reg.register_plugin(FullV11Plugin())
    hub = PackBridgeHub(reg)

    assert len(hub.agents()) == 1 and isinstance(hub.agents()[0], AgentPersonaSpec)
    assert len(hub.skill_chains()) == 1 and isinstance(hub.skill_chains()[0], SkillChainSpec)
    assert len(hub.pretool_middleware()) == 1 and isinstance(
        hub.pretool_middleware()[0], PreToolMiddlewareSpec
    )
    assert len(hub.posttool_verifiers()) == 1 and isinstance(
        hub.posttool_verifiers()[0], PostToolVerifierSpec
    )
    assert len(hub.security_profiles()) == 1 and isinstance(
        hub.security_profiles()[0], SecurityProfileSpec
    )
    assert len(hub.command_advisor()) == 1 and isinstance(
        hub.command_advisor()[0], CommandAdvisorEntry
    )
    assert len(hub.org_topology()) == 1 and isinstance(hub.org_topology()[0], OrgTopologySpec)
    assert len(hub.mcp_resources()) == 1 and isinstance(hub.mcp_resources()[0], McpResourceSpec)
    assert len(hub.workflow_formula_specs()) == 1 and isinstance(
        hub.workflow_formula_specs()[0], WorkflowFormulaSpec
    )
    summary = hub.summary()
    assert summary["agents"] == 1
    assert summary["skill_chains"] == 1
    assert summary["pretool_middleware"] == 1
    assert summary["posttool_verifiers"] == 1
    assert summary["security_profiles"] == 1
    assert summary["command_advisor"] == 1
    assert summary["org_topology"] == 1
    assert summary["mcp_resources"] == 1
    assert summary["workbench_assets"] == 1
    assert summary["audit_extensions"] == 1
    assert summary["plugin_lifecycle"] == 1
    assert summary["monitored_services"] == 1

    # Verify custom pack middleware and posttool verifier execute live in evaluate_hook_event.
    mw_res = evaluate_hook_event(
        "PreToolUse", {"trigger_v11_mw": True}, config=config, registry=reg
    )
    assert any("v11 middleware advisory" in a["message"] for a in mw_res["advisories"])

    ver_res = evaluate_hook_event(
        "PostToolUse",
        {"tool_name": "write_file", "path": "notes.txt", "content": "has BAD_TXT_SENTINEL"},
        config=config,
        registry=reg,
    )
    assert any(v["rule_id"] == "V11_TXT_BAD" for v in ver_res["violations"])


# ---------------------------------------------------------------------------
# 2. tqr-hook v2: 15 Events, 18 Capabilities, Bernstein Lock, Silent-on-Clean
# ---------------------------------------------------------------------------


def test_hook_v2_15_events_hooks_json_budget_and_silent_on_clean(tmp_path: Path) -> None:
    assert len(LIFECYCLE_EVENTS) == 15
    assert len(HOOK_V2_CAPABILITIES) == 18
    assert "TaskCompleted" in LIFECYCLE_EVENTS
    assert "TeammateIdle" in LIFECYCLE_EVENTS

    rendered = render_host_hooks_json(InstallerSelection(), hook_command="/usr/local/bin/tqr-hook")
    assert len(rendered) <= MAX_HOOK_OUTPUT_CHARS
    doc = json.loads(rendered)
    assert set(doc["hooks"].keys()) == set(LIFECYCLE_EVENTS)

    _home, _cfg_dir, config = _setup_isolated_env(tmp_path)
    reg = PackRegistry(config=config)
    for event_name in LIFECYCLE_EVENTS:
        assert doc["hooks"][event_name][0]["args"] == ["--event", event_name]
        out = io.StringIO()
        rc = hook_main(
            ["--event", event_name],
            stdin=io.StringIO("{}"),
            stdout=out,
            config=config,
            registry=reg,
        )
        assert rc == 0
        assert json.loads(out.getvalue()) == {}


def test_hook_v2_bernstein_write_lock_exact_parent_child_release_and_ttl(tmp_path: Path) -> None:
    _home, _cfg_dir, config = _setup_isolated_env(tmp_path)
    reg = PackRegistry(config=config)
    t0 = 1000.0

    # 1. Worker A acquires lock on parent directory `src/tqr`.
    r1 = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "write_file", "path": "src/tqr", "agent_id": "worker-a"},
        config=config,
        registry=reg,
        now_ts=t0,
    )
    assert r1["blocked"] is False
    assert (config.state_dir / "locks" / "bernstein_locks.json").is_file()

    # 2. Worker B tries to edit child file `src/tqr/sdk/schemas.py` -> BLOCKED (parent-dir overlap).
    r_child = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "edit_file", "path": "src/tqr/sdk/schemas.py", "agent_id": "worker-b"},
        config=config,
        registry=reg,
        now_ts=t0 + 2.0,
    )
    assert r_child["blocked"] is True
    assert r_child["decision"] == "deny"
    assert any(v["rule_id"] == "BERNSTEIN_WRITE_LOCK_CONFLICT" for v in r_child["violations"])

    # 3. Worker B writes disjoint prefix sibling `src/tqr_other/a.py` -> ALLOWED!
    r_sibling = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "write_file", "path": "src/tqr_other/a.py", "agent_id": "worker-b"},
        config=config,
        registry=reg,
        now_ts=t0 + 2.0,
    )
    assert r_sibling["blocked"] is False

    # 4. Reverse direction: Worker A tries to lock parent dir `src/tqr_other` while Worker B holds child -> BLOCKED!
    r_parent = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "write_file", "path": "src/tqr_other", "agent_id": "worker-a"},
        config=config,
        registry=reg,
        now_ts=t0 + 3.0,
    )
    assert r_parent["blocked"] is True

    # 5. Exact-file conflict: Worker C tries `src/tqr_other/a.py` -> BLOCKED!
    r_exact = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "edit_file", "path": "src/tqr_other/a.py", "agent_id": "worker-c"},
        config=config,
        registry=reg,
        now_ts=t0 + 4.0,
    )
    assert r_exact["blocked"] is True

    # 6. Same owner re-entrant edit -> ALLOWED!
    r_self = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "edit_file", "path": "src/tqr_other/a.py", "agent_id": "worker-b"},
        config=config,
        registry=reg,
        now_ts=t0 + 4.5,
    )
    assert r_self["blocked"] is False

    # 7. PostToolUse releases Worker B's lock -> Worker C immediately ALLOWED!
    evaluate_hook_event(
        "PostToolUse",
        {"tool_name": "edit_file", "path": "src/tqr_other/a.py", "agent_id": "worker-b"},
        config=config,
        registry=reg,
        now_ts=t0 + 5.0,
    )
    r_after_release = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "edit_file", "path": "src/tqr_other/a.py", "agent_id": "worker-c"},
        config=config,
        registry=reg,
        now_ts=t0 + 5.5,
    )
    assert r_after_release["blocked"] is False

    # 8. TTL expiration (15s): after t0 + 16.0, Worker A's `src/tqr` lock expires -> Worker B ALLOWED!
    r_expired = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "edit_file", "path": "src/tqr/sdk/schemas.py", "agent_id": "worker-b"},
        config=config,
        registry=reg,
        now_ts=t0 + 16.0,
    )
    assert r_expired["blocked"] is False


def test_hook_v2_all_remaining_capabilities(tmp_path: Path) -> None:
    _home, _cfg_dir, config = _setup_isolated_env(tmp_path)
    reg = PackRegistry(config=config)

    # (1) jit_siglum_router
    r_sig = evaluate_hook_event(
        "UserPromptSubmit", {"prompt": "Route @coding domain:quality task"}, config=config, registry=reg
    )
    assert "jit_siglum_router" in r_sig["capabilities_triggered"]

    # (2) skill_chain_planner
    r_chain = evaluate_hook_event(
        "PreInvocation",
        {"prompt": "plan chain", "requested_skills": ["classic-tdd", "evidence-review"]},
        config=config,
        registry=reg,
    )
    assert "skill_chain_planner" in r_chain["capabilities_triggered"]

    # (3) quota_compute_advisor
    r_quota = evaluate_hook_event(
        "PreInvocation",
        {"remaining_quota_pct": 12.0, "context_usage_pct": 88.0, "local_vram_gb": 2.0, "compute_workload": "train"},
        config=config,
        registry=reg,
    )
    assert "quota_compute_advisor" in r_quota["capabilities_triggered"]

    # (4) exec_compact_hint
    r_exec = evaluate_hook_event(
        "PreToolUse", {"tool_name": "run_command", "command": "pytest tests/"}, config=config, registry=reg
    )
    assert "exec_compact_hint" in r_exec["capabilities_triggered"]

    # (5) inline_python_c_guard (Gate-0 Rule 10)
    r_pyc_bad = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "run_command", "command": "python3 -c 'import re\nprint(re.sub(\"a\",\"b\",\"a\"))'"},
        config=config,
        registry=reg,
    )
    assert r_pyc_bad["blocked"] is True
    assert any(v["rule_id"] == "RULE_10_INLINE_PYTHON_C" for v in r_pyc_bad["violations"])
    r_pyc_ok = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "run_command", "command": 'python3 -c "print(1)"'},
        config=config,
        registry=reg,
    )
    assert r_pyc_ok["blocked"] is False

    # (6) read_file_window_guard (>48KB)
    r_read_big = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "read_file", "path": "huge.log", "file_size_bytes": 64 * 1024},
        config=config,
        registry=reg,
    )
    assert "read_file_window_guard" in r_read_big["capabilities_triggered"]
    r_read_bounded = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "read_file", "path": "huge.log", "file_size_bytes": 64 * 1024, "StartLine": 1, "EndLine": 50},
        config=config,
        registry=reg,
    )
    assert r_read_bounded["advisories"] == []

    # (7) flash_subagent_downshift
    r_flash = evaluate_hook_event(
        "SubagentStart", {"model": "reasoning-heavy", "file_count": 7}, config=config, registry=reg
    )
    assert "flash_subagent_downshift" in r_flash["capabilities_triggered"]

    # (9) sandbox_colab_guard
    r_sbx_adv = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "run_command", "command": "git status", "bypass_sandbox": True},
        config=config,
        registry=reg,
    )
    assert "sandbox_colab_guard" in r_sbx_adv["capabilities_triggered"]
    r_colab_blk = evaluate_hook_event(
        "PreToolUse",
        {"tool_name": "run_command", "command": "colab upload secrets/credentials.env", "cu_remaining": 0},
        config=config,
        registry=reg,
    )
    assert r_colab_blk["blocked"] is True

    # (11) polyglot_posttool_verifiers (.py, .json, .toml, .yaml)
    for fname, bad_text, expected_rule in (
        ("broken.py", "def bad(:\n    pass\n", "POLYGLOT_PY_SYNTAX"),
        ("broken.json", '{"a": [1, 2}', "POLYGLOT_JSON_SYNTAX"),
        ("broken.toml", '[table\nkey = "val"\n', "POLYGLOT_TOML_SYNTAX"),
        ("broken.yaml", "a: [1, 2\n", "POLYGLOT_YAML_SYNTAX"),
    ):
        res_poly = evaluate_hook_event(
            "PostToolUse",
            {"tool_name": "write_file", "path": fname, "content": bad_text},
            config=config,
            registry=reg,
        )
        assert any(v["rule_id"] == expected_rule for v in res_poly["violations"]), fname

    # (12) failure_streak_5whys + (13) kaizen_recovery_hint
    for attempt in range(1, 4):
        res_fail = evaluate_hook_event(
            "PostToolUseFailure",
            {"session_id": "s1", "tool_name": "run_command", "error": "ModuleNotFoundError: foo"},
            config=config,
            registry=reg,
        )
        assert "kaizen_recovery_hint" in res_fail["capabilities_triggered"]
        if attempt < 3:
            assert "failure_streak_5whys" not in res_fail["capabilities_triggered"]
        else:
            assert "failure_streak_5whys" in res_fail["capabilities_triggered"]
    assert (config.state_dir / "hooks_failure_streak.json").is_file()
    # Success resets streak.
    evaluate_hook_event(
        "PostToolUse", {"session_id": "s1", "exit_code": 0}, config=config, registry=reg
    )
    streak_data = json.loads((config.state_dir / "hooks_failure_streak.json").read_text("utf-8"))
    assert streak_data["streaks"]["s1"] == 0

    # (14) task_completed_gate
    r_task_bad = evaluate_hook_event(
        "TaskCompleted",
        {"tests_passed": False, "author": "agent-a", "verifier": "agent-a"},
        config=config,
        registry=reg,
    )
    assert r_task_bad["blocked"] is True
    assert {v["rule_id"] for v in r_task_bad["violations"]} >= {
        "TASK_TESTS_NOT_PASSING",
        "TASK_AUTHOR_EQUALS_VERIFIER",
    }

    # (15) teammate_idle_gate
    r_idle = evaluate_hook_event(
        "TeammateIdle", {"pending_tasks": 2, "verification_pending": True}, config=config, registry=reg
    )
    assert "teammate_idle_gate" in r_idle["capabilities_triggered"]

    # (16) subagent_depth_guard (<= 2)
    r_depth = evaluate_hook_event("SubagentStart", {"depth": 3}, config=config, registry=reg)
    assert r_depth["blocked"] is True
    assert any(v["rule_id"] == "SUBAGENT_DEPTH_EXCEEDED" for v in r_depth["violations"])

    # (17) precompact_checkpoint + session_telemetry
    r_ckpt = evaluate_hook_event(
        "PreCompact",
        {"session_id": "s2", "summary": "Wave 10 work", "active_tasks": ["t1"]},
        config=config,
        registry=reg,
    )
    assert "precompact_checkpoint" in r_ckpt["capabilities_triggered"]
    assert (config.state_dir / "checkpoints" / "precompact_latest.json").is_file()
    evaluate_hook_event(
        "SessionEnd",
        {"session_id": "s2", "tokens_in": 1200, "tokens_out": 400, "tasks_completed": 1},
        config=config,
        registry=reg,
    )
    assert (config.state_dir / "session_telemetry.jsonl").is_file()

    # (18) stop_unverified_latch
    r_stop_bad = evaluate_hook_event(
        "Stop",
        {"modified_files": ["src/tqr/identity.py"], "verification_passed": False},
        config=config,
        registry=reg,
    )
    assert r_stop_bad["blocked"] is True
    assert any(v["rule_id"] == "STOP_UNVERIFIED_LATCH" for v in r_stop_bad["violations"])
    r_stop_ok = evaluate_hook_event(
        "Stop",
        {"modified_files": ["src/tqr/identity.py"], "verification_passed": True},
        config=config,
        registry=reg,
    )
    assert r_stop_ok["blocked"] is False


# ---------------------------------------------------------------------------
# 3. Transactional `tqr adapt` Asset Projection & skills-lock.json
# ---------------------------------------------------------------------------


def test_transactional_cmd_adapt_projects_multi_skills_rules_agents_workflows_and_lock(
    tmp_path: Path,
) -> None:
    packs_root = tmp_path / "public_packs"
    pack_dir = packs_root / "alpha-pack"
    (pack_dir / "skills" / "alpha-core").mkdir(parents=True)
    (pack_dir / "skills" / "alpha-suite" / "deep-skill").mkdir(parents=True)
    (pack_dir / "rules").mkdir(parents=True)
    (pack_dir / "agents").mkdir(parents=True)
    (pack_dir / "workflows").mkdir(parents=True)

    (pack_dir / "pack.toml").write_text(
        textwrap.dedent(
            """\
            pack_protocol = "harness-pack/v1.1"
            name = "alpha-pack"
            version = "1.1.0"
            tier = "public"
            entry_module = "alpha_plugin:AlphaPlugin"
            """
        ),
        encoding="utf-8",
    )
    (pack_dir / "alpha_plugin.py").write_text(
        textwrap.dedent(
            """\
            from tqr.sdk import hookimpl

            class AlphaPlugin:
                @hookimpl
                def register_host_assets(self):
                    return {
                        "pack": "alpha-pack",
                        "skills": ["skills/alpha-core/SKILL.md", "skills/alpha-suite/deep-skill/SKILL.md"],
                        "rules": ["rules/alpha-rule.md"],
                        "agents": ["agents/alpha-scout.md"],
                        "workflows": ["workflows/alpha-flow.yaml"],
                    }

                @hookimpl
                def register_agents(self):
                    return [
                        {
                            "agent_id": "alpha-synthesized",
                            "role": "Synthesized Auditor",
                            "pack": "alpha-pack",
                            "read_only": True,
                            "tools": ["read_file"],
                        }
                    ]
            """
        ),
        encoding="utf-8",
    )

    skill_1 = "---\nname: alpha-core\n---\n# Alpha Core Skill\n"
    skill_2 = "---\nname: deep-skill\n---\n# Nested Multi-Skill\n"
    rule_content = (
        "---\n"
        "trigger: model_decision\n"
        'globs: ["**/*.py"]\n'
        "description: Enforce alpha invariants.\n"
        "---\n\n"
        "# Alpha Rule\n"
    )
    agent_content = "---\nname: alpha-scout\nread_only: true\n---\n# Alpha Scout\n"
    workflow_content = "id: alpha-flow\nstages:\n  - build\n  - verify\n"

    (pack_dir / "skills" / "alpha-core" / "SKILL.md").write_text(skill_1, encoding="utf-8")
    (pack_dir / "skills" / "alpha-suite" / "deep-skill" / "SKILL.md").write_text(skill_2, encoding="utf-8")
    (pack_dir / "rules" / "alpha-rule.md").write_text(rule_content, encoding="utf-8")
    (pack_dir / "agents" / "alpha-scout.md").write_text(agent_content, encoding="utf-8")
    (pack_dir / "workflows" / "alpha-flow.yaml").write_text(workflow_content, encoding="utf-8")

    home, cfg_dir, config = _setup_isolated_env(tmp_path, packs_search_paths=[packs_root])

    # Pre-seed an unrelated MCP server in live home to verify default adapt does NOT touch live home.
    live_agy_mcp = home / ".gemini" / "config" / "mcp_config.json"
    live_agy_mcp.parent.mkdir(parents=True)
    orig_live_mcp = json.dumps({"mcpServers": {"unrelated-server": {"command": "keep-me"}}})
    live_agy_mcp.write_text(orig_live_mcp, encoding="utf-8")

    # 1. --dry-run must NOT mutate disk.
    dry_out = io.StringIO()
    rc_dry = cli_main(
        ["--config-dir", str(cfg_dir), "adapt", "--dry-run", "--json"],
        stdout=dry_out,
    )
    assert rc_dry == 0
    dry_payload = json.loads(dry_out.getvalue())
    assert dry_payload["dry_run"] is True
    assert dry_payload["mutated"] is False
    assert dry_payload["counts"] == {"skills": 2, "rules": 1, "agents": 2, "workflows": 1}
    assert not (config.data_dir / "skills-lock.json").exists()

    # 2. Live transactional `tqr adapt --json` (default host_root = data_dir/host-adapters).
    out = io.StringIO()
    rc = cli_main(["--config-dir", str(cfg_dir), "adapt", "--json"], stdout=out)
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["ok"] is True
    assert payload["mutated"] is True
    assert Path(payload["host_root"]) == config.data_dir / "host-adapters"

    # Verify multi-skill subdirs projected + exact SHA-256 in skills-lock.json.
    s1_dst = config.skills_dir / "alpha-core" / "SKILL.md"
    s2_dst = config.skills_dir / "alpha-suite" / "deep-skill" / "SKILL.md"
    assert s1_dst.read_text(encoding="utf-8") == skill_1
    assert s2_dst.read_text(encoding="utf-8") == skill_2

    lock_doc = json.loads((config.data_dir / "skills-lock.json").read_text(encoding="utf-8"))
    assert lock_doc["skills_count"] == 2
    assert lock_doc["skills"]["alpha-core/SKILL.md"]["sha256"] == hashlib.sha256(
        skill_1.encode("utf-8")
    ).hexdigest()
    assert lock_doc["skills"]["alpha-suite/deep-skill/SKILL.md"]["sha256"] == hashlib.sha256(
        skill_2.encode("utf-8")
    ).hexdigest()

    # Verify rule YAML frontmatter (trigger/globs) preserved verbatim.
    projected_rule = (config.rules_dir / "alpha-rule.md").read_text(encoding="utf-8")
    assert projected_rule == rule_content
    assert "trigger: model_decision" in projected_rule
    assert 'globs: ["**/*.py"]' in projected_rule

    # Verify both on-disk and synthesized agents + workflow projected.
    assert (config.data_dir / "agents" / "alpha-scout.md").read_text(encoding="utf-8") == agent_content
    synth_agent = (config.data_dir / "agents" / "alpha-synthesized.md").read_text(encoding="utf-8")
    assert "name: alpha-synthesized" in synth_agent
    assert (config.workflows_dir / "alpha-flow.yaml").read_text(encoding="utf-8") == workflow_content

    # Verify canonical mcp_config.json and hooks.json (<=8000 chars, all 15 events) + staged host-adapters.
    assert (config.data_dir / "mcp_config.json").is_file()
    hooks_text = (config.data_dir / "hooks.json").read_text(encoding="utf-8")
    assert len(hooks_text) <= MAX_HOOK_OUTPUT_CHARS
    assert set(json.loads(hooks_text)["hooks"].keys()) == set(LIFECYCLE_EVENTS)
    assert (
        config.data_dir / "host-adapters" / ".gemini" / "config" / "plugins" / "tqr" / "hooks.json"
    ).is_file()
    assert not (config.data_dir / "host-adapters" / ".gemini" / "config" / "hooks.json").exists()
    assert (config.data_dir / "host-adapters" / ".cursor" / "hooks.json").is_file()

    # Default adapt MUST NOT touch live home IDE config.
    assert live_agy_mcp.read_text(encoding="utf-8") == orig_live_mcp

    # 3. With --apply-live-hosts, native AGY plugin owns tqr-mcp without duplicating it globally,
    #    while unrelated global AGY servers are preserved and non-AGY adapters span-merge cleanly.
    live_out = io.StringIO()
    rc_live = cli_main(
        ["--config-dir", str(cfg_dir), "adapt", "--apply-live-hosts", "--json"],
        stdout=live_out,
    )
    assert rc_live == 0
    merged_live = json.loads(live_agy_mcp.read_text(encoding="utf-8"))
    assert "unrelated-server" in merged_live["mcpServers"]
    assert "tqr-mcp" not in merged_live["mcpServers"]
    plugin_live_mcp = json.loads(
        (home / ".gemini" / "config" / "plugins" / "tqr" / "mcp_config.json").read_text(
            encoding="utf-8"
        )
    )
    assert "tqr-mcp" in plugin_live_mcp["mcpServers"]
    cursor_live_mcp = json.loads((home / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert "tqr-mcp" in cursor_live_mcp["mcpServers"]
