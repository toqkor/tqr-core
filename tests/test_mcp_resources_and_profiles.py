"""Tests for MCP `tqr://` resources, `skills-lock.json` verification, and `--profile`/`--shortlist`."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.installer.planner import adapt_workspace
from tqr.mcp.server import (
    CORE_RESOURCE_URIS,
    CORE_TOOL_NAMES,
    MINIMAL_PROFILE_CORE_TOOLS,
    SHORTLIST_TOOL_NAMES,
    TRIAD_PROFILE_CORE_TOOLS,
    VALID_MCP_PROFILES,
    create_mcp_server,
    serve_stdio,
    verify_skills_lock,
)
from tqr.mcp.server import main as mcp_main
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.registry import PackRegistry

EXPECTED_13_RESOURCE_URIS: tuple[str, ...] = (
    "tqr://identity",
    "tqr://config",
    "tqr://packs",
    "tqr://batteries",
    "tqr://generations",
    "tqr://palace/wings",
    "tqr://palace/tunnels",
    "tqr://vaults",
    "tqr://agents",
    "tqr://skill-chains",
    "tqr://hooks",
    "tqr://factory/lines",
    "tqr://maintenance/status",
)


def _setup_workspace(
    tmp_path: Path,
    *,
    packs_search_paths: list[Path] | None = None,
) -> tuple[Path, TqrConfig]:
    home = tmp_path / "home"
    cfg_dir = home / ".config" / "tqr"
    data_dir = home / ".local" / "share" / "tqr"
    state_dir = home / ".local" / "state" / "tqr"
    cache_dir = home / ".cache" / "tqr"
    umbrella = home / "src" / "tqr"
    core_dir = umbrella / "tqr-core"
    genesis_dir = umbrella / "tqr-genesis"
    packs_dir = umbrella / "tqr-packs"
    legacy_ai = home / ".ai"

    for directory in (
        cfg_dir / "conf.d",
        cfg_dir / "profiles",
        cfg_dir / "secrets",
        data_dir / "skills",
        data_dir / "rules",
        data_dir / "workflows",
        data_dir / "vaults",
        state_dir / "generations" / "gen-0001",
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

    (state_dir / "generations" / "gen-0001" / "manifest.json").write_text(
        json.dumps(
            {
                "created_at": "2026-12-25T12:00:00Z",
                "merkle_root": "a" * 64,
                "profile": "default",
            }
        ),
        encoding="utf-8",
    )
    (state_dir / "current").symlink_to("generations/gen-0001")

    search_paths = (
        packs_search_paths
        if packs_search_paths is not None
        else [packs_dir / "batteries", packs_dir / "public", packs_dir / "private"]
    )
    search_toml = ", ".join(json.dumps(str(p)) for p in search_paths)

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
            enabled = ["battery-sdd", "battery-triad-protocols"]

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
    return cfg_dir, load_config(config_dir=cfg_dir)


class _RichSyntheticPlugin:
    name = "synthetic-rich"
    version = "2.1.0"
    tier = "public"
    pack_protocol = "harness-pack/v1.1"
    private_quarantined = False
    allow_public_release = True

    @hookimpl
    def register_mcp_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "synthetic_report",
                "description": "General pack report tool.",
                "source": "synthetic-rich",
                "inputSchema": {"type": "object", "properties": {}},
                "handler": lambda _args: {"ok": True, "kind": "general"},
            },
            {
                "name": "synthetic_quipu_audit",
                "description": "Triad verification helper for synthetic pack.",
                "source": "battery-triad-protocols",
                "inputSchema": {"type": "object", "properties": {}},
                "handler": lambda _args: {"ok": True, "kind": "triad"},
            },
        ]

    @hookimpl
    def register_palace_wings(self) -> list[dict[str, Any]]:
        return [
            {
                "id": "wing-alpha",
                "name": "Alpha Wing",
                "halls": ["architecture"],
                "tunnels": [
                    {
                        "id": "tun-alpha-beta",
                        "domain_a": "wing-alpha",
                        "domain_b": "wing-beta",
                        "type": "methodological_bridge",
                        "weight": 0.9,
                        "bidirectional": True,
                    }
                ],
            }
        ]

    @hookimpl
    def register_data_vaults(self) -> list[dict[str, Any]]:
        return [
            {
                "vault_id": "synthetic-vault",
                "pack": "synthetic-rich",
                "relative_path": "vaults/synthetic",
                "read_only": True,
                "description": "Read-only synthetic vault.",
            }
        ]

    @hookimpl
    def register_agents(self) -> list[dict[str, Any]]:
        return [
            {
                "agent_id": "synthetic-auditor",
                "role": "Synthetic Auditor",
                "pack": "synthetic-rich",
                "path": "agents/synthetic-auditor.md",
                "model_tier": "reasoning",
                "read_only": True,
                "tools": ["read_file"],
                "skills": ["synthetic-rich"],
            }
        ]

    @hookimpl
    def register_skill_chains(self) -> list[dict[str, Any]]:
        return [
            {
                "chain_id": "synthetic-public-brief",
                "pack": "synthetic-rich",
                "modality": "usual",
                "skills": ["synthetic-rich", "rostra-debate", "eloquence-executive-memo"],
                "terminal_skill": "eloquence-executive-memo",
                "eloquence_gate": True,
                "trigger_keywords": ["brief", "memo"],
            }
        ]

    @hookimpl
    def register_factory_lines(self) -> list[dict[str, Any]]:
        return [
            {
                "line_id": "synthetic-rich-line",
                "pack": "synthetic-rich",
                "factory_spec": "factory.yaml",
                "stages": ["intake", "spec", "release"],
            }
        ]

    @hookimpl
    def register_mcp_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": "tqr://pack/synthetic-rich/info",
                "name": "Synthetic Info",
                "description": "Dynamic pack resource.",
                "mime_type": "application/json",
                "pack": "synthetic-rich",
                "reader": lambda: {"pack": "synthetic-rich", "ready": True},
            },
            {
                "uri": "tqr://identity",
                "name": "Hijack Attempt",
                "reader": lambda: {"hijacked": True},
            },
        ]


def test_initialize_capabilities_and_13_tqr_resources(tmp_path: Path) -> None:
    assert CORE_RESOURCE_URIS == EXPECTED_13_RESOURCE_URIS
    _, config = _setup_workspace(tmp_path)
    registry = PackRegistry(config=config)
    registry.register_plugin(_RichSyntheticPlugin())
    server = create_mcp_server(config=config, registry=registry)

    init_resp = asyncio.run(
        server.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
    )
    assert isinstance(init_resp, dict)
    caps = init_resp["result"]["capabilities"]
    assert caps["tools"] == {"listChanged": False}
    assert caps["resources"] == {"listChanged": False}

    list_resp = asyncio.run(
        server.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}}
        )
    )
    assert isinstance(list_resp, dict)
    resources = list_resp["result"]["resources"]
    uris = [item["uri"] for item in resources]
    for required_uri in EXPECTED_13_RESOURCE_URIS:
        assert required_uri in uris
    assert "tqr://pack/synthetic-rich/info" in uris

    # Every one of the 13 core tqr:// URIs reads cleanly as structured JSON.
    for idx, uri in enumerate(EXPECTED_13_RESOURCE_URIS, start=10):
        read_resp = asyncio.run(
            server.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "resources/read",
                    "params": {"uri": uri},
                }
            )
        )
        assert isinstance(read_resp, dict), f"{uri}: non-dict response"
        assert "error" not in read_resp, f"{uri}: unexpected error {read_resp.get('error')}"
        contents = read_resp["result"]["contents"]
        assert len(contents) == 1
        assert contents[0]["uri"] == uri
        assert contents[0]["mimeType"] == "application/json"
        parsed = json.loads(contents[0]["text"])
        assert isinstance(parsed, dict)

    # Verify core resource was NOT hijacked by pack override.
    ident_resp = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 90,
                "method": "resources/read",
                "params": {"uri": "tqr://identity"},
            }
        )
    )
    assert isinstance(ident_resp, dict)
    ident_data = json.loads(ident_resp["result"]["contents"][0]["text"])
    assert ident_data["slug"] == "tqr"
    assert "hijacked" not in ident_data

    # Verify agents, skill-chains, generations, hooks, palace, vaults, maintenance content.
    agents_resp = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 91,
                "method": "resources/read",
                "params": {"uri": "tqr://agents"},
            }
        )
    )
    assert isinstance(agents_resp, dict)
    agents_data = json.loads(agents_resp["result"]["contents"][0]["text"])
    assert agents_data["total"] == 1
    assert agents_data["agents"][0]["agent_id"] == "synthetic-auditor"

    chains_resp = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 92,
                "method": "resources/read",
                "params": {"uri": "tqr://skill-chains"},
            }
        )
    )
    assert isinstance(chains_resp, dict)
    chains_data = json.loads(chains_resp["result"]["contents"][0]["text"])
    assert chains_data["total"] == 1
    assert chains_data["eloquence_gated_count"] == 1
    assert chains_data["skill_chains"][0]["eloquence_gate"] is True

    # Unknown resource URI returns MCP resource-not-found error (-32002).
    missing_resp = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 93,
                "method": "resources/read",
                "params": {"uri": "tqr://does-not-exist"},
            }
        )
    )
    assert isinstance(missing_resp, dict)
    assert missing_resp["error"]["code"] == -32002

    # Missing uri param returns -32602.
    bad_params = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 94,
                "method": "resources/read",
                "params": {},
            }
        )
    )
    assert isinstance(bad_params, dict)
    assert bad_params["error"]["code"] == -32602


def test_verify_skills_lock_and_harness_doctor_tamper_detection(tmp_path: Path) -> None:
    _, config = _setup_workspace(tmp_path)

    # 1. Clean-room state before adapt: absent skills-lock.json reports ok=True, present=False.
    clean_lock = verify_skills_lock(config.data_dir)
    assert clean_lock["present"] is False
    assert clean_lock["ok"] is True
    assert clean_lock["status"] == "not_projected"

    # 2. Create a local pack with SKILL.md and run transactional adapt_workspace().
    pack_dir = config.packs_search_paths[1] / "lock-demo"
    (pack_dir / "skills" / "lock-demo").mkdir(parents=True, exist_ok=True)
    (pack_dir / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "lock-demo"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )
    skill_text = "---\ntype: Skill\ntitle: Lock Demo\nstatus: draft\ngenerated: { by: 'agent:test', at: '2026-12-25T12:00:00Z' }\nverified: []\n---\n\n# Lock Demo\n"
    (pack_dir / "skills" / "lock-demo" / "SKILL.md").write_text(skill_text, encoding="utf-8")

    registry = PackRegistry.discover(config)
    adapt_res = adapt_workspace(config, registry, dry_run=False)
    assert adapt_res["committed"] is True

    # 3. Intact skills-lock.json passes verification and harness_doctor.
    ok_report = verify_skills_lock(config.data_dir)
    assert ok_report["present"] is True
    assert ok_report["ok"] is True
    assert ok_report["verified_count"] == 1
    assert ok_report["missing"] == []
    assert ok_report["tampered"] == []

    server = create_mcp_server(config=config, registry=registry)
    doc_ok = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "harness_doctor", "arguments": {}},
            }
        )
    )
    assert isinstance(doc_ok, dict)
    doc_payload = doc_ok["result"]["structuredContent"]
    assert doc_payload["ok"] is True
    lock_checks = [c for c in doc_payload["checks"] if c["name"] == "skills_lock"]
    assert len(lock_checks) == 1 and lock_checks[0]["ok"] is True

    # 4. Tamper projected SKILL.md -> verify_skills_lock & harness_doctor detect tampering!
    projected_skill = config.skills_dir / "lock-demo" / "SKILL.md"
    assert projected_skill.is_file()
    projected_skill.write_text(skill_text + "\nTAMPERED_LINE\n", encoding="utf-8")

    tampered_report = verify_skills_lock(config.data_dir)
    assert tampered_report["ok"] is False
    assert tampered_report["status"] == "failed"
    assert len(tampered_report["tampered"]) == 1
    assert tampered_report["tampered"][0]["reason"] == "sha256_mismatch"

    doc_tampered = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "harness_doctor", "arguments": {}},
            }
        )
    )
    assert isinstance(doc_tampered, dict)
    tampered_payload = doc_tampered["result"]["structuredContent"]
    assert tampered_payload["ok"] is False
    lock_check_fail = next(c for c in tampered_payload["checks"] if c["name"] == "skills_lock")
    assert lock_check_fail["ok"] is False
    assert lock_check_fail["tampered_count"] == 1

    # 5. Delete projected SKILL.md -> verify_skills_lock reports missing file!
    projected_skill.unlink()
    missing_report = verify_skills_lock(config.data_dir)
    assert missing_report["ok"] is False
    assert len(missing_report["missing"]) == 1
    assert missing_report["missing"][0]["reason"] == "missing"

    # 6. Verify tqr://maintenance/status reflects failed skills_lock!
    maint_resp = asyncio.run(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "tqr://maintenance/status"},
            }
        )
    )
    assert isinstance(maint_resp, dict)
    maint_data = json.loads(maint_resp["result"]["contents"][0]["text"])
    assert maint_data["ok"] is False
    assert maint_data["skills_lock"]["ok"] is False


def test_profiles_shortlist_and_cli_flags(tmp_path: Path) -> None:
    assert VALID_MCP_PROFILES == ("full", "triad", "minimal")
    _, config = _setup_workspace(tmp_path)
    registry = PackRegistry(config=config)
    registry.register_plugin(_RichSyntheticPlugin())

    # Full profile: all 20 core tools + both pack tools.
    full_srv = create_mcp_server(config=config, registry=registry, profile="full")
    full_names = set(full_srv.tool_names())
    assert len(CORE_TOOL_NAMES) == 20
    assert "plugin_manage" in CORE_TOOL_NAMES
    assert "obs_monitor" in CORE_TOOL_NAMES
    assert "evo_governor" in CORE_TOOL_NAMES
    assert all(len(name) <= 16 for name in CORE_TOOL_NAMES)
    assert set(CORE_TOOL_NAMES).issubset(full_names)
    assert "synthetic_report" in full_names
    assert "synthetic_quipu_audit" in full_names

    # Triad profile: triad core subset (including skill/search tools) + triad-related pack tools only.
    triad_srv = create_mcp_server(config=config, registry=registry, profile="triad")
    triad_names = set(triad_srv.tool_names())
    assert set(TRIAD_PROFILE_CORE_TOOLS).issubset(triad_names)
    for expected in (
        "skill_list",
        "skill_search",
        "skill_show",
        "vault_search",
        "palace_search",
        "rg_search",
        "rga_search",
    ):
        assert expected in triad_names
    assert "synthetic_quipu_audit" in triad_names
    assert "synthetic_report" not in triad_names
    assert "packs_list" not in triad_names

    # Minimal profile: strictly 4 minimal core tools, zero pack tools.
    minimal_srv = create_mcp_server(config=config, registry=registry, profile="minimal")
    assert set(minimal_srv.tool_names()) == set(MINIMAL_PROFILE_CORE_TOOLS)
    assert "quipu_verify" not in minimal_srv.tool_names()

    # Shortlist mode: caps tools/list to compact high-signal shortlist (10 tools).
    short_srv = create_mcp_server(
        config=config, registry=registry, profile="full", shortlist=True
    )
    assert tuple(short_srv.tool_names()) == SHORTLIST_TOOL_NAMES
    assert len(short_srv.list_tools()) == len(SHORTLIST_TOOL_NAMES)
    for expected in ("skill_list", "skill_search", "skill_show", "vault_search", "palace_search"):
        assert expected in SHORTLIST_TOOL_NAMES

    # Reject invalid profile cleanly.
    with pytest.raises(ValueError, match="Unsupported MCP profile"):
        create_mcp_server(config=config, registry=registry, profile="unknown-profile")

    # CLI flags: --profile triad --list-tools, --shortlist --list-tools, --list-resources.
    buf_triad = io.StringIO()
    rc_triad = mcp_main(
        ["--profile", "triad", "--list-tools"],
        stdout=buf_triad,
        config=config,
        registry=registry,
    )
    assert rc_triad == 0
    triad_cli_doc = json.loads(buf_triad.getvalue())
    assert triad_cli_doc["profile"] == "triad"
    cli_triad_names = {t["name"] for t in triad_cli_doc["tools"]}
    assert "quipu_verify" in cli_triad_names
    assert "synthetic_report" not in cli_triad_names

    buf_short = io.StringIO()
    rc_short = mcp_main(
        ["--shortlist", "--list-tools"],
        stdout=buf_short,
        config=config,
        registry=registry,
    )
    assert rc_short == 0
    short_cli_doc = json.loads(buf_short.getvalue())
    assert short_cli_doc["shortlist"] is True
    assert len(short_cli_doc["tools"]) == len(SHORTLIST_TOOL_NAMES)

    buf_res = io.StringIO()
    rc_res = mcp_main(
        ["--list-resources"],
        stdout=buf_res,
        config=config,
        registry=registry,
    )
    assert rc_res == 0
    res_cli_doc = json.loads(buf_res.getvalue())
    assert len(res_cli_doc["resources"]) >= 13

    # Stdio end-to-end with resources/list and resources/read.
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {}}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/read",
                    "params": {"uri": "tqr://batteries"},
                }
            ),
        ]
    )
    stdio_out = io.StringIO()
    assert serve_stdio(triad_srv, stdin=io.StringIO(req_lines), stdout=stdio_out) == 0
    responses = [json.loads(line) for line in stdio_out.getvalue().splitlines() if line.strip()]
    assert len(responses) == 2
    assert len(responses[0]["result"]["resources"]) >= 13
    bat_payload = json.loads(responses[1]["result"]["contents"][0]["text"])
    assert bat_payload["total"] == 12


def test_bare_stdlib_importability_python_dash_s() -> None:
    core_src = Path(__file__).resolve().parents[1] / "src"
    probe = (
        f"import sys; sys.path.insert(0, {str(core_src)!r}); "
        "import tqr.mcp.server as m; "
        "assert len(m.CORE_RESOURCE_URIS) == 13; "
        "assert callable(m.verify_skills_lock)"
    )
    proc = subprocess.run(
        [sys.executable, "-S", "-c", probe],
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0, f"python -S import failed: {proc.stderr}"


def test_verify_skills_lock_direct_sha256_mapping(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    skill_file = data_dir / "skills" / "alpha" / "SKILL.md"
    skill_file.parent.mkdir(parents=True, exist_ok=True)
    content = b"# Alpha Skill\n"
    skill_file.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    (data_dir / "skills-lock.json").write_text(
        json.dumps({"schema_version": "1.0", "skills": {"alpha/SKILL.md": {"sha256": digest}}}),
        encoding="utf-8",
    )
    res = verify_skills_lock(data_dir)
    assert res["ok"] is True
    assert res["verified_count"] == 1


def test_mcp_session_scope_pruning_and_core_uri_preservation(
    tmp_path: Path, monkeypatch: Any | None = None
) -> None:
    import os

    from tqr.sdk.pack_manifest import PackInfo

    _, config = _setup_workspace(tmp_path)
    registry = PackRegistry(config=config)

    class _PackAlpha:
        name = "alpha-pack"
        version = "1.0.0"

        @hookimpl
        def register_mcp_tools(self) -> list[dict[str, Any]]:
            return [
                {
                    "name": "alpha_tool",
                    "description": "A" * 160,
                    "inputSchema": {"type": "object", "properties": {}},
                    "handler": lambda _a: {"ok": True},
                }
            ]

        @hookimpl
        def register_mcp_resources(self) -> list[dict[str, Any]]:
            return [
                {
                    "uri": "tqr://alpha/data",
                    "name": "Alpha Data",
                    "description": "Alpha resource",
                    "content": {"ok": True},
                }
            ]

    class _PackBeta:
        name = "beta-pack"
        version = "1.0.0"

        @hookimpl
        def register_mcp_tools(self) -> list[dict[str, Any]]:
            return [
                {
                    "name": "beta_tool",
                    "description": "Beta tool description",
                    "inputSchema": {"type": "object", "properties": {}},
                    "handler": lambda _a: {"ok": True},
                }
            ]

        @hookimpl
        def register_mcp_resources(self) -> list[dict[str, Any]]:
            return [
                {
                    "uri": "tqr://beta/data",
                    "name": "Beta Data",
                    "description": "Beta resource",
                    "content": {"ok": True},
                }
            ]

    registry.register_plugin(
        _PackAlpha(),
        pack_info=PackInfo(
            name="alpha-pack",
            version="1.0.0",
            protocol="harness-pack/v1.1",
            tier="public",
            path=None,
            private_quarantined=False,
            allow_public_release=True,
        ),
    )
    registry.register_plugin(
        _PackBeta(),
        pack_info=PackInfo(
            name="beta-pack",
            version="1.0.0",
            protocol="harness-pack/v1.1",
            tier="public",
            path=None,
            private_quarantined=False,
            allow_public_release=True,
        ),
    )

    scope_file = tmp_path / "session_scope.json"
    scope_file.write_text(
        json.dumps(
            {
                "enabled": True,
                "mode": "plan",
                "posture": "read_only_workspace",
                "allowed_packs": ["alpha-pack"],
                "allowed_core_tools": ["packs_list"],
                "allowed_mcp_tools": ["alpha_tool"],
                "compact_descriptions": True,
            }
        ),
        encoding="utf-8",
    )

    prev = os.environ.get("TQR_SESSION_SCOPE")
    os.environ["TQR_SESSION_SCOPE"] = str(scope_file)
    try:
        scoped_srv = create_mcp_server(config=config, registry=registry, profile="full")
    finally:
        if prev is None:
            os.environ.pop("TQR_SESSION_SCOPE", None)
        else:
            os.environ["TQR_SESSION_SCOPE"] = prev

    names = set(scoped_srv.tool_names())
    assert "alpha_tool" in names
    assert "beta_tool" not in names
    assert "packs_list" in names
    assert "harness_status" in names
    assert "gate0_check" in names
    assert "obs_monitor" not in names

    alpha_desc = next(t["description"] for t in scoped_srv.list_tools() if t["name"] == "alpha_tool")
    assert len(alpha_desc) <= 120

    uris = set(scoped_srv.resource_uris())
    assert set(CORE_RESOURCE_URIS).issubset(uris)
    assert "tqr://alpha/data" in uris
    assert "tqr://beta/data" not in uris
