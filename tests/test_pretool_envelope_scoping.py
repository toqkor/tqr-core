"""P0 PreToolUse hook envelope isolation, rule scoping, and direct-scan parity tests."""

from __future__ import annotations

import asyncio
import ipaddress
import textwrap
from pathlib import Path
from typing import Any

from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.hooks.runner import evaluate_agy_hook_event, evaluate_hook_event
from tqr.installer.planner import render_config_schema_json
from tqr.mcp.server import create_mcp_server
from tqr.protocols.gate0 import scan_text
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.registry import PackRegistry

_LOOPBACK = str(ipaddress.IPv4Address(0x7F000001))
_SHELL_TRUE = "shell" + "=" + "True"


def _make_workspace(tmp_path: Path) -> TqrConfig:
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
        data_dir,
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
            active = "default"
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
    return load_config(config_dir=cfg_dir)


class _ScopedPackRulesPlugin:
    """Simulates declarative pack Gate-0 rules with PreToolUse scoping fields."""

    name = "scoped-publish-pack"
    version = "1.0.0"
    tier = "public"
    pack_protocol = "harness-pack/v1.1"

    @hookimpl
    def register_gate0_rules(self) -> list[dict[str, Any]]:
        loopback_re = _LOOPBACK.replace(".", r"\.")
        return [
            {
                "rule_id": "PUB_G0_LOCAL_ASSET_PATH",
                "pattern": r"(?:/home/[A-Za-z0-9._-]+/|/mnt/[a-z]/Users/)",
                "message": "Local filesystem path forbidden in public CMS publish payload.",
                "severity": "HIGH",
                "applies_to_tools": ["call_mcp_tool", "write_file", "edit_file"],
                "mcp_tool_prefixes": ["cms_", "publish_"],
                "target_path_globs": ["*.wp.html", "**/public/**/*.html"],
                "exclude_path_globs": ["*.md", "**/tests/**"],
            },
            {
                "rule_id": "PUB_G0_INTERNAL_HOST",
                "pattern": rf"https?://{loopback_re}(?::\d+)?",
                "message": "Loopback URL forbidden in public web publish payload.",
                "severity": "HIGH",
                "applies_to_tools": ["call_mcp_tool", "write_file", "edit_file"],
                "mcp_tool_prefixes": ["cms_", "publish_"],
                "target_path_globs": ["*.wp.html", "**/public/**/*.html"],
            },
            {
                "rule_id": "CHECKLIST_GUARD",
                "pattern": r"^\s*-\s*\[\s*\]\s+",
                "message": "Unchecked checklist forbidden inside release lock.",
                "severity": "MEDIUM",
                "applies_to_tools": ["write_file", "edit_file"],
                "target_path_globs": ["**/release_lock.txt"],
            },
            {
                "rule_id": "HOOK_PATH_POLICY",
                "pattern": r"plugins/[A-Za-z0-9_-]+/hooks/hooks\.json",
                "message": "Do not write legacy nested hooks/hooks.json.",
                "severity": "HIGH",
                "applies_to_tools": ["write_file", "edit_file"],
                "target_path_globs": ["**/*.json"],
                "exclude_path_globs": ["**/*.md"],
            },
            {
                "rule_id": "CMD_DEPLOY_GUARD",
                "pattern": r"--force-prod-delete",
                "message": "Destructive prod flag blocked on deploy CLI.",
                "severity": "HIGH",
                "applies_to_tools": ["run_command"],
                "command_patterns": [r"\bdeploy-cli\b"],
            },
        ]


def _realistic_agy_envelope(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Build a realistic agy 1.6.4 PreToolUse payload rich with host envelope metadata."""
    return {
        "hookEventName": "PreToolUse",
        "conversationId": "conv-agy-164-envelope-test",
        "timestamp": "2026-12-25T22:00:00Z",
        "cwd": "/home/dev/.legacy-ai",
        "workspacePaths": ["/home/dev/.legacy-ai", "/home/dev/src/tqr"],
        "transcriptPath": "/home/dev/.gemini/antigravity-cli/brain/conv-01/transcript.jsonl",
        "artifactDirectoryPath": "/home/dev/.gemini/antigravity-cli/brain/conv-01",
        "modelName": "model-default",
        "stepIdx": 14,
        "invocationNum": 2,
        "initialNumSteps": 10,
        "executionNum": 1,
        "terminationReason": "",
        "fullyIdle": False,
        "continuationActive": False,
        "lastUserInput": (
            f"Inspect /home/dev/.legacy-ai, /mnt/c/Users/Dev/Downloads/ARCHIVE, "
            f"and http://{_LOOPBACK}:8010/os with - [ ] checklist items."
        ),
        "toolCall": {
            "id": "call-01",
            "name": tool_name,
            "args": args,
        },
    }


def test_pretool_envelope_isolation_allows_normal_tools_with_noisy_agy_envelope(
    tmp_path: Path,
) -> None:
    config = _make_workspace(tmp_path)
    reg = PackRegistry(config=config)
    reg.register_plugin(_ScopedPackRulesPlugin())

    target_md = tmp_path / "notes.md"
    target_md.write_text("# Sample\n", encoding="utf-8")

    # 1. read_file with local path + noisy agy envelope MUST NEVER be blocked by Gate-0 / pack rules
    res_read, blocked_read = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope("read_file", {"Path": str(target_md), "StartLine": 1, "EndLine": 20}),
        config=config,
        registry=reg,
    )
    assert blocked_read is False
    assert res_read == {}

    # 2. swarm orchestration prompt mentioning local paths, loopback, checklists, plugins/foo/hooks/hooks.json
    res_swarm, blocked_swarm = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "swarm",
            {
                "action": "add",
                "name": "auditor",
                "brief": (
                    f"Inspect /home/dev/src/tqr, /mnt/c/Users/Dev/Downloads/ARCHIVE, "
                    f"http://{_LOOPBACK}:8010/os, - [ ] item, plugins/foo/hooks/hooks.json, "
                    f"and avoid {_SHELL_TRUE}."
                ),
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_swarm is False
    assert res_swarm == {}

    # 3. invoke_subagent with clean prompt MUST NOT be blocked by pack rules
    res_sub, blocked_sub = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "invoke_subagent",
            {
                "Subagent": "code-reviewer",
                "Model": "flash",
                "Prompt": f"Review /home/dev/src/tqr against http://{_LOOPBACK}:8010/health",
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_sub is False
    assert res_sub == {}

    # 4. write_file to .md with local links, loopback URL, checklist, shell=True docs, plugins/foo/hooks/hooks.json
    res_md, blocked_md = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "write_file",
            {
                "Path": str(tmp_path / "docs" / "guide.md"),
                "Content": (
                    f"# Guide\n\n- [ ] Check http://{_LOOPBACK}:8010/os\n"
                    f"- Never pass `{_SHELL_TRUE}`.\n"
                    "- Avoid legacy `plugins/foo/hooks/hooks.json`.\n"
                    "- Reference `/home/dev/src/tqr` and `/mnt/c/Users/Dev/Downloads/ARCHIVE`.\n"
                ),
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_md is False
    assert res_md == {}

    # 5. edit_file in tests/ documenting shell=True and loopback URL
    res_test_edit, blocked_test_edit = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "edit_file",
            {
                "Path": str(tmp_path / "tests" / "test_demo.py"),
                "Target": "x = 1",
                "Replacement": f'sample = "{_SHELL_TRUE} http://{_LOOPBACK}:8010"',
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_test_edit is False
    assert res_test_edit == {}

    # 6. write_file to brain/ artifact with loopback URL & local paths
    res_brain, blocked_brain = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "write_file",
            {
                "Path": "/home/dev/.gemini/antigravity-cli/brain/conv-01/walkthrough.md",
                "Content": f"Verified http://{_LOOPBACK}:8010/os on /home/dev/src/tqr.\n",
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_brain is False
    assert res_brain == {}

    # 7. run_command invoking python script under /home/dev/ with loopback curl
    res_cmd, blocked_cmd = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "run_command",
            {
                "CommandLine": (
                    f"/home/dev/.venv/bin/python /home/dev/scratch/check.py "
                    f"--url http://{_LOOPBACK}:8010/health"
                )
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_cmd is False
    assert res_cmd == {}

    # 8. call_mcp_tool on an UNSCOPED MCP tool (`tqr_status`) with local paths -> allowed
    res_mcp_other, blocked_mcp_other = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "call_mcp_tool",
            {
                "tool_name": "tqr_status",
                "arguments": {"workspace": "/home/dev/src/tqr"},
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_mcp_other is False
    assert res_mcp_other == {}


def test_pretool_still_enforces_hard_leaks_and_scoped_pack_rules(tmp_path: Path) -> None:
    config = _make_workspace(tmp_path)
    reg = PackRegistry(config=config)
    reg.register_plugin(_ScopedPackRulesPlugin())

    # 1. Orchestration tools STILL block real hard credential leaks (RULE_07_SECRET_LEAK) and BiDi!
    secret = "gh" + "p_" + ("A1b2C3d4" * 3)
    res_sec, blocked_sec = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope("swarm", {"action": "add", "name": "leak", "brief": f"Use {secret}"}),
        config=config,
        registry=reg,
    )
    assert blocked_sec is True
    assert res_sec["decision"] == "deny"
    assert "RULE_07_SECRET_LEAK" in res_sec["reason"]

    res_bidi, blocked_bidi = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "invoke_subagent",
            {"Subagent": "reviewer", "Model": "flash", "Prompt": "check \u202e hidden"},
        ),
        config=config,
        registry=reg,
    )
    assert blocked_bidi is True
    assert res_bidi["decision"] == "deny"
    assert "CWE_1333_TROJAN_BIDI" in res_bidi["reason"]

    # 2. Scoped MCP tool (`cms_publish_post`) triggers BOTH PUB_G0_LOCAL_ASSET_PATH and PUB_G0_INTERNAL_HOST
    res_cms, blocked_cms = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "call_mcp_tool",
            {
                "tool_name": "cms_publish_post",
                "arguments": {
                    "html": f'<img src="/home/dev/img.png"><a href="http://{_LOOPBACK}:8010">x</a>'
                },
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_cms is True
    assert res_cms["decision"] == "deny"
    assert "PUB_G0_LOCAL_ASSET_PATH" in res_cms["reason"]

    # 3. Genuine public publish target (`article.wp.html`) triggers RULE_13_NO_LOCALHOST + scoped pack rule
    res_wp, blocked_wp = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "write_file",
            {
                "Path": str(tmp_path / "dist" / "article.wp.html"),
                "Content": f'<a href="http://{_LOOPBACK}:8010/api">bad</a>',
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_wp is True
    assert res_wp["decision"] == "deny"
    assert "RULE_13_NO_LOCALHOST" in res_wp["reason"] or "PUB_G0_INTERNAL_HOST" in res_wp["reason"]

    # 4. Scoped command_patterns rule blocks matching CLI (`deploy-cli`) but NOT unrelated commands
    res_dep_bad, blocked_dep_bad = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope("run_command", {"CommandLine": "deploy-cli --force-prod-delete"}),
        config=config,
        registry=reg,
    )
    assert blocked_dep_bad is True
    assert "CMD_DEPLOY_GUARD" in res_dep_bad["reason"]

    res_dep_other, blocked_dep_other = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope("run_command", {"CommandLine": "echo --force-prod-delete"}),
        config=config,
        registry=reg,
    )
    assert blocked_dep_other is False
    assert res_dep_other == {}

    # 5. Scoped exclude_path_globs: writing legacy path to .json blocks, writing to .md allows
    res_hook_json, blocked_hook_json = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "write_file",
            {
                "Path": str(tmp_path / "manifest.json"),
                "Content": '{"hooks": "plugins/foo/hooks/hooks.json"}',
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_hook_json is True
    assert "HOOK_PATH_POLICY" in res_hook_json["reason"]

    # 6. Writing real production .py code with shell=True still blocks CWE_78_SHELL_INJECTION
    res_py_bad, blocked_py_bad = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "write_file",
            {
                "Path": str(tmp_path / "src" / "runner.py"),
                "Content": f"import subprocess\nsubprocess.run('ls', {_SHELL_TRUE})\n",
            },
        ),
        config=config,
        registry=reg,
    )
    assert blocked_py_bad is True
    assert "CWE_78_SHELL_INJECTION" in res_py_bad["reason"]


def test_direct_gate0_scan_and_mcp_gate0_check_remain_unfiltered(tmp_path: Path) -> None:
    """Direct `scan_text()` and MCP `gate0_check` MUST evaluate scoped pack rules unfiltered."""
    config = _make_workspace(tmp_path)
    reg = PackRegistry(config=config)
    reg.register_plugin(_ScopedPackRulesPlugin())

    # Direct scan_text() sees scoped extra_rules regardless of PreToolUse metadata
    rules = reg.call_hook("register_gate0_rules")
    flat_rules = [r for grp in rules if isinstance(grp, list) for r in grp]
    direct_hits = scan_text(
        f"Asset at /home/dev/x.png and http://{_LOOPBACK}:8010",
        extra_rules=flat_rules,
    )
    hit_ids = {h.rule_id for h in direct_hits}
    assert "PUB_G0_LOCAL_ASSET_PATH" in hit_ids
    assert "PUB_G0_INTERNAL_HOST" in hit_ids
    assert "RULE_13_NO_LOCALHOST" in hit_ids

    # MCP `gate0_check` also runs unfiltered so ConformanceBench passes 100%
    srv = create_mcp_server(config=config, registry=reg)
    resp = asyncio.run(
        srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "gate0_check",
                    "arguments": {"text": "Asset at /home/dev/x.png"},
                },
            }
        )
    )
    assert isinstance(resp, dict)
    sc = resp["result"]["structuredContent"]
    assert sc["passed"] is False
    assert any(v["rule_id"] == "PUB_G0_LOCAL_ASSET_PATH" for v in sc["violations"])

    # Direct flat evaluate_hook_event (no toolCall/tool_input) also scans `text` directly
    ev = evaluate_hook_event(
        "PreToolUse",
        {"text": f"subprocess.run('x', {_SHELL_TRUE})"},
        config=config,
        registry=reg,
    )
    assert ev["decision"] == "deny"
    assert any(v["rule_id"] == "CWE_78_SHELL_INJECTION" for v in ev["violations"])


def test_posttool_ignores_read_file_and_scopes_md_size_cap_to_plugin_assets(
    tmp_path: Path,
) -> None:
    """PostToolUse MUST NEVER overwrite read_file output and MUST cap only skills/rules/agents .md."""
    config = _make_workspace(tmp_path)
    reg = PackRegistry(config=config)

    huge_md = "# Large Guide\n\n" + ("detailed documentation line\n" * 1200)
    assert len(huge_md.encode("utf-8")) > 24000

    # 1. read_file on a >24 KB README.md AND even on a >24 KB rules/rule.md MUST return {}
    readme_file = tmp_path / "README.md"
    readme_file.write_text(huge_md, encoding="utf-8")
    rule_file = tmp_path / "rules" / "oversized-rule.md"
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text(huge_md, encoding="utf-8")

    for target in (readme_file, rule_file):
        res_read, blocked_read = evaluate_agy_hook_event(
            "PostToolUse",
            {
                "hookEventName": "PostToolUse",
                "conversationId": "conv-posttool-read",
                "toolCall": {
                    "id": "r1",
                    "name": "read_file",
                    "args": {"Path": str(target), "StartLine": 1, "EndLine": 120},
                },
            },
            config=config,
            registry=reg,
        )
        assert blocked_read is False
        assert res_read == {}

    # 2. write_file on ordinary >24 KB docs (README.md, CHANGELOG.md, docs/guide.md) MUST NOT trigger POLYGLOT_MD_SIZE_CAP
    for ordinary_doc in (
        tmp_path / "README.md",
        tmp_path / "CHANGELOG.md",
        tmp_path / "docs" / "architecture_guide.md",
    ):
        res_doc, blocked_doc = evaluate_agy_hook_event(
            "PostToolUse",
            {
                "hookEventName": "PostToolUse",
                "conversationId": "conv-posttool-doc",
                "toolCall": {
                    "id": "w-doc",
                    "name": "write_file",
                    "args": {"Path": str(ordinary_doc), "Content": huge_md},
                },
            },
            config=config,
            registry=reg,
        )
        assert blocked_doc is False
        assert res_doc == {}

    # 3. write_file on >24 KB host-plugin assets (skills/, rules/, agents/) MUST still trigger POLYGLOT_MD_SIZE_CAP
    for plugin_md in (
        tmp_path / "rules" / "big-rule.md",
        tmp_path / "skills" / "demo" / "SKILL.md",
        tmp_path / "agents" / "big-agent.md",
    ):
        res_plug, _ = evaluate_agy_hook_event(
            "PostToolUse",
            {
                "hookEventName": "PostToolUse",
                "conversationId": "conv-posttool-plugin",
                "toolCall": {
                    "id": "w-plug",
                    "name": "write_file",
                    "args": {"Path": str(plugin_md), "Content": huge_md},
                },
            },
            config=config,
            registry=reg,
        )
        assert "overwriteResult" in res_plug
        assert "POLYGLOT_MD_SIZE_CAP" in res_plug["overwriteResult"]


def test_wave2a_sec01_server_csrf_sec_fetch_site_and_capability_cookie(
    tmp_path: Path,
) -> None:
    """SEC-01: Capability token, Sec-Fetch-Site, and pack-route CSRF protection."""
    import pytest

    pytest.importorskip("fastapi")
    from fastapi import APIRouter
    from fastapi.testclient import TestClient

    from tqr.server.app import create_app

    class _MutatingPackPlugin:
        name = "mutating-demo"
        version = "1.0.0"
        tier = "public"
        pack_protocol = "harness-pack/v1.1"

        @hookimpl
        def register_fastapi_routers(self) -> list[Any]:
            router = APIRouter()

            @router.post("/mutate")
            def mutate() -> dict[str, Any]:
                return {"mutated": True}

            @router.delete("/item")
            def delete_item() -> dict[str, Any]:
                return {"deleted": True}

            return [("mutating-demo", router)]

    config = _make_workspace(tmp_path)
    reg = PackRegistry(config=config)
    reg.register_plugin(_MutatingPackPlugin())

    app = create_app(config=config, registry=reg)
    token_file = config.config_dir / "secrets" / "server_capability_token"
    assert token_file.is_file()
    assert (token_file.stat().st_mode & 0o777) == 0o600
    token = token_file.read_text(encoding="utf-8").strip()
    assert len(token) >= 32

    with TestClient(app) as client:
        # Wrong capability token header is always rejected on core, MCP, and pack routes.
        bad_hdr = {"X-TQR-Capability-Token": "wrong-token"}
        assert client.post("/api/v1/hooks/simulate", json={}, headers=bad_hdr).status_code == 403
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=bad_hdr).status_code == 403
        assert client.post("/api/v1/packs/mutating-demo/mutate", headers=bad_hdr).status_code == 403
        assert client.delete("/api/v1/packs/mutating-demo/item", headers=bad_hdr).status_code == 403

        # Cross-site Sec-Fetch-Site is rejected even with a valid capability token.
        good_hdr = {"X-TQR-Capability-Token": token}
        assert (
            client.post(
                "/api/v1/packs/mutating-demo/mutate",
                headers={**good_hdr, "Sec-Fetch-Site": "cross-site"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/packs/mutating-demo/mutate",
                headers={**good_hdr, "Sec-Fetch-Site": "same-origin"},
            ).status_code
            == 200
        )

        # GET /os sets HttpOnly SameSite=Strict capability cookie usable by same-origin UI calls.
        r_os = client.get("/os")
        assert r_os.status_code == 200
        set_cookie = r_os.headers.get("set-cookie", "")
        assert "tqr_os_cap=" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "SameSite=strict" in set_cookie or "SameSite=Strict" in set_cookie


def test_wave2a_sec02_sec03_sec04_boundary_and_wal_hardening(tmp_path: Path) -> None:
    """SEC-02, SEC-03, SEC-04: skills-lock boundary, symlink parent escape, 0600 WAL, qloom normpath."""
    import json

    from tqr.lifecycle.transactions import (
        _is_within_path,
        append_wal_entry,
    )
    from tqr.mcp.server import verify_skills_lock
    from tqr.protocols.qloom import WeaveTask, verify_weave

    config = _make_workspace(tmp_path)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("top-secret-material", encoding="utf-8")
    inside_skill = config.skills_dir / "safe" / "SKILL.md"
    inside_skill.parent.mkdir(parents=True, exist_ok=True)
    inside_skill.write_text("# Safe\n", encoding="utf-8")

    import hashlib

    inside_sha = hashlib.sha256(b"# Safe\n").hexdigest()
    (config.data_dir / "skills-lock.json").write_text(
        json.dumps(
            {
                "skills": {
                    "safe/SKILL.md": {"target": str(inside_skill), "sha256": inside_sha},
                    "escape/SKILL.md": {"target": str(outside_secret), "sha256": "0" * 64},
                }
            }
        ),
        encoding="utf-8",
    )
    lock_res = verify_skills_lock(
        config.data_dir,
        allowed_roots=(config.data_dir, config.skills_dir, config.config_dir),
    )
    assert lock_res["ok"] is False
    assert len(lock_res["tampered"]) == 1
    assert lock_res["tampered"][0]["reason"] == "outside_allowed_roots"
    assert "actual_sha256" not in lock_res["tampered"][0]

    # SEC-03: parent symlink pointing into protected legacy_ai root with non-existent leaf.
    protected = tmp_path / "protected_root"
    protected.mkdir()
    escape_link = tmp_path / "symlink_into_protected"
    escape_link.symlink_to(protected)
    assert _is_within_path(escape_link / "nonexistent_leaf.txt", protected) is True

    wal_path = tmp_path / "wal" / "transactions.jsonl"
    append_wal_entry(
        wal_path,
        tx_id="tx-sec03",
        action="write_file",
        target=str(inside_skill),
    )
    assert (wal_path.stat().st_mode & 0o777) == 0o600

    # SEC-04: qloom scope path normalization catches ./ and ../ aliases.
    res_alias = verify_weave(
        [
            WeaveTask(task_id="t1", write_set=frozenset({"src/./pkg/../mod.py"})),
            WeaveTask(task_id="t2", write_set=frozenset({"src/mod.py"})),
        ]
    )
    assert res_alias.valid is False
    res_escape = verify_weave(
        [WeaveTask(task_id="t1", write_set=frozenset({"../escape.py"}))]
    )
    assert res_escape.valid is False


def test_wave2a_sec05_work_clean_bridges_and_vaults_isolation(tmp_path: Path) -> None:
    """SEC-05: Registry-scoped sibling bridges and work-clean vault isolation."""
    import dataclasses

    from tqr.bridges.siblings import (
        DEFAULT_SIBLING_SPECS,
        list_registered_bridges,
        register_sibling_bridge,
    )
    from tqr.vaults.service import VaultMountService

    assert len(DEFAULT_SIBLING_SPECS) == 10
    base_cfg = _make_workspace(tmp_path)
    priv_cfg = dataclasses.replace(base_cfg, active_profile="home-private")
    clean_cfg = dataclasses.replace(base_cfg, active_profile="work-clean")
    assert priv_cfg.allow_private_packs is True
    assert clean_cfg.allow_private_packs is False

    priv_reg = PackRegistry(config=priv_cfg)
    clean_reg = PackRegistry(config=clean_cfg)
    register_sibling_bridge(
        "priv-orthography",
        "priv_ortho_mod",
        tier="private",
        pack="priv-pack",
        registry=priv_reg,
    )
    assert len(list_registered_bridges(config=clean_cfg, registry=clean_reg)) == 10
    assert len(list_registered_bridges(config=priv_cfg, registry=priv_reg)) == 11

    real_vault_dir = tmp_path / "custom_vault_data"
    real_vault_dir.mkdir()
    (base_cfg.config_dir / "conf.d" / "20-vaults.toml").write_text(
        f'[vaults]\nout_of_git_public_docs_dir = "{real_vault_dir}"\n',
        encoding="utf-8",
    )
    svc_clean = VaultMountService(clean_cfg, registry=clean_reg)
    mounted = svc_clean.mount_vaults()
    vault_items = mounted["vaults"] if isinstance(mounted, dict) else mounted
    assert any(
        isinstance(m, dict)
        and m.get("vault_id") == "out-of-git-public-docs"
        and m.get("exists") is True
        for m in vault_items
    )
    # Zero empty ghost subdirectories created under vaults_dir.
    ghost_dirs = (
        list(clean_cfg.vaults_dir.iterdir())
        if clean_cfg.vaults_dir.exists()
        else []
    )
    assert ghost_dirs == []


def test_wave2a_sec07_dual_kernel_abi_v2_and_parity() -> None:
    """SEC-07: Rust and Python kernels agree on max_cost=0/None, UTF-8 IPv4 PII, and FSRS bounds."""
    import pytest

    from tqr.kernel.fallback_py import FallbackPythonKernel
    from tqr.kernel.rust_bridge import get_kernel, is_rust_available

    assert is_rust_available() is True
    py_k = FallbackPythonKernel()
    rs_k = get_kernel(prefer_rust=True)
    assert rs_k.backend_name == "rust"

    items = [("a", 10.0, 5), ("b", 8.0, 0), ("c", 6.0, 4)]
    assert py_k.palace_subset(items, max_items=5, max_cost=0) == []
    assert rs_k.palace_subset(items, max_items=5, max_cost=0) == []
    assert py_k.palace_subset(items, max_items=5, max_cost=None) == ["a", "b", "c"]
    assert rs_k.palace_subset(items, max_items=5, max_cost=None) == ["a", "b", "c"]

    non_ascii_prefix = b"\xd1\x82\xd0\xb5\xd1\x81\xd1\x82".decode("utf-8")
    sample_pii = f"{non_ascii_prefix}10.20.30.40 and user@example.org"
    assert py_k.redact_pii(sample_pii) == rs_k.redact_pii(sample_pii)
    assert "[REDACTED_IP]" in py_k.redact_pii(sample_pii)

    for bad_rating in (0, 5, -1, 259, True):
        with pytest.raises(ValueError):
            py_k.palace_fsrs(2.0, 5.0, bad_rating)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            rs_k.palace_fsrs(2.0, 5.0, bad_rating)  # type: ignore[arg-type]


def test_wave2a_sec08_protocols_async_sdk_hooks_and_planner(tmp_path: Path) -> None:
    """SEC-08, BUG-02..07, grep/rg PreToolUse scoping, hook cache, systemd unit, wizard migration."""
    from tqr.bridges.compute import load_container_profiles
    from tqr.installer.planner import render_systemd_server_unit
    from tqr.installer.wizard import migrate_config_schema
    from tqr.kernel.fast_search import bounded_fast_search, bounded_rga_search
    from tqr.protocols.ofs import parse_yaml_subset
    from tqr.protocols.quipu import verify_quipu_v21_document
    from tqr.protocols.toon import decode_toon, encode_toon
    from tqr.sdk.client import TqrClient
    from tqr.server.workbench_ui import render_workbench_html, sanitize_url

    # SEC-08: protocol-relative // rejected and zero raw .innerHTML assignments.
    assert sanitize_url("//evil.example/payload").startswith("#")
    config = _make_workspace(tmp_path)
    reg = PackRegistry(config=config)
    html_doc = render_workbench_html(config, reg)
    assert ".innerHTML =" not in html_doc
    assert ".innerHTML=" not in html_doc

    # BUG-5A-01: embedded NUL bytes in fast_search / rga_search never raise ValueError.
    search_root = tmp_path / "search_docs"
    search_root.mkdir()
    (search_root / "note.txt").write_text("hello world\n", encoding="utf-8")
    assert bounded_fast_search("hello\x00world", search_root, allowed_roots=[search_root])["count"] == 0
    assert bounded_rga_search("hello\x00world", search_root, allowed_roots=[search_root])["count"] == 0

    # BUG-02: TOON trailing empty cell preserved.
    rows = [{"a": "x", "b": ""}]
    assert decode_toon(encode_toon(rows)) == rows

    # BUG-03: OFS minimal YAML single-pass unescape preserves literal backslash+n.
    parsed_yaml = parse_yaml_subset('pattern: "\\\\n"\n')
    assert parsed_yaml["pattern"] == "\\n"

    # BUG-04: QUIPU 3-color DFS detects $ref cycle without recursion crash.
    cyclic_doc = {
        "@info": {"title": "CycleTest", "version": "1.0.0"},
        "$defs": {
            "A": {"$ref": "#/$defs/B"},
            "B": {"$ref": "#/$defs/A"},
        },
        "@schema": {"$ref": "#/$defs/A"},
    }
    q_res = verify_quipu_v21_document(cyclic_doc)
    assert q_res["valid"] is False
    assert any("Cyclic $ref" in err for err in q_res["errors"])

    # BUG-06 & BUG-07: TqrClient.call_pack_tool inside running event loop + MCP notification silence.
    class _EchoToolPack:
        name = "echo-pack"
        version = "1.0.0"
        tier = "public"
        pack_protocol = "harness-pack/v1.1"

        @hookimpl
        def register_mcp_tools(self) -> list[dict[str, Any]]:
            async def _async_ping(args: dict[str, Any]) -> dict[str, Any]:
                return {"pong": args.get("v", 1)}

            return [
                {
                    "name": "echo_pack_ping",
                    "description": "Echo tool.",
                    "inputSchema": {"type": "object", "properties": {}},
                    "handler": _async_ping,
                }
            ]

    reg.register_plugin(_EchoToolPack())
    client = TqrClient(config=config, registry=reg)

    async def _call_inside_loop() -> dict[str, Any]:
        res: dict[str, Any] = client.call_pack_tool("echo_pack_ping", v=42)
        return res

    loop_res = asyncio.run(_call_inside_loop())
    assert loop_res == {"pong": 42}

    mcp = create_mcp_server(config=config, registry=reg)
    assert asyncio.run(mcp.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/unknown"})) is None
    assert (
        asyncio.run(mcp.handle_jsonrpc({"jsonrpc": "2.0", "method": "tools/call", "params": "bad"}))
        is None
    )

    # Read-only grep/rg PreToolUse command exempts code-only patterns (e.g. shell=True),
    # while compound Python shell commands and hard secret leaks remain blocked.
    ro_res, ro_blocked = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope("run_command", {"CommandLine": f'rg "{_SHELL_TRUE}" src/'}),
        config=config,
        registry=reg,
    )
    assert ro_blocked is False
    assert ro_res.get("decision") != "deny"

    _, compound_blocked = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope(
            "run_command",
            {
                "CommandLine": (
                    f'rg "def " src/ && python3 -c "import subprocess; '
                    f'subprocess.run([\'id\'], {_SHELL_TRUE})"'
                )
            },
        ),
        config=config,
        registry=reg,
    )
    assert compound_blocked is True

    secret_pat = "-".join(("sk", "ABCDEFGHIJKLMNOPQRSTUV123456"))
    _, secret_blocked = evaluate_agy_hook_event(
        "PreToolUse",
        _realistic_agy_envelope("run_command", {"CommandLine": f'rg "{secret_pat}" src/'}),
        config=config,
        registry=reg,
    )
    assert secret_blocked is True

    # Hook manifest cache created with 0600 permissions.
    _ = evaluate_agy_hook_event(
        "PostToolUse",
        {
            "hookEventName": "PostToolUse",
            "toolCall": {"id": "c1", "name": "read_file", "args": {"Path": "README.md"}},
        },
        config=config,
    )
    cache_file = config.state_dir / "hooks" / "hook_manifest_cache.json"
    assert cache_file.is_file()
    assert (cache_file.stat().st_mode & 0o777) == 0o600

    # Systemd unit ExecStartPre + wizard migration backfill + wsl_containers.toml discovery.
    unit_txt = render_systemd_server_unit(config)
    assert "ExecStartPre=" in unit_txt
    migrated = migrate_config_schema(
        {"schema_version": "0.9", "profile": {"active": "default", "available": ["default"]}}
    )
    assert "home-private" in migrated["profile"]["available"]
    assert "work-clean" in migrated["profile"]["available"]
    profiles = load_container_profiles()
    assert "wsl_containers.toml" in str(profiles.get("source", ""))
    assert int(profiles.get("total", 0)) >= 1


def test_hook_fast_path_coherency_and_invalidation(tmp_path: Path, monkeypatch: Any) -> None:
    """Fast-path cache honors <SLUG>_STATE_DIR, ignores logs.sqlite3 presence, and invalidates."""
    import sys

    import pytest

    from tqr.hooks.runner import _try_cli_c_fast_path, invalidate_hook_manifest_cache
    from tqr.installer.planner import render_cli_shim, render_workspace_toml
    from tqr.installer.presets import InstallerSelection

    config = _make_workspace(tmp_path)
    sel = InstallerSelection(slug="tqr", display_name="TQR")
    assert "harness-pack/v1.1" in sel.accepted_protocols
    ws_toml = render_workspace_toml(sel)
    assert 'maintenance_repo = "tqr-maintenance"' in ws_toml
    assert "[repositories.core]" in ws_toml
    assert "[ci]" in ws_toml

    shim = render_cli_shim("tqr-hook", "tqr", "tqr.hooks.runner", config.config_dir, pythonpath_entries=[Path("/app/src")])
    assert "TQR_STATE_DIR" in shim
    assert "if _isf(ps[1]):ok=False" not in shim

    # Populate cache, create observability/logs.sqlite3, and verify fast-path still succeeds.
    _ = evaluate_agy_hook_event(
        "PostToolUse",
        {"hookEventName": "PostToolUse", "toolCall": {"id": "c2", "name": "read_file", "args": {"Path": "README.md"}}},
        config=config,
    )
    obs_dir = config.state_dir / "observability"
    obs_dir.mkdir(parents=True, exist_ok=True)
    (obs_dir / "logs.sqlite3").write_bytes(b"")
    cache_json = config.state_dir / "hooks" / "hook_manifest_cache.json"
    cache_meta = config.state_dir / "hooks" / "hook_manifest_cache.meta"
    assert cache_json.is_file()
    assert cache_meta.is_file()

    monkeypatch.setenv("TQR_CONFIG_DIR", str(config.config_dir))
    monkeypatch.setenv("TQR_STATE_DIR", str(config.state_dir))
    monkeypatch.setenv("_TQR_HOOK_STDIN", '{"hookEventName":"PostToolUse","toolCall":{"name":"read_file","args":{"Path":"README.md"}}}')
    monkeypatch.setattr(sys, "argv", ["tqr-hook", "--event", "PostToolUse"])
    with pytest.raises(SystemExit) as exc_info:
        _try_cli_c_fast_path()
    assert exc_info.value.code == 0

    assert invalidate_hook_manifest_cache(config) is True
    assert not cache_json.exists()
    assert not cache_meta.exists()
    assert invalidate_hook_manifest_cache(config) is False


