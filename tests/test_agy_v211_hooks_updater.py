"""Unit and isolated E2E tests for v2.1.1 agy 1.6.4 plugin projection, strict protojson hooks, and first-class install/update CLI."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

from tqr.cli.main import CORE_COMMANDS
from tqr.cli.main import main as cli_main
from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.hooks.runner import (
    AGY_LIFECYCLE_EVENTS,
    FLASH_SUBAGENTS,
    MAX_HOOK_OUTPUT_CHARS,
    evaluate_agy_hook_event,
)
from tqr.hooks.runner import (
    main as hook_main,
)
from tqr.installer.planner import (
    AGY_CORE_ROUTER_MAX_BYTES,
    AGY_MAX_ASSET_BYTES,
    AGY_POSTTOOL_MATCHER,
    AGY_PRETOOL_MATCHER,
    HOST_ADAPTER_SPEC,
    adapt_workspace,
    render_config_schema_json,
)
from tqr.installer.updater import run_update
from tqr.lifecycle.generations import get_current_generation
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.registry import PackRegistry


def _setup_workspace(tmp_path: Path, *, slug: str = "tqr") -> tuple[Path, Path, TqrConfig]:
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
            enabled = ["antigravity", "kilo"]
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


def _write_mock_agy(path: Path, *, fail_validate: bool = False) -> Path:
    rc = 1 if fail_validate else 0
    msg = "ERROR: mock strict validation failure" if fail_validate else "0 errors, 0 warnings"
    path.write_text(
        f"#!/usr/bin/env sh\necho '{msg}'\nexit {rc}\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# 1. Native agy 1.6.4 Plugin Projection & Normalization
# ---------------------------------------------------------------------------


def test_agy_v211_plugin_projection_normalization_caps_and_host_spec(tmp_path: Path) -> None:
    assert HOST_ADAPTER_SPEC["antigravity"]["mcp_relpath"] == ".gemini/config/mcp_config.json"
    assert HOST_ADAPTER_SPEC["antigravity"]["hooks_relpath"] == ".gemini/config/hooks.json"

    _home, _cfg_dir, config = _setup_workspace(tmp_path)

    pack_dir = config.packs_dir / "public" / "norm-pack"
    (pack_dir / "skills" / "nested-suite" / "deep-skill").mkdir(parents=True)
    (pack_dir / "rules").mkdir(parents=True)
    (pack_dir / "agents").mkdir(parents=True)
    (pack_dir / "pack.toml").write_text(
        textwrap.dedent(
            """\
            pack_protocol = "harness-pack/v1.1"
            name = "norm-pack"
            version = "2.1.1"
            tier = "public"
            entry_module = "norm_plugin:NormPlugin"
            """
        ),
        encoding="utf-8",
    )
    (pack_dir / "norm_plugin.py").write_text(
        textwrap.dedent(
            """\
            from tqr.sdk import hookimpl

            class NormPlugin:
                @hookimpl
                def register_agents(self):
                    return [
                        {
                            "agent_id": "research",
                            "role": "Reserved Name Agent",
                            "pack": "norm-pack",
                            "read_only": True,
                            "tools": ["read_file", "ask_question", "update_steps", "search_code"],
                        },
                        {
                            "agent_id": "synth-builder",
                            "role": "Synthesized Builder",
                            "pack": "norm-pack",
                            "model_tier": "fast",
                            "read_only": False,
                            "tools": ["read_file", "edit_file", "update_steps"],
                        },
                    ]
            """
        ),
        encoding="utf-8",
    )
    # Skill missing `name:` and `description:` in frontmatter
    (pack_dir / "skills" / "nested-suite" / "deep-skill" / "SKILL.md").write_text(
        "---\ntype: Skill\n---\n\n# Deep Skill\n\nRuns deterministic checks.\n",
        encoding="utf-8",
    )
    # Rule with YAML sequence `globs: [...]` and `trigger: always_on` + oversized body > 24KB
    huge_body = "\n".join(f"- invariant line {i:04d}: keep deterministic checks clean." for i in range(600))
    (pack_dir / "rules" / "norm-rule.md").write_text(
        f"---\ntrigger: always_on\nglobs:\n  - '**/*.py'\n---\n\n# Norm Rule\n\n{huge_body}\n",
        encoding="utf-8",
    )
    # On-disk agent with reserved name `self`, missing description, and disallowed tools
    (pack_dir / "agents" / "self.md").write_text(
        "---\nname: self\ntools: [read_file, ask_question, update_steps, list_dir]\nread_only: true\n---\n\n# Self Agent\n",
        encoding="utf-8",
    )

    # Pre-seed stale rules/AGENTS.md in staged agy plugin to prove it gets removed cleanly
    staged = config.data_dir / "host-adapters" / "agy-plugin" / "tqr"
    (staged / "rules").mkdir(parents=True, exist_ok=True)
    (staged / "rules" / "AGENTS.md").write_text("# Old consolidated router\n", encoding="utf-8")

    reg = PackRegistry.discover(config)
    res = adapt_workspace(config, reg, hosts=("antigravity",), apply_live_hosts=False, dry_run=False)
    assert res["committed"] is True

    # plugin.json & assets/logo.svg
    manifest = json.loads((staged / "plugin.json").read_text(encoding="utf-8"))
    assert manifest == {
        "description": "TQR Modular AI Harness & Governance OS",
        "license": "MIT",
        "logo": "assets/logo.svg",
        "name": "tqr",
        "version": "2.6.0",
    }
    logo = staged / "assets" / "logo.svg"
    assert logo.is_file()
    assert len(logo.read_bytes()) < 2048
    assert "<svg" in logo.read_text(encoding="utf-8")

    # hooks.json at root with exact 6 events & exact matchers
    hooks_doc = json.loads((staged / "hooks.json").read_text(encoding="utf-8"))
    tqr_hooks = hooks_doc["tqr-harness"]
    assert set(tqr_hooks.keys()) == set(AGY_LIFECYCLE_EVENTS)
    assert tqr_hooks["PreToolUse"][0]["matcher"] == AGY_PRETOOL_MATCHER
    assert tqr_hooks["PostToolUse"][0]["matcher"] == AGY_POSTTOOL_MATCHER
    assert len((staged / "hooks.json").read_text(encoding="utf-8")) <= MAX_HOOK_OUTPUT_CHARS

    # rules/: 00-tqr-core-router.md (always_on, <2400B) + norm-rule.md (model_decision, no globs seq, <=24KB); NO AGENTS.md
    assert not (staged / "rules" / "AGENTS.md").exists()
    core_router = (staged / "rules" / "00-tqr-core-router.md").read_text(encoding="utf-8")
    assert len(core_router.encode("utf-8")) < AGY_CORE_ROUTER_MAX_BYTES
    assert "trigger: always_on" in core_router

    norm_rule = (staged / "rules" / "norm-rule.md").read_text(encoding="utf-8")
    assert len(norm_rule.encode("utf-8")) <= AGY_MAX_ASSET_BYTES
    assert "trigger: model_decision" in norm_rule
    assert "description:" in norm_rule
    assert "globs:" not in norm_rule

    # skills/<skill_slug>/SKILL.md flattened 1-level deep with matching name & description
    proj_skill = (staged / "skills" / "deep-skill" / "SKILL.md").read_text(encoding="utf-8")
    assert "name: deep-skill" in proj_skill
    assert "description:" in proj_skill
    assert len(proj_skill.encode("utf-8")) <= AGY_MAX_ASSET_BYTES

    # agents/: reserved names remapped, ask_question/update_steps/search_code/list_dir stripped, description added
    assert not (staged / "agents" / "self.md").exists()
    assert not (staged / "agents" / "research.md").exists()
    self_agent = (staged / "agents" / "tqr-self.md").read_text(encoding="utf-8")
    assert "name: tqr-self" in self_agent
    assert "description:" in self_agent
    assert "ask_question" not in self_agent
    assert "update_steps" not in self_agent
    assert "list_dir" not in self_agent

    research_agent = (staged / "agents" / "tqr-research.md").read_text(encoding="utf-8")
    assert "name: tqr-research" in research_agent
    assert "description:" in research_agent
    assert "ask_question" not in research_agent
    assert "search_code" not in research_agent

    synth_agent = (staged / "agents" / "synth-builder.md").read_text(encoding="utf-8")
    assert "name: synth-builder" in synth_agent
    assert "model: flash" in synth_agent
    assert "update_steps" not in synth_agent


def test_agy_live_adapt_skips_and_prunes_redundant_skills_dir_while_keeping_third_party(
    tmp_path: Path,
) -> None:
    home, _cfg_dir, config = _setup_workspace(tmp_path)
    live_cfg_dir = home / ".gemini" / "config"
    live_cfg_dir.mkdir(parents=True, exist_ok=True)
    live_skills_json = live_cfg_dir / "skills.json"
    third_party_path = str(home / ".agents" / "skills")
    live_skills_json.write_text(
        json.dumps(
            {
                "entries": [
                    {"path": third_party_path},
                    {"path": str(config.skills_dir)},
                ]
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    reg = PackRegistry.discover(config)
    res = adapt_workspace(
        config,
        reg,
        hosts=("antigravity",),
        host_root=home,
        apply_live_hosts=True,
        dry_run=False,
    )
    assert res["committed"] is True

    # Redundant skills_dir was pruned; third-party entry preserved untouched!
    updated_doc = json.loads(live_skills_json.read_text(encoding="utf-8"))
    paths = [e["path"] for e in updated_doc["entries"]]
    assert third_party_path in paths
    assert str(config.skills_dir) not in paths

    # And when live skills.json does not exist, apply_live_hosts=True does not recreate it with skills_dir
    live_skills_json.unlink()
    res2 = adapt_workspace(
        config,
        reg,
        hosts=("antigravity",),
        host_root=home,
        apply_live_hosts=True,
        dry_run=False,
    )
    assert res2["committed"] is True
    assert not live_skills_json.exists()


# ---------------------------------------------------------------------------
# 2. Strict agy 1.6.4 protojson 6-Event Hook Runner
# ---------------------------------------------------------------------------


def test_agy_6_event_strict_protojson_and_legacy_parity(tmp_path: Path) -> None:
    _home, _cfg_dir, config = _setup_workspace(tmp_path)

    class _AdvisorAndChainPlugin:
        name = "hook-adv-pack"
        version = "1.0.0"
        tier = "public"
        pack_protocol = "harness-pack/v1.1"

        @hookimpl
        def register_command_advisor(self) -> list[dict[str, object]]:
            return [
                {
                    "command_id": "quarantine-raw-grep",
                    "command": "grep -rn",
                    "quarantined": True,
                    "replacement": "rg --json",
                    "tags": ["search", "audit"],
                    "description": "Prefer bounded rg search.",
                },
                {
                    "command_id": "adv-audit-cmd",
                    "command": "tqr-maintenance agy audit --strict --json",
                    "category": "audit",
                    "tags": ["audit", "cutover", "migrate"],
                    "description": "Run strict agy integration audit.",
                },
            ]

        @hookimpl
        def register_skill_chains(self) -> list[dict[str, object]]:
            return [
                {
                    "chain_id": "cutover-verification-chain",
                    "skills": ["tqr-maintenance", "verification-before-completion"],
                    "trigger_keywords": ["cutover", "migrate"],
                }
            ]

    reg = PackRegistry(config=config)
    reg.register_plugin(_AdvisorAndChainPlugin())

    # Seed Kaizen experiences index for PostToolUse recovery lookup
    kaizen_index = config.vaults_dir / "kaizen" / "experiences" / "index.json"
    kaizen_index.parent.mkdir(parents=True, exist_ok=True)
    kaizen_index.write_text(
        json.dumps(
            [
                {
                    "id": "EXP-TEST-01",
                    "pattern": "modulenotfounderror",
                    "resolution": "Install editable .pth or activate project virtualenv.",
                }
            ]
        ),
        encoding="utf-8",
    )

    conv = "conv-agy-e2e-01"

    # (1) SessionStart: once per conversationId <= 600 chars, {} on repeat
    s1, blk1 = evaluate_agy_hook_event(
        "SessionStart", {"conversationId": conv, "cwd": str(tmp_path)}, config=config, registry=reg
    )
    assert blk1 is False
    assert set(s1.keys()) == {"injectSteps"}
    msg1 = s1["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert 20 < len(msg1) <= 600

    s2, _ = evaluate_agy_hook_event(
        "SessionStart", {"conversationId": conv, "cwd": str(tmp_path)}, config=config, registry=reg
    )
    assert s2 == {}

    # (2) PreInvocation: gated strictly on invocationNum == 0; Gate-0 block; complex advisory <= 1200c
    p_followup, _ = evaluate_agy_hook_event(
        "PreInvocation",
        {
            "conversationId": conv,
            "invocationNum": 1,
            "lastUserInput": "Migrate and audit the entire cutover pipeline across all modules.",
        },
        config=config,
        registry=reg,
    )
    assert p_followup == {}

    p_simple, _ = evaluate_agy_hook_event(
        "PreInvocation",
        {"conversationId": conv, "invocationNum": 0, "lastUserInput": "hello"},
        config=config,
        registry=reg,
    )
    assert p_simple == {}

    p_complex, blk_c = evaluate_agy_hook_event(
        "PreInvocation",
        {
            "conversationId": conv,
            "invocationNum": 0,
            "lastUserInput": (
                "Please architect, audit, and migrate the cutover plugin pipeline across "
                "core and maintenance modules with full verification."
            ),
        },
        config=config,
        registry=reg,
    )
    assert blk_c is False
    assert set(p_complex.keys()) == {"injectSteps", "terminationBehavior"}
    assert p_complex["terminationBehavior"] == ""
    adv_txt = p_complex["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert len(adv_txt) <= 1200
    assert "cutover-verification-chain" in adv_txt

    secret_prompt = "export token " + "gh" + "p_" + ("A" * 24)
    p_block, blk_p = evaluate_agy_hook_event(
        "PreInvocation",
        {"conversationId": conv, "invocationNum": 0, "lastUserInput": secret_prompt},
        config=config,
        registry=reg,
    )
    assert blk_p is True
    assert p_block["terminationBehavior"] == "terminate"
    assert "errorMessage" in p_block["injectSteps"][0]

    # (3) PreToolUse: camelCase toolCall, read_file >48KB overwrite, flash downshift, NO run_command rewrite, Gate-0 deny exit 0 default / exit 2 --fail-closed
    big_file = tmp_path / "huge_log.txt"
    big_file.write_text("x\n" * 30000, encoding="utf-8")
    ptu_read, _ = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "conversationId": conv,
            "toolCall": {"id": "t1", "name": "read_file", "args": {"Path": str(big_file)}},
        },
        config=config,
        registry=reg,
    )
    assert ptu_read == {"decision": "allow", "overwrite": {"StartLine": 1, "EndLine": 120}}

    for role_name in sorted(FLASH_SUBAGENTS):
        ptu_sub, _ = evaluate_agy_hook_event(
            "PreToolUse",
            {
                "conversationId": conv,
                "toolCall": {
                    "id": f"sub-{role_name}",
                    "name": "invoke_subagent",
                    "args": {"Subagent": role_name, "Model": "inherit"},
                },
            },
            config=config,
            registry=reg,
        )
        assert ptu_sub == {"decision": "allow", "overwrite": {"Model": "flash"}}

    # Clean run_command MUST NOT be rewritten to host venv exec-compact!
    ptu_cmd, _ = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "conversationId": conv,
            "toolCall": {"id": "t2", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
        },
        config=config,
        registry=reg,
    )
    assert ptu_cmd == {}

    # Gate-0 violation on PreToolUse: default CLI exits 0 with decision=deny; --fail-closed exits 2
    bad_cmd_payload = json.dumps(
        {
            "conversationId": conv,
            "toolCall": {
                "id": "t3",
                "name": "run_command",
                "args": {"CommandLine": "python3 -c 'import re\nprint(re.sub(\"a\",\"b\",\"a\"))'"},
            },
        }
    )
    out_open = io.StringIO()
    rc_open = hook_main(
        ["--event", "PreToolUse"],
        stdin=io.StringIO(bad_cmd_payload),
        stdout=out_open,
        config=config,
        registry=reg,
    )
    assert rc_open == 0
    assert json.loads(out_open.getvalue())["decision"] == "deny"

    out_closed = io.StringIO()
    rc_closed = hook_main(
        ["--event", "PreToolUse", "--fail-closed"],
        stdin=io.StringIO(bad_cmd_payload),
        stdout=out_closed,
        config=config,
        registry=reg,
    )
    assert rc_closed == 2
    assert json.loads(out_closed.getvalue())["decision"] == "deny"

    # (4) PostToolUse: polyglot .py syntax & .md 24KB defects -> overwriteResult; clean -> {}
    potu_py, _ = evaluate_agy_hook_event(
        "PostToolUse",
        {
            "conversationId": conv,
            "toolCall": {
                "id": "t4",
                "name": "write_file",
                "args": {"Path": "bad.py", "Content": "def broken(:\n  pass\n"},
            },
        },
        config=config,
        registry=reg,
    )
    assert set(potu_py.keys()) == {"overwriteResult"}
    assert "POLYGLOT_PY_SYNTAX" in potu_py["overwriteResult"]

    potu_md_big, _ = evaluate_agy_hook_event(
        "PostToolUse",
        {
            "conversationId": conv,
            "toolCall": {
                "id": "t5",
                "name": "write_file",
                "args": {"Path": "rules/too-big.md", "Content": "# Big\n" + ("a" * 24500)},
            },
        },
        config=config,
        registry=reg,
    )
    assert set(potu_md_big.keys()) == {"overwriteResult"}
    assert "POLYGLOT_MD_SIZE_CAP" in potu_md_big["overwriteResult"]

    # Clean write records unverified edit for Stop
    potu_clean_write, _ = evaluate_agy_hook_event(
        "PostToolUse",
        {
            "conversationId": conv,
            "toolCall": {
                "id": "t6",
                "name": "write_file",
                "args": {"Path": "src/clean.py", "Content": "x = 1\n"},
            },
        },
        config=config,
        registry=reg,
    )
    assert potu_clean_write == {}

    # (5) PostToolUse run_command error -> single deduplicated recovery card -> PostInvocation one-shot consume + 3-strike breaker
    for strike in range(1, 4):
        potu_err, _ = evaluate_agy_hook_event(
            "PostToolUse",
            {
                "conversationId": conv,
                "toolCall": {
                    "id": f"cmd-{strike}",
                    "name": "run_command",
                    "args": {"CommandLine": "grep -rn foo src/"},
                },
                "error": "ModuleNotFoundError: exit status 1",
            },
            config=config,
            registry=reg,
        )
        assert potu_err == {}

        poi, _ = evaluate_agy_hook_event(
            "PostInvocation",
            {"conversationId": conv, "invocationNum": strike},
            config=config,
            registry=reg,
        )
        assert set(poi.keys()) == {"injectSteps", "terminationBehavior"}
        rec_msg = poi["injectSteps"][0]["systemMessage"]["systemMessage"]
        assert "rg --json" in rec_msg
        assert "Kaizen:" in rec_msg
        if strike >= 3:
            assert "5-Whys breaker" in rec_msg
        # Second PostInvocation immediately after consume must be silent {}!
        poi_idle, _ = evaluate_agy_hook_event(
            "PostInvocation",
            {"conversationId": conv, "invocationNum": strike},
            config=config,
            registry=reg,
        )
        assert poi_idle == {}

    # (6) Stop: continuationActive / terminationReason loop immunity + single-shot unverified-write latch
    stop_cont, _ = evaluate_agy_hook_event(
        "Stop",
        {"conversationId": conv, "continuationActive": True, "terminationReason": "NO_TOOL_CALL"},
        config=config,
        registry=reg,
    )
    assert stop_cont == {}

    stop_err, _ = evaluate_agy_hook_event(
        "Stop",
        {"conversationId": conv, "continuationActive": False, "terminationReason": "ERROR"},
        config=config,
        registry=reg,
    )
    assert stop_err == {}

    stop_first, blk_s1 = evaluate_agy_hook_event(
        "Stop",
        {"conversationId": conv, "continuationActive": False, "terminationReason": "NO_TOOL_CALL"},
        config=config,
        registry=reg,
    )
    assert blk_s1 is True
    assert stop_first["decision"] == "continue"
    assert "clean.py" in stop_first["reason"]

    # Single-shot latch: second Stop without new edits allows clean exit {}
    stop_second, _ = evaluate_agy_hook_event(
        "Stop",
        {"conversationId": conv, "continuationActive": False, "terminationReason": "NO_TOOL_CALL"},
        config=config,
        registry=reg,
    )
    assert stop_second == {}


# ---------------------------------------------------------------------------
# 3. First-Class `tqr install` & `tqr update` CLI + Automatic Rollback
# ---------------------------------------------------------------------------


def test_first_class_install_and_update_with_state_preservation_and_auto_rollback(
    tmp_path: Path,
) -> None:
    assert "install" in CORE_COMMANDS
    assert "update" in CORE_COMMANDS

    home, cfg_dir, config = _setup_workspace(tmp_path)
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Create a real pack & suspended pack to verify packs.lock refresh + state preservation.
    pub_pack = config.packs_dir / "public" / "alpha-kit"
    (pub_pack / "skills" / "alpha-kit").mkdir(parents=True)
    (pub_pack / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "alpha-kit"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )
    (pub_pack / "skills" / "alpha-kit" / "SKILL.md").write_text(
        "---\nname: alpha-kit\ndescription: Alpha test skill.\n---\n# Alpha\n",
        encoding="utf-8",
    )

    susp_pack = config.packs_dir / "public" / "beta-suspended"
    susp_pack.mkdir(parents=True)
    (susp_pack / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1.1"\nname = "beta-suspended"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )

    # Seed legacy [os_server] section in config.toml + stale packs.lock with suspended state + immutable install-receipt.json
    (cfg_dir / "config.toml").write_text(
        (cfg_dir / "config.toml").read_text(encoding="utf-8").replace("[server]", "[os_server]"),
        encoding="utf-8",
    )
    (cfg_dir / "packs.lock").write_text(
        textwrap.dedent(
            f"""\
            lock_version = 1
            schema_version = "1.0"
            slug = "tqr"
            pack_protocol = "harness-pack/v1"

            [[packs]]
            name = "beta-suspended"
            version = "1.0.0"
            path = "{susp_pack}"
            manifest_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
            state = "suspended"
            """
        ),
        encoding="utf-8",
    )
    receipt_path = config.state_dir / "install-receipt.json"
    receipt_orig = json.dumps({"immutable_install_marker": "v1"}, indent=2) + "\n"
    receipt_path.write_text(receipt_orig, encoding="utf-8")

    # 1. `tqr install --dry-run --json` delegates cleanly to installer wizard without mutations
    inst_buf = io.StringIO()
    rc_inst = cli_main(
        ["--config-dir", str(cfg_dir), "install", "--dry-run", "--json"],
        stdout=inst_buf,
    )
    assert rc_inst == 0
    inst_doc = json.loads(inst_buf.getvalue())
    assert inst_doc["dry_run"] is True

    # 2. `tqr update` defaults to dry-run (zero mutations) & `--check` works cleanly
    upd_dry_buf = io.StringIO()
    rc_dry = cli_main(["--config-dir", str(cfg_dir), "update", "--json"], stdout=upd_dry_buf)
    assert rc_dry == 0
    dry_doc = json.loads(upd_dry_buf.getvalue())
    assert dry_doc["dry_run"] is True
    assert dry_doc["mutated"] is False
    assert dry_doc["schema_migrated"] is True
    assert "migrate_config_schema" in dry_doc["planned_actions"]
    assert "[os_server]" in (cfg_dir / "config.toml").read_text(encoding="utf-8")

    chk_buf = io.StringIO()
    assert cli_main(["--config-dir", str(cfg_dir), "update", "--check", "--json"], stdout=chk_buf) == 0
    assert json.loads(chk_buf.getvalue())["check_only"] is True

    # 3. Apply update via run_update with mock passing agy binary -> commits gen, preserves suspended state, leaves install-receipt.json immutable!
    mock_agy_ok = _write_mock_agy(tmp_path / "agy_ok", fail_validate=False)
    res_ok = run_update(
        config_dir=cfg_dir,
        dry_run=False,
        bin_dir=bin_dir,
        agy_binary=str(mock_agy_ok),
        validate_agy=True,
    )
    assert res_ok.ok is True
    assert res_ok.mutated is True
    assert res_ok.rolled_back is False
    assert res_ok.generation is not None
    assert res_ok.merkle_root is not None
    assert res_ok.agy_validation["ok"] is True
    assert res_ok.packs_states_preserved["beta-suspended"] == "suspended"
    assert res_ok.packs_states_preserved["alpha-kit"] == "active"

    # Config migrated cleanly, install-receipt.json untouched, shims written executable
    migrated_cfg = tomllib.loads((cfg_dir / "config.toml").read_text(encoding="utf-8"))
    assert "server" in migrated_cfg and "os_server" not in migrated_cfg
    assert receipt_path.read_text(encoding="utf-8") == receipt_orig
    assert (bin_dir / "tqr").is_file() and bool((bin_dir / "tqr").stat().st_mode & stat.S_IXUSR)
    assert (bin_dir / "tqr-maintenance").is_file()
    assert (bin_dir / "tqr-agy").is_file()

    # Verify packs.lock refreshed exact SHA-256 and kept beta-suspended suspended
    lock_doc = tomllib.loads((cfg_dir / "packs.lock").read_text(encoding="utf-8"))
    lock_by_name = {e["name"]: e for e in lock_doc["packs"]}
    assert lock_by_name["beta-suspended"]["state"] == "suspended"
    assert lock_by_name["alpha-kit"]["manifest_sha256"] == hashlib.sha256(
        (pub_pack / "pack.toml").read_bytes()
    ).hexdigest()

    good_gen = get_current_generation(config.state_dir)
    assert good_gen == res_ok.generation

    # 4. Failing post-update validation triggers automatic rollback_generation()!
    mock_agy_fail = _write_mock_agy(tmp_path / "agy_fail", fail_validate=True)
    res_rb = run_update(
        config_dir=cfg_dir,
        dry_run=False,
        bin_dir=bin_dir,
        agy_binary=str(mock_agy_fail),
        validate_agy=True,
    )
    assert res_rb.ok is False
    assert res_rb.rolled_back is True
    assert get_current_generation(config.state_dir) == good_gen


def test_bare_stdlib_python_dash_s_importability_for_v211_modules() -> None:
    core_src = Path(__file__).resolve().parents[1] / "src"
    probe = (
        f"import sys; sys.path.insert(0, {str(core_src)!r}); "
        "import tqr.installer.planner, tqr.installer.updater, "
        "tqr.hooks.middleware, tqr.hooks.runner, tqr.cli.commands_core, tqr.cli.main; "
        "assert 'install' in tqr.cli.main.CORE_COMMANDS; "
        "assert 'update' in tqr.cli.main.CORE_COMMANDS; "
        "assert len(tqr.hooks.runner.AGY_LIFECYCLE_EVENTS) == 6"
    )
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-S", "-c", probe],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        shell=False,
        check=False,
    )
    assert proc.returncode == 0, f"python -S failed: {proc.stderr}"


def test_mode_directives_posture_guards_and_scope_enforcement(tmp_path: Path) -> None:
    _home_dir, cfg_dir, config = _setup_workspace(tmp_path)
    del _home_dir, cfg_dir
    registry = PackRegistry(config=config)

    # 1. @plan directive injects Mode Brief with FSM + Proactive Gap Audit
    res_plan, blocked_plan = evaluate_agy_hook_event(
        "PreInvocation",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "mode-conv-1",
            "invocationNum": 0,
            "lastUserInput": "@plan Design distributed queue",
        },
        config=config,
        registry=registry,
    )
    assert blocked_plan is False
    msg_plan = res_plan["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "mode=plan" in msg_plan
    assert "STATE_REASONING" in msg_plan
    assert "nice-to-have" in msg_plan.lower()

    # In plan mode (read_only_workspace), workspace edits are denied, brain artifacts allowed
    deny_ws, is_blk = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "mode-conv-1",
            "toolCall": {"name": "edit_file", "args": {"Path": "/workspace/src/app.py"}},
        },
        config=config,
        registry=registry,
    )
    assert is_blk is True
    assert deny_ws["decision"] == "deny"

    allow_brain, is_blk_brain = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "mode-conv-1",
            "artifactDirectoryPath": str(tmp_path / "brain"),
            "toolCall": {
                "name": "write_file",
                "args": {"Path": str(tmp_path / "brain" / "plan.md")},
            },
        },
        config=config,
        registry=registry,
    )
    assert is_blk_brain is False
    assert allow_brain.get("decision") != "deny"

    # 2. Switch mid-session to @implement -> unlocks workspace edits
    res_impl, blocked_impl = evaluate_agy_hook_event(
        "PreInvocation",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "mode-conv-1",
            "invocationNum": 0,
            "lastUserInput": "@implement Apply planned changes",
        },
        config=config,
        registry=registry,
    )
    assert blocked_impl is False
    assert "mode=implement" in res_impl["injectSteps"][0]["systemMessage"]["systemMessage"]

    allow_ws, is_blk_ws = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "mode-conv-1",
            "toolCall": {"name": "edit_file", "args": {"Path": "/workspace/src/app.py"}},
        },
        config=config,
        registry=registry,
    )
    assert is_blk_ws is False
    assert allow_ws.get("decision") != "deny"

    # 3. @research denies mutating commands and workspace writes
    evaluate_agy_hook_event(
        "PreInvocation",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "mode-conv-2",
            "invocationNum": 0,
            "lastUserInput": "@research Inspect repository structure",
        },
        config=config,
        registry=registry,
    )
    deny_cmd, is_blk_cmd = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "mode-conv-2",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "git commit -m test"}},
        },
        config=config,
        registry=registry,
    )
    assert is_blk_cmd is True
    assert deny_cmd["decision"] == "deny"

    # 4. Precompiled Task Brief suppresses duplicate systemMessage and persists scope
    scope_file = tmp_path / "env_scope.json"
    scope_file.write_text(
        json.dumps(
            {
                "mode": "plan",
                "posture": "read_only_workspace",
                "strict_tools": True,
                "allowed_core_tools": ["packs_list"],
                "allowed_mcp_tools": ["alpha_tool"],
            }
        ),
        encoding="utf-8",
    )
    prev_scope = os.environ.get("TQR_SESSION_SCOPE")
    os.environ["TQR_SESSION_SCOPE"] = str(scope_file)
    try:
        res_pre, blk_pre = evaluate_agy_hook_event(
            "PreInvocation",
            {
                "hookEventName": "PreInvocation",
                "conversationId": "mode-conv-3",
                "invocationNum": 0,
                "lastUserInput": "[TQR Task Brief | mode=plan | posture=read_only_workspace]\nBuild plan",
            },
            config=config,
            registry=registry,
        )
    finally:
        if prev_scope is None:
            os.environ.pop("TQR_SESSION_SCOPE", None)
        else:
            os.environ["TQR_SESSION_SCOPE"] = prev_scope
    assert blk_pre is False
    assert res_pre == {}

    deny_mcp, blk_mcp = evaluate_agy_hook_event(
        "PreToolUse",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "mode-conv-3",
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {"ServerName": "tqr_tqr-mcp", "ToolName": "disallowed_tool"},
            },
        },
        config=config,
        registry=registry,
    )
    assert blk_mcp is True
    assert deny_mcp["decision"] == "deny"
