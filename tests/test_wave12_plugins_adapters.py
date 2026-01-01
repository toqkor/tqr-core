"""Wave-12 tests for PackRegistry runtime plugins/states, dynamic workforce pods, native agy & Kilo adapters, and manifest-driven wizard."""

from __future__ import annotations

import hashlib
import json
import stat
import textwrap
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from tqr.config import DEFAULT_LOOPBACK_HOST, TqrConfig, load_config
from tqr.config import DEFAULT_MAX_HOOK_CHARS as MAX_HOOK_CHARS
from tqr.installer.planner import (
    adapt_workspace,
    build_install_plan,
    merge_agy_entries_json,
    render_agy_plugin_hooks_json,
    render_config_schema_json,
    render_kilocodemodes_json,
)
from tqr.installer.preflight import PlatformInfo
from tqr.installer.presets import InstallerSelection, default_paths_for_slug
from tqr.installer.wizard import (
    discover_ecosystem_fleet,
    migrate_config_schema,
    run_installer,
)
from tqr.sdk import AgentPersonaSpec, PackRegistry, hookimpl
from tqr.server.app import CORE_API_ROUTES, _discover_umbrella_repos, create_app
from tqr.server.workbench_ui import collect_workbench_views, render_workbench_html


def _linux_platform() -> PlatformInfo:
    return PlatformInfo(
        os_name="linux",
        arch="x86_64",
        python_version=(3, 12, 0),
        has_git=True,
        has_cargo=False,
        kernel_mode="python-fallback",
        secrets_backend="env_file_0600",
        case_insensitive_fs=False,
        systemd_available=True,
        raw_system="Linux",
    )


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
            enabled = ["antigravity", "kilo", "cursor"]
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


def _write_sidecar_plugin(
    root_dir: Path,
    name: str,
    *,
    version: str = "1.0.0",
    tool_name: str | None = None,
) -> Path:
    plugin_dir = root_dir / name
    safe = name.replace("-", "_")
    mod_dir = plugin_dir / "src" / f"tqr_ext_{safe}"
    mod_dir.mkdir(parents=True, exist_ok=True)
    (mod_dir / "__init__.py").write_text("", encoding="utf-8")
    tname = tool_name or f"{safe}_ping"
    (mod_dir / "plugin.py").write_text(
        textwrap.dedent(
            f"""\
            from tqr.sdk import hookimpl

            class SidecarPlugin:
                @hookimpl
                def register_mcp_tools(self):
                    return [{{
                        "name": "{tname}",
                        "description": "Sidecar plugin tool",
                        "handler": lambda args: {{"plugin": "{name}", "ok": True}},
                    }}]
            """
        ),
        encoding="utf-8",
    )
    manifest = plugin_dir / "pack.toml"
    manifest.write_text(
        textwrap.dedent(
            f"""\
            pack_protocol = "harness-pack/v1.1"
            name = "{name}"
            version = "{version}"
            tier = "public"
            entry_module = "tqr_ext_{safe}.plugin:SidecarPlugin"
            private_quarantined = false
            allow_public_release = false
            max_hook_chars = 8000
            """
        ),
        encoding="utf-8",
    )
    return manifest


def test_registry_discovers_plugins_dir_maintenance_and_enforces_lifecycle_states(
    tmp_path: Path,
) -> None:
    _home, cfg_dir, config = _setup_workspace(tmp_path)

    # 1. Create a <slug>-maintenance pack at umbrella_src_dir/tqr-maintenance/pack.toml.
    maint_dir = config.umbrella_src_dir / "tqr-maintenance"
    maint_dir.mkdir(parents=True)
    (maint_dir / "pack.toml").write_text(
        textwrap.dedent(
            """\
            pack_protocol = "harness-pack/v1.1"
            name = "tqr-maintenance"
            version = "2.1.0"
            tier = "public"
            private_quarantined = false
            allow_public_release = true
            """
        ),
        encoding="utf-8",
    )

    # 2. Create three external runtime plugins under config.plugins_dir.
    active_mf = _write_sidecar_plugin(config.plugins_dir, "ext-active")
    susp_mf = _write_sidecar_plugin(config.plugins_dir, "ext-suspended")
    ign_mf = _write_sidecar_plugin(config.plugins_dir, "ext-ignored")

    def _sha(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    (cfg_dir / "packs.lock").write_text(
        textwrap.dedent(
            f"""\
            lock_version = 1
            schema_version = "1.0"
            slug = "tqr"
            pack_protocol = "harness-pack/v1"

            [[packs]]
            name = "ext-active"
            version = "1.0.0"
            state = "active"
            manifest_sha256 = "{_sha(active_mf)}"

            [[packs]]
            name = "ext-suspended"
            version = "1.0.0"
            state = "suspended"
            manifest_sha256 = "{_sha(susp_mf)}"

            [[packs]]
            name = "ext-ignored"
            version = "1.0.0"
            state = "ignored"
            manifest_sha256 = "{_sha(ign_mf)}"
            """
        ),
        encoding="utf-8",
    )

    # Default discovery skips suspended & ignored cleanly with 0 load errors.
    reg_active = PackRegistry.discover(config, include_disabled=False)
    assert reg_active.load_errors == []
    active_names = [p.name for p in reg_active.list_packs()]
    assert "tqr-maintenance" in active_names
    assert "ext-active" in active_names
    assert "ext-suspended" not in active_names
    assert "ext-ignored" not in active_names

    states = reg_active.list_pack_states()
    assert states["tqr-maintenance"] == "active"
    assert states["ext-active"] == "active"
    assert states["ext-suspended"] == "suspended"
    assert states["ext-ignored"] == "ignored"
    ext_active = reg_active.get_pack("ext-active")
    assert ext_active is not None
    assert ext_active.source == "plugin"

    # include_disabled=True includes all discovered packs/plugins with their exact states.
    reg_all = PackRegistry.discover(config, include_disabled=True)
    assert reg_all.load_errors == []
    all_names = {p.name for p in reg_all.list_packs()}
    assert {"tqr-maintenance", "ext-active", "ext-suspended", "ext-ignored"}.issubset(all_names)
    assert reg_all.list_pack_states()["ext-suspended"] == "suspended"
    assert reg_all.list_pack_states()["ext-ignored"] == "ignored"
    # Suspended/ignored plugins are NOT registered in pluggy pm even when include_disabled=True.
    tool_batches = reg_all.pm.hook.register_mcp_tools()
    tool_names = {t["name"] for batch in tool_batches for t in (batch or [])}
    assert "ext_active_ping" in tool_names
    assert "ext_suspended_ping" not in tool_names
    assert "ext_ignored_ping" not in tool_names


def test_dynamic_workforce_pods_maintenance_summary_and_workbench_view(tmp_path: Path) -> None:
    _home, _cfg_dir, config = _setup_workspace(tmp_path)
    (config.core_dir).mkdir(parents=True, exist_ok=True)
    (config.genesis_dir).mkdir(parents=True, exist_ok=True)
    (config.maintenance_dir).mkdir(parents=True, exist_ok=True)

    discovered = _discover_umbrella_repos(config)
    assert "tqr-maintenance" in {r["name"] for r in discovered}
    assert "/api/v1/os/maintenance/summary" in CORE_API_ROUTES

    reg = PackRegistry(config=config)

    class WorkforceAndMaintPlugin:
        name = "tqr-maintenance"
        version = "2.1.0"
        tier = "public"
        pack_protocol = "harness-pack/v1.1"

        @hookimpl
        def register_agents(self) -> list[dict[str, Any]]:
            return [
                {
                    "agent_id": "maint-auditor",
                    "role": "Maintenance Auditor",
                    "pack": "tqr-maintenance",
                    "read_only": True,
                },
                {
                    "agent_id": "maint-healer",
                    "role": "Maintenance Healer",
                    "pack": "tqr-maintenance",
                    "read_only": False,
                },
            ]

        @hookimpl
        def register_workbench_views(self) -> list[dict[str, Any]]:
            return [
                {
                    "id": "tqr-maintenance",
                    "label": "Maintenance",
                    "route": "#tqr-maintenance",
                    "endpoint": "/api/v1/packs/tqr-maintenance/status",
                    "pack": "tqr-maintenance",
                    "description": "Ecosystem drift, SemVer radar, and plugin control plane.",
                }
            ]

    reg.register_plugin(WorkforceAndMaintPlugin())
    app = create_app(config=config, registry=reg)
    client = TestClient(app)

    # OpenAPI strictly matches CORE_API_ROUTES (no extra router registered here).
    assert set(client.get("/openapi.json").json()["paths"].keys()) == CORE_API_ROUTES

    wf = client.get("/api/v1/os/workforce/summary")
    assert wf.status_code == 200
    wf_data = wf.json()
    assert wf_data["total_agents"] == 2
    assert wf_data["pods_count"] == 1
    pod = wf_data["pods"][0]
    assert pod["pack"] == "tqr-maintenance"
    assert pod["tier"] == "public"
    assert pod["agent_count"] == 2
    assert pod["read_only_count"] == 1

    ms = client.get("/api/v1/os/maintenance/summary")
    assert ms.status_code == 200
    ms_data = ms.json()
    assert ms_data["maintenance_pack_loaded"] is True
    assert ms_data["maintenance_pack_version"] == "2.1.0"
    assert ms_data["workbench_route"] == "#tqr-maintenance"
    assert ms_data["umbrella_repos_total"] >= 3

    views = collect_workbench_views(config, reg)
    assert any(v.id == "tqr-maintenance" and v.route == "#tqr-maintenance" for v in views)
    html_text = render_workbench_html(config, reg)
    assert "#tqr-maintenance" in html_text
    assert "/api/v1/os/maintenance/summary" in html_text


def test_native_agy_plugin_bundle_and_full_kilo_adapter(tmp_path: Path) -> None:
    home, _cfg_dir, config = _setup_workspace(tmp_path)

    # Create a public pack with skills, rules, workflows, and agent personas.
    pack_dir = config.packs_dir / "public" / "demo-kit"
    (pack_dir / "skills" / "demo-skill").mkdir(parents=True)
    (pack_dir / "rules").mkdir(parents=True)
    (pack_dir / "workflows").mkdir(parents=True)
    (pack_dir / "pack.toml").write_text(
        textwrap.dedent(
            """\
            pack_protocol = "harness-pack/v1.1"
            name = "demo-kit"
            version = "1.0.0"
            tier = "public"
            entry_module = "demo_plugin:DemoPlugin"
            """
        ),
        encoding="utf-8",
    )
    (pack_dir / "demo_plugin.py").write_text(
        textwrap.dedent(
            """\
            from tqr.sdk import hookimpl

            class DemoPlugin:
                @hookimpl
                def register_agents(self):
                    return [
                        {
                            "agent_id": "demo-reviewer",
                            "role": "Demo Reviewer",
                            "pack": "demo-kit",
                            "read_only": True,
                            "skills": ["demo-skill"],
                            "description": "Audits diffs strictly read-only.",
                        },
                        {
                            "agent_id": "demo-builder",
                            "role": "Demo Builder",
                            "pack": "demo-kit",
                            "read_only": False,
                            "description": "Implements verified patches.",
                        },
                    ]
            """
        ),
        encoding="utf-8",
    )
    (pack_dir / "skills" / "demo-skill" / "SKILL.md").write_text(
        "---\nname: demo-skill\n---\n# Demo Skill\n", encoding="utf-8"
    )
    (pack_dir / "rules" / "demo-rule.md").write_text(
        "---\ntrigger: model_decision\n---\n# Demo Rule\n", encoding="utf-8"
    )
    (pack_dir / "workflows" / "demo-flow.yaml").write_text(
        "id: demo-flow\nstages:\n  - check\n", encoding="utf-8"
    )

    # Seed live home .gemini/config/plugins.json to ensure apply_live_hosts=False NEVER touches it.
    live_plugins_json = home / ".gemini" / "config" / "plugins.json"
    live_plugins_json.parent.mkdir(parents=True, exist_ok=True)
    orig_live_plugins = json.dumps(
        {
            "inherits": [{"path": "/shared/base/plugins.json"}],
            "entries": [{"path": "/existing/custom/plugins"}],
        },
        indent=2,
    )
    live_plugins_json.write_text(orig_live_plugins, encoding="utf-8")

    # Also test merge_agy_entries_json preserves inherits & entries without duplicating.
    merged_once = merge_agy_entries_json(orig_live_plugins, "/new/plugin/root")
    merged_twice = merge_agy_entries_json(merged_once, "/new/plugin/root")
    parsed_merged = json.loads(merged_twice)
    assert parsed_merged["inherits"] == [{"path": "/shared/base/plugins.json"}]
    assert [e["path"] for e in parsed_merged["entries"]] == [
        "/existing/custom/plugins",
        "/new/plugin/root",
    ]

    reg = PackRegistry.discover(config)
    ws_root = tmp_path / "sample_workspace"
    ws_root.mkdir()
    res = adapt_workspace(
        config,
        reg,
        hosts=("antigravity", "kilo"),
        apply_live_hosts=False,
        workspace_root=ws_root,
        dry_run=False,
    )
    assert res["committed"] is True
    # Live ~/.gemini MUST remain untouched when apply_live_hosts=False!
    assert live_plugins_json.read_text(encoding="utf-8") == orig_live_plugins

    # Verify BOTH staged agy-plugin/<slug>/ AND host-adapters/.gemini/config/plugins/<slug>/
    staged_agy = config.data_dir / "host-adapters" / "agy-plugin" / "tqr"
    primary_agy = config.data_dir / "host-adapters" / ".gemini" / "config" / "plugins" / "tqr"
    for pdir in (staged_agy, primary_agy):
        assert (pdir / "plugin.json").is_file()
        pjson = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
        assert pjson == {
            "description": "TQR Modular AI Harness & Governance OS",
            "license": "MIT",
            "logo": "assets/logo.svg",
            "name": "tqr",
            "version": "2.4.0",
        }
        assert (pdir / "assets" / "logo.svg").is_file()
        assert len((pdir / "assets" / "logo.svg").read_bytes()) < 2048
        # hooks.json MUST live directly at plugin root, NOT under hooks/!
        assert (pdir / "hooks.json").is_file()
        assert not (pdir / "hooks" / "hooks.json").exists()
        hooks_text = (pdir / "hooks.json").read_text(encoding="utf-8")
        assert len(hooks_text) <= MAX_HOOK_CHARS
        assert "tqr-harness" in json.loads(hooks_text)
        assert (pdir / "mcp_config.json").is_file()
        # Individual normalized rules (00-tqr-core-router.md + pack rules), NO legacy AGENTS.md
        assert not (pdir / "rules" / "AGENTS.md").exists()
        core_router = pdir / "rules" / "00-tqr-core-router.md"
        assert core_router.is_file()
        assert len(core_router.read_bytes()) < 2400
        assert "trigger: always_on" in core_router.read_text(encoding="utf-8")
        demo_rule = pdir / "rules" / "demo-rule.md"
        assert demo_rule.is_file()
        assert "trigger: model_decision" in demo_rule.read_text(encoding="utf-8")
        assert (pdir / "skills" / "demo-skill" / "SKILL.md").is_file()
        assert (pdir / "agents" / "demo-reviewer.md").is_file()
        assert (pdir / "agents" / "demo-builder.md").is_file()

    # Verify workspace .agents/{plugins,skills}.json span-merged cleanly.
    assert (ws_root / ".agents" / "plugins.json").is_file()
    assert (ws_root / ".agents" / "skills.json").is_file()

    # Verify full Kilo AI adapter artifacts.
    host_root = config.data_dir / "host-adapters"
    assert (host_root / ".kilocode" / "mcp.json").is_file()
    assert (host_root / ".kilocode" / "hooks.json").is_file()
    assert len((host_root / ".kilocode" / "hooks.json").read_text(encoding="utf-8")) <= MAX_HOOK_CHARS
    assert (host_root / ".kilocode" / "rules" / "demo-rule.md").is_file()
    assert (host_root / ".kilocode" / "skills" / "demo-skill" / "SKILL.md").is_file()
    assert (host_root / ".kilocode" / "workflows" / "demo-flow.yaml").is_file()
    modes_doc = json.loads((host_root / ".kilocodemodes").read_text(encoding="utf-8"))
    modes_by_slug = {m["slug"]: m for m in modes_doc["customModes"]}
    assert "demo-reviewer" in modes_by_slug
    assert modes_by_slug["demo-reviewer"]["groups"] == ["read"]
    assert "demo-builder" in modes_by_slug
    assert "edit" in modes_by_slug["demo-builder"]["groups"]

    # Direct helpers sanity.
    assert len(render_agy_plugin_hooks_json("tqr", hook_command="tqr-hook")) <= MAX_HOOK_CHARS
    custom_modes = json.loads(
        render_kilocodemodes_json(
            [AgentPersonaSpec(agent_id="qa-gate", role="QA Gate", pack="core", read_only=True)],
            existing_raw='{"customModes": [{"slug": "user-custom", "name": "User Custom"}]}',
        )
    )
    assert {m["slug"] for m in custom_modes["customModes"]} == {"user-custom", "qa-gate"}


def test_wizard_fleet_discovery_config_migration_and_maintenance_shim(tmp_path: Path) -> None:
    # 1. Dynamic fleet discovery from WORKSPACE.toml + packs-*-fleet.factory.yaml
    umb = tmp_path / "umbrella"
    (umb / "tqr-packs").mkdir(parents=True)
    (umb / "WORKSPACE.toml").write_text(
        textwrap.dedent(
            """\
            schema_version = "1.0"
            [repositories]
            core = { path = "tqr-core" }
            genesis = { path = "tqr-genesis" }
            maintenance = { path = "tqr-maintenance" }
            """
        ),
        encoding="utf-8",
    )
    (umb / "tqr-packs" / "packs-public-fleet.factory.yaml").write_text(
        textwrap.dedent(
            """\
            apiVersion: ofs/v1
            kind: SoftwareFactory
            metadata:
              name: packs-public-fleet
              repos:
                - coding
                - quality
                - battery-sdd
            """
        ),
        encoding="utf-8",
    )
    fleet = discover_ecosystem_fleet(umb, slug="tqr")
    assert fleet["workspace_present"] is True
    assert set(fleet["core_engines"]) == {"tqr-core", "tqr-genesis", "tqr-maintenance"}
    assert fleet["batteries"] == ["battery-sdd"]
    assert fleet["public_packs"] == ["coding", "quality"]
    assert fleet["total_repos"] == 6

    # 2. Forward-compatible migrate_config_schema() does not mutate input.
    legacy_raw: dict[str, Any] = {
        "framework": {"slug": "nova", "accepted_protocols": ["harness-pack/v1"]},
        "profile": {"active": "default", "preserve_legacy_ai": False},
        "paths": {"data_dir": "/tmp/nova-data", "umbrella_src_dir": "/tmp/nova-src"},
        "os_server": {"bind_host": DEFAULT_LOOPBACK_HOST, "port": 8010},
        "host_adapters": {"enabled": ["antigravity"], "max_hook_chars": 99999},
    }
    migrated = migrate_config_schema(legacy_raw)
    assert "os_server" in legacy_raw  # input untouched
    assert "os_server" not in migrated
    assert migrated["server"]["port"] == 8010
    assert migrated["profile"]["preserve_legacy_ai"] is True
    assert migrated["host_adapters"]["max_hook_chars"] == 8000
    assert "harness-pack/v1.1" in migrated["framework"]["accepted_protocols"]
    assert migrated["paths"]["plugins_dir"] == "/tmp/nova-data/plugins"
    assert migrated["paths"]["core_dir"] == "/tmp/nova-src/nova-core"

    # 3. build_install_plan and run_installer emit executable <slug>-maintenance shim + agy/kilo assets.
    home = tmp_path / "inst_home"
    home.mkdir()
    sel = InstallerSelection(
        slug="nova",
        display_name="Nova",
        host_adapters=("antigravity", "kilo"),
        paths=default_paths_for_slug("nova", home=home),
    )
    plan = build_install_plan(sel, _linux_platform(), bin_dir=home / ".local/bin")
    targets = {str(a.target) for a in plan.actions}
    assert str(home / ".local/bin/nova-maintenance") in targets
    assert str(home / ".local/share/nova/host-adapters/agy-plugin/nova/hooks.json") in targets
    assert str(home / ".local/share/nova/host-adapters/.kilocodemodes") in targets

    out_lines: list[str] = []
    rc = run_installer(
        [
            "--non-interactive",
            "--slug",
            "nova",
            "--hosts",
            "antigravity,kilo",
            "--no-modify-path",
            "--json",
        ],
        home_override=home,
        platform_override=_linux_platform(),
        output_fn=out_lines.append,
    )
    assert rc == 0
    maint_shim = home / ".local/bin/nova-maintenance"
    assert maint_shim.is_file()
    assert bool(maint_shim.stat().st_mode & stat.S_IXUSR)
    assert "tqr_maintenance.cli" in maint_shim.read_text(encoding="utf-8")


def test_plugins_dir_skips_projected_packs_symlinks_and_follows_data_dir(tmp_path: Path) -> None:
    _home, _cfg_dir, config = _setup_workspace(tmp_path)
    alpha_root = config.packs_dir / "public" / "alpha-pack"
    beta_root = config.packs_dir / "public" / "beta-pack"
    _write_sidecar_plugin(alpha_root.parent, "alpha-pack")
    _write_sidecar_plugin(beta_root.parent, "beta-pack")
    _write_sidecar_plugin(config.plugins_dir, "ext-real")

    # Projected symlink under plugins_dir pointing back into packs_dir must NOT bypass
    # an explicit single-pack packs_search_paths restriction.
    (config.plugins_dir / "beta-pack").symlink_to(beta_root)

    config.packs_search_paths = [alpha_root]
    reg = PackRegistry.discover(config, verify_lock=False)
    assert reg.load_errors == []
    discovered_names = {p.name for p in reg.list_packs()}
    assert "alpha-pack" in discovered_names
    assert "ext-real" in discovered_names
    assert "beta-pack" not in discovered_names

    # Reassigning config.data_dir relocates derived XDG data subdirs automatically.
    alt_data = tmp_path / "alt-data"
    config.data_dir = alt_data
    assert config.plugins_dir == alt_data / "plugins"
    assert config.vaults_dir == alt_data / "vaults"
