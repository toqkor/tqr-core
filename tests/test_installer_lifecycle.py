"""Comprehensive unit and integration tests for tqr.installer and tqr.lifecycle.

Uses exclusively tmp_path fixtures (zero mutation to live home or system directories)
and maintains strict zero-contamination (zero Cyrillic, zero plaintext private identifiers).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tqr.installer import (
    BATTERY_PRESETS,
    DEFAULT_LOOPBACK_HOST,
    MAX_HOOK_CHARS,
    PUBLIC_SAFE_BATTERIES,
    SUPPORTED_HOST_ADAPTERS,
    PlatformInfo,
    adapt_hosts,
    default_paths_for_slug,
    detect_platform,
    enforce_hook_limit,
    merge_mcp_json,
    merge_shell_rc,
    preflight_check,
    remove_shell_rc_block,
    render_host_hooks_json,
    resolve_preset,
    run_installer,
    validate_batteries,
    write_preset_toml,
)
from tqr.installer.presets import InstallerSelection
from tqr.lifecycle import (
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
    compute_merkle_root,
    create_backup_snapshot,
    get_current_generation,
    list_backups,
    list_generations,
    load_private_fleet_digests,
    rebrand,
    relocate_paths,
    rollback_generation,
    run_publish_audit,
    switch_profile,
    verify_generation_merkle,
    verify_wal_chain,
)


def _snapshot_tree(root: Path) -> dict[str, tuple[str, str | None]]:
    """Capture deterministic snapshot of every path under root (kind, sha256_or_target)."""
    snap: dict[str, tuple[str, str | None]] = {}
    if not root.exists():
        return snap
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            snap[rel] = ("symlink", os.readlink(path))
        elif path.is_dir():
            snap[rel] = ("dir", None)
        elif path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            snap[rel] = ("file", digest)
    return snap


def _make_linux_platform(*, has_cargo: bool = False) -> PlatformInfo:
    return PlatformInfo(
        os_name="linux",
        arch="x86_64",
        python_version=(3, 12, 0),
        has_git=True,
        has_cargo=has_cargo,
        kernel_mode="rust" if has_cargo else "python-fallback",
        secrets_backend="env_file_0600",
        case_insensitive_fs=False,
        systemd_available=False,
        raw_system="Linux",
    )


def _make_wsl2_platform() -> PlatformInfo:
    return PlatformInfo(
        os_name="wsl2",
        arch="x86_64",
        python_version=(3, 12, 0),
        has_git=True,
        has_cargo=False,
        kernel_mode="python-fallback",
        secrets_backend="env_file_0600",
        case_insensitive_fs=False,
        systemd_available=False,
        raw_system="Linux",
    )


def _make_macos_platform(*, has_keychain: bool = True) -> PlatformInfo:
    return PlatformInfo(
        os_name="macos",
        arch="aarch64",
        python_version=(3, 12, 0),
        has_git=True,
        has_cargo=True,
        kernel_mode="rust",
        secrets_backend="macos_keychain" if has_keychain else "env_file_0600",
        case_insensitive_fs=True,
        systemd_available=False,
        raw_system="Darwin",
    )


# ---------------------------------------------------------------------------
# 1. Starter Batteries & Presets (AC-11)
# ---------------------------------------------------------------------------


def test_public_safe_batteries_and_presets_contract() -> None:
    assert len(PUBLIC_SAFE_BATTERIES) == 12
    assert set(BATTERY_PRESETS.keys()) == {"minimal", "recommended", "full-generic"}
    assert set(BATTERY_PRESETS["minimal"]).issubset(set(PUBLIC_SAFE_BATTERIES))
    assert set(BATTERY_PRESETS["recommended"]).issubset(set(PUBLIC_SAFE_BATTERIES))
    assert BATTERY_PRESETS["full-generic"] == PUBLIC_SAFE_BATTERIES
    assert set(resolve_preset("minimal")) == {"battery-sdd", "battery-gate0-security"}

    with pytest.raises(ValueError, match="PUBLIC_SAFE_BATTERIES"):
        validate_batteries(["battery-sdd", "private-secret-pack"])


# ---------------------------------------------------------------------------
# 2. Cross-Platform Detection & Pre-Flight Guards (AC-7, AC-8, AC-9)
# ---------------------------------------------------------------------------


def test_detect_platform_linux_wsl2_macos_and_python_fallback(tmp_path: Path) -> None:
    proc_wsl = tmp_path / "proc_version_wsl"
    proc_wsl.write_text("Linux version 5.15.146.1-microsoft-standard-WSL2", encoding="utf-8")

    wsl = detect_platform(
        proc_version_path=proc_wsl,
        system_override="Linux",
        machine_override="x86_64",
        which_fn=lambda cmd: "/usr/bin/git" if cmd == "git" else None,
    )
    assert wsl.os_name == "wsl2"
    assert wsl.has_cargo is False
    assert wsl.kernel_mode == "python-fallback"
    assert hmac.compare_digest(wsl.secrets_backend, "env_file_0600")

    mac_keychain = detect_platform(
        system_override="Darwin",
        machine_override="arm64",
        which_fn=lambda cmd: f"/usr/bin/{cmd}" if cmd in ("git", "security") else None,
    )
    assert mac_keychain.os_name == "macos"
    assert mac_keychain.arch == "aarch64"
    assert mac_keychain.case_insensitive_fs is True
    assert hmac.compare_digest(mac_keychain.secrets_backend, "macos_keychain")

    mac_fallback = detect_platform(
        system_override="Darwin",
        machine_override="arm64",
        which_fn=lambda cmd: "/usr/bin/git" if cmd == "git" else None,
    )
    assert hmac.compare_digest(mac_fallback.secrets_backend, "env_file_0600")


def test_wsl2_hot_state_guard_blocks_drvfs_but_permits_cold_vaults(tmp_path: Path) -> None:
    wsl = _make_wsl2_platform()
    paths = default_paths_for_slug("tqr", home=tmp_path)

    # Cold archive vaults on /mnt/c MUST be permitted.
    paths["vaults_dir"] = "/mnt/c/cold-archive/vaults"
    assert preflight_check(wsl, paths, slug="tqr") == []

    # Hot state on /mnt/c MUST be blocked.
    bad_paths = dict(paths)
    bad_paths["state_dir"] = "/mnt/c/users/dev/tqr-state"
    errors = preflight_check(wsl, bad_paths, slug="tqr")
    assert any("WSL2 hot-state guard" in err and "state_dir" in err for err in errors)

    bad_src = dict(paths)
    bad_src["umbrella_src_dir"] = "/mnt/d/src/tqr"
    errors_src = preflight_check(wsl, bad_src, slug="tqr")
    assert any("umbrella_src_dir" in err for err in errors_src)


def test_macos_flat_xdg_apfs_collision_and_etc_guard(tmp_path: Path) -> None:
    mac = _make_macos_platform()
    paths = default_paths_for_slug("atlas", home=tmp_path)
    assert preflight_check(mac, paths, slug="atlas") == []

    # APFS case-insensitive collision detection.
    collision_errors = preflight_check(
        mac, paths, slug="atlas", existing_entries=["Atlas", "other"]
    )
    assert any("APFS" in err and "collision" in err for err in collision_errors)

    # /etc mutation prohibition.
    etc_paths = dict(paths)
    etc_paths["config_dir"] = "/etc/atlas"
    etc_errors = preflight_check(mac, etc_paths, slug="atlas")
    assert any("/etc" in err for err in etc_errors)

    # Double-nested XDG rejection.
    nested_paths = dict(paths)
    nested_paths["config_dir"] = str(tmp_path / ".config" / "atlas" / "atlas")
    nested_errors = preflight_check(mac, nested_paths, slug="atlas")
    assert any("double nesting" in err for err in nested_errors)


# ---------------------------------------------------------------------------
# 3. 7-Step Interactive vs Headless Parity, Dry-Run, Modes & Adapters
#    (AC-4, AC-5, AC-6, AC-17, AC-22)
# ---------------------------------------------------------------------------


def test_interactive_and_headless_preset_1_to_1_parity(tmp_path: Path) -> None:
    home_headless = tmp_path / "headless_home"
    home_tui = tmp_path / "tui_home"
    home_headless.mkdir()
    home_tui.mkdir()

    preset_file = tmp_path / "team-preset.toml"
    sel = InstallerSelection(
        slug="aegis",
        display_name="AEGIS",
        mode="independent-fork",
        accepted_protocols=("harness-pack/v1", "aegis-pack/v1"),
        preset="minimal",
        batteries=BATTERY_PRESETS["minimal"],
        host_adapters=("antigravity", "cursor"),
        modify_shell_path=False,
    )
    write_preset_toml(sel, preset_file)

    linux = _make_linux_platform()
    rc_headless = run_installer(
        ["--non-interactive", "--preset", str(preset_file), "--no-modify-path"],
        home_override=home_headless,
        platform_override=linux,
        output_fn=lambda _msg: None,
    )
    assert rc_headless == 0

    # Feed exact equivalent answers through all 7 interactive wizard prompts.
    answers = iter(
        [
            "aegis",  # Step 2: slug
            "AEGIS",  # Step 2: display_name
            "independent-fork",  # Step 2: mode
            str(home_tui / "src" / "aegis"),  # Step 3: umbrella
            str(home_tui / ".config" / "aegis"),  # Step 3: config
            str(home_tui / ".local" / "share" / "aegis"),  # Step 3: data
            str(home_tui / ".local" / "state" / "aegis"),  # Step 3: state
            str(home_tui / ".cache" / "aegis"),  # Step 3: cache
            str(home_tui / ".local" / "share" / "aegis" / "workflows"),  # Step 3: workflows
            str(home_tui / ".local" / "share" / "aegis" / "vaults"),  # Step 3: vaults
            "minimal",  # Step 4: battery preset
            "",  # Step 5: external packs
            "antigravity,cursor",  # Step 6: host adapters
            "yes",  # Step 7: confirm commit (--no-modify-path skips shell prompt)
        ]
    )
    rc_tui = run_installer(
        ["--no-modify-path"],
        input_fn=lambda _p: next(answers),
        output_fn=lambda _msg: None,
        home_override=home_tui,
        platform_override=linux,
    )
    assert rc_tui == 0

    id_headless = tomllib.loads((home_headless / ".config/aegis/identity.toml").read_text("utf-8"))
    id_tui = tomllib.loads((home_tui / ".config/aegis/identity.toml").read_text("utf-8"))
    assert id_headless == id_tui
    assert id_headless["framework"]["slug"] == "aegis"
    assert id_headless["framework"]["mode"] == "independent-fork"
    assert id_headless["framework"]["accepted_protocols"] == ["harness-pack/v1", "aegis-pack/v1"]

    cfg_h = tomllib.loads((home_headless / ".config/aegis/config.toml").read_text("utf-8"))
    cfg_t = tomllib.loads((home_tui / ".config/aegis/config.toml").read_text("utf-8"))
    assert cfg_h["batteries"] == cfg_t["batteries"]
    assert cfg_h["host_adapters"] == cfg_t["host_adapters"]
    assert cfg_h["server"]["bind_host"] == DEFAULT_LOOPBACK_HOST
    assert (home_headless / ".local/state/aegis/current").is_symlink()
    assert get_current_generation(home_headless / ".local/state/aegis") == "gen-0001"
    wal_ok, wal_errs = verify_wal_chain(home_headless / ".local/state/aegis/wal.jsonl")
    assert wal_ok, wal_errs


def test_dry_run_strict_zero_mutation_and_no_modify_path_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "dry_home"
    home.mkdir()
    bashrc = home / ".bashrc"
    original_rc = "# existing user shell config\nexport EDITOR=vim\n"
    bashrc.write_text(original_rc, encoding="utf-8")
    before = _snapshot_tree(home)

    out_lines: list[str] = []
    rc = run_installer(
        ["--non-interactive", "--slug", "nexus", "--preset", "recommended", "--dry-run", "--json"],
        home_override=home,
        platform_override=_make_linux_platform(),
        output_fn=out_lines.append,
        shell_rc_paths=[bashrc],
    )
    assert rc == 0
    payload = json.loads("\n".join(out_lines))
    assert payload["dry_run"] is True
    assert payload["result"]["actions_executed"] == 0
    assert _snapshot_tree(home) == before

    # Verify <SLUG>_NO_MODIFY_PATH=1 prevents shell rc mutation even when --modify-path is passed.
    monkeypatch.setenv("NEXUS_NO_MODIFY_PATH", "1")
    rc2 = run_installer(
        ["--non-interactive", "--slug", "nexus", "--preset", "minimal", "--modify-path"],
        home_override=home,
        platform_override=_make_linux_platform(),
        output_fn=lambda _m: None,
        shell_rc_paths=[bashrc],
    )
    assert rc2 == 0
    assert bashrc.read_text(encoding="utf-8") == original_rc


def test_host_adapters_span_merge_and_8000_char_hook_guard(tmp_path: Path) -> None:
    home = tmp_path / "adapter_home"
    home.mkdir()

    # Pre-seed unrelated user MCP server in antigravity and cursor configs.
    agy_mcp = home / ".gemini/config/mcp_config.json"
    agy_mcp.parent.mkdir(parents=True)
    agy_mcp.write_text(
        json.dumps({"mcpServers": {"user-custom-db": {"command": "db-mcp", "args": []}}}),
        encoding="utf-8",
    )

    rc = run_installer(
        [
            "--non-interactive",
            "--slug",
            "tqr",
            "--mode",
            "migrate-legacy",
            "--hosts",
            ",".join(SUPPORTED_HOST_ADAPTERS),
            "--host-root",
            str(home),
            "--no-modify-path",
        ],
        home_override=home,
        platform_override=_make_linux_platform(),
        output_fn=lambda _m: None,
    )
    assert rc == 0

    merged = json.loads(agy_mcp.read_text(encoding="utf-8"))
    assert "user-custom-db" in merged["mcpServers"]
    assert "tqr-mcp" not in merged["mcpServers"]
    agy_plugin_mcp = json.loads(
        (home / ".gemini/config/plugins/tqr/mcp_config.json").read_text(encoding="utf-8")
    )
    assert "tqr-mcp" in agy_plugin_mcp["mcpServers"]
    assert not (home / ".gemini/config/hooks.json").exists()

    # Verify all 6 host adapters have hook manifests strictly <= 8000 chars.
    for rel in (
        ".gemini/config/plugins/tqr/hooks.json",
        ".claude/hooks.json",
        ".cursor/hooks.json",
        ".codeium/windsurf/hooks.json",
        ".codex/hooks.json",
        ".kilocode/hooks.json",
    ):
        hook_file = home / rel
        assert hook_file.exists()
        assert len(hook_file.read_text(encoding="utf-8")) <= MAX_HOOK_CHARS

    # Verify hook budget guard rejects or caps oversized payloads strictly <= 8000 chars.
    oversized = "x" * (MAX_HOOK_CHARS + 500)
    try:
        capped = enforce_hook_limit(oversized, max_chars=MAX_HOOK_CHARS)
        assert len(capped) <= MAX_HOOK_CHARS
    except ValueError:
        pass

    # Verify Day-2 adapt_hosts preserves unrelated servers and supports --dry-run.
    dry_adapt = adapt_hosts(home / ".config/tqr", hosts=["antigravity"], host_root=home, dry_run=True)
    assert dry_adapt["dry_run"] is True
    assert dry_adapt["committed"] is False

    # Verify shell rc merge and clean removal helper.
    merged_rc = merge_shell_rc("export FOO=1\n", "tqr", home / ".local/bin")
    assert "tqr harness managed block" in merged_rc
    assert remove_shell_rc_block(merged_rc, "tqr") == "export FOO=1\n"

    # Verify merge_mcp_json direct behavior.
    direct = json.loads(
        merge_mcp_json('{"mcpServers": {"keep": {"command": "ok"}}}', "new-srv", {"command": "n"})
    )
    assert set(direct["mcpServers"].keys()) == {"keep", "new-srv"}

    # Verify render_host_hooks_json respects ceiling.
    hooks_txt = render_host_hooks_json(InstallerSelection(), hook_command="tqr-hook")
    assert len(hooks_txt) <= MAX_HOOK_CHARS


# ---------------------------------------------------------------------------
# 4. Transactional Engine, Failure Injection Rollback, Receipt Rollback
#    (AC-17, AC-18, AC-19)
# ---------------------------------------------------------------------------


def test_transaction_engine_failure_injection_exact_rollback_zero_orphans(tmp_path: Path) -> None:
    cfg_dir = tmp_path / ".config" / "tqr"
    state_dir = tmp_path / ".local" / "state" / "tqr"
    cfg_dir.mkdir(parents=True)
    existing_cfg = cfg_dir / "config.toml"
    existing_cfg.write_text('schema_version = "1.0"\nmarker = "original"\n', encoding="utf-8")

    # Commit generation gen-0001 first.
    engine = TransactionEngine(state_dir=state_dir, config_dir=cfg_dir, slug="tqr")
    plan1 = ExecutionPlan(
        operation="install",
        slug="tqr",
        display_name="TQR",
        config_dir=cfg_dir,
        state_dir=state_dir,
    )
    plan1.add(
        PlanAction(
            kind="write_file",
            target=cfg_dir / "identity.toml",
            content='schema_version = "1.0"\n',
            mode=0o644,
            description="Write identity.toml",
        )
    )
    res1 = engine.execute(plan1, dry_run=False)
    assert res1.committed is True
    assert res1.generation == "gen-0001"
    assert res1.merkle_root is not None
    ok_merkle, _ = verify_generation_merkle(state_dir / "generations" / "gen-0001")
    assert ok_merkle is True

    # Snapshot entire tree before a failing second transaction.
    pre_tx_snapshot = _snapshot_tree(tmp_path)

    plan2 = ExecutionPlan(
        operation="update",
        slug="tqr",
        display_name="TQR",
        config_dir=cfg_dir,
        state_dir=state_dir,
    )
    plan2.add(
        PlanAction(
            kind="write_file",
            target=existing_cfg,
            content='schema_version = "1.0"\nmarker = "mutated"\n',
            mode=0o644,
            description="Overwrite config.toml",
        )
    )
    plan2.add(
        PlanAction(
            kind="write_file",
            target=cfg_dir / "extra.toml",
            content='extra = true\n',
            mode=0o644,
            description="Step that triggers injected failure",
        )
    )

    res2 = engine.execute(plan2, dry_run=False, fail_at_step=2)
    assert res2.committed is False
    assert res2.rolled_back is True
    assert _snapshot_tree(tmp_path) == pre_tx_snapshot

    # Confirm zero orphan tmp-gen-* directories remain.
    tmp_orphans = [p for p in (state_dir / "generations").iterdir() if p.name.startswith("tmp-")]
    assert tmp_orphans == []


def test_receipt_rollback_and_generation_rollback_and_backups(tmp_path: Path) -> None:
    home = tmp_path / "lifecycle_home"
    home.mkdir()
    rc = run_installer(
        ["--non-interactive", "--slug", "tqr", "--preset", "recommended", "--no-modify-path"],
        home_override=home,
        platform_override=_make_linux_platform(),
        output_fn=lambda _m: None,
    )
    assert rc == 0

    cfg_dir = home / ".config/tqr"
    state_dir = home / ".local/state/tqr"

    # Switch profile to create gen-0002, then roll back atomically to gen-0001.
    sw = switch_profile(cfg_dir, "minimal", state_dir=state_dir, dry_run=False)
    assert sw["committed"] is True
    assert sw["generation"] == "gen-0002"
    assert get_current_generation(state_dir) == "gen-0002"
    assert len(list_generations(state_dir)) == 2

    rb_dry = rollback_generation(state_dir, dry_run=True)
    assert rb_dry["dry_run"] is True
    assert rb_dry["target_generation"] == "gen-0001"
    assert get_current_generation(state_dir) == "gen-0002"

    rb_real = rollback_generation(state_dir, dry_run=False)
    assert rb_real["committed"] is True
    assert get_current_generation(state_dir) == "gen-0001"

    # Create a SQLite DB inside state_dir and verify online backup + dry-run backup.
    db_path = state_dir / "ledger.sqlite"
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        conn.execute("INSERT INTO items VALUES (1, 'ok')")
        conn.commit()

    bk_dry = create_backup_snapshot(cfg_dir, state_dir, dry_run=True)
    assert bk_dry["dry_run"] is True
    assert list_backups(state_dir) == []

    bk_real = create_backup_snapshot(cfg_dir, state_dir, dry_run=False)
    assert bk_real["committed"] is True
    assert bk_real["sqlite_db_count"] == 1
    assert len(list_backups(state_dir)) == 1

    # Verify deterministic receipt rollback on a fresh install.
    home_rb = tmp_path / "rb_home"
    home_rb.mkdir()
    assert (
        run_installer(
            ["--non-interactive", "--slug", "tqr", "--preset", "minimal", "--no-modify-path"],
            home_override=home_rb,
            platform_override=_make_linux_platform(),
            output_fn=lambda _m: None,
        )
        == 0
    )
    eng_rb = TransactionEngine(
        state_dir=home_rb / ".local/state/tqr",
        config_dir=home_rb / ".config/tqr",
        slug="tqr",
    )
    rb_res = eng_rb.rollback_from_receipt(dry_run=False)
    assert rb_res.rolled_back is True
    assert not (home_rb / ".config/tqr/config.toml").exists()
    assert not (home_rb / ".local/state/tqr/current").exists()


def test_switch_profile_and_permanent_legacy_ai_zero_deletion_guard(tmp_path: Path) -> None:
    home = tmp_path / "legacy_home"
    legacy_ai = home / ".ai"
    legacy_ai.mkdir(parents=True)
    sentinel = legacy_ai / "important_legacy_file.txt"
    sentinel.write_text("must never be deleted\n", encoding="utf-8")

    assert (
        run_installer(
            [
                "--non-interactive",
                "--slug",
                "tqr",
                "--mode",
                "migrate-legacy",
                "--preset",
                "minimal",
                "--no-modify-path",
            ],
            home_override=home,
            platform_override=_make_linux_platform(),
            output_fn=lambda _m: None,
        )
        == 0
    )
    cfg_dir = home / ".config/tqr"
    state_dir = home / ".local/state/tqr"

    # Dry-run profile switch must not mutate config.toml.
    pre_cfg = (cfg_dir / "config.toml").read_text(encoding="utf-8")
    dry_sw = switch_profile(cfg_dir, "legacy-ai", state_dir=state_dir, dry_run=True)
    assert dry_sw["dry_run"] is True
    assert (cfg_dir / "config.toml").read_text(encoding="utf-8") == pre_cfg

    # Live switch to legacy-ai and back to default keeps legacy_ai untouched.
    sw1 = switch_profile(cfg_dir, "legacy-ai", state_dir=state_dir, dry_run=False)
    assert sw1["active_profile"] == "legacy-ai"
    assert sw1["mode"] == "legacy-ai"
    assert sentinel.exists()

    sw2 = switch_profile(cfg_dir, "default", state_dir=state_dir, dry_run=False)
    assert sw2["active_profile"] == "default"
    assert sentinel.read_text(encoding="utf-8") == "must never be deleted\n"

    # TransactionEngine MUST reject any attempt to delete or mutate legacy_ai_path.
    engine = TransactionEngine(
        state_dir=state_dir,
        config_dir=cfg_dir,
        slug="tqr",
        legacy_guard_paths=[legacy_ai],
    )
    bad_plan = ExecutionPlan(
        operation="bad-delete",
        slug="tqr",
        display_name="TQR",
        config_dir=cfg_dir,
        state_dir=state_dir,
    )
    bad_plan.add(
        PlanAction(
            kind="remove_file",
            target=sentinel,
            description="Illegal deletion attempt against preserved legacy workspace",
        )
    )
    with pytest.raises(LegacyImmutabilityError):
        engine.execute(bad_plan, dry_run=False)
    assert sentinel.exists()


# ---------------------------------------------------------------------------
# 5. Day-2 relocate_paths & rebrand (AC-10, AC-13)
# ---------------------------------------------------------------------------


def test_relocate_paths_and_rebrand_preserve_batteries_and_packs(tmp_path: Path) -> None:
    home = tmp_path / "day2_home"
    home.mkdir()
    assert (
        run_installer(
            [
                "--non-interactive",
                "--slug",
                "tqr",
                "--preset",
                "recommended",
                "--external-pack",
                str(tmp_path / "local-pack-demo"),
                "--no-modify-path",
            ],
            home_override=home,
            platform_override=_make_linux_platform(),
            output_fn=lambda _m: None,
        )
        == 0
    )

    cfg_dir = home / ".config/tqr"
    state_dir = home / ".local/state/tqr"

    # Relocate workflows_dir with dry-run first, then real commit.
    new_workflows = home / "custom-workflows"
    rel_dry = relocate_paths(
        cfg_dir,
        "workflows_dir",
        new_workflows,
        state_dir=state_dir,
        platform=_make_linux_platform(),
        dry_run=True,
    )
    assert rel_dry["dry_run"] is True
    assert not new_workflows.exists()

    rel_real = relocate_paths(
        cfg_dir,
        "workflows_dir",
        new_workflows,
        state_dir=state_dir,
        platform=_make_linux_platform(),
        dry_run=False,
    )
    assert rel_real["committed"] is True
    assert new_workflows.is_dir()

    # WSL2 relocation of hot-state key to /mnt/c must be rejected; vaults_dir on /mnt/c allowed.
    with pytest.raises(ValueError, match="WSL2 hot-state guard"):
        relocate_paths(
            cfg_dir,
            "workflows_dir",
            "/mnt/c/bad-hot-state",
            state_dir=state_dir,
            platform=_make_wsl2_platform(),
            dry_run=True,
        )
    cold_rel = relocate_paths(
        cfg_dir,
        "vaults_dir",
        "/mnt/c/cold-archive/vaults",
        state_dir=state_dir,
        platform=_make_wsl2_platform(),
        dry_run=True,
    )
    assert cold_rel["dry_run"] is True

    # Day-2 rebrand from tqr -> atlas: dry-run zero writes, then real commit.
    reb_dry = rebrand(cfg_dir, "atlas", home=home, platform=_make_linux_platform(), dry_run=True)
    assert reb_dry["dry_run"] is True
    assert not (home / ".config/atlas").exists()

    reb_real = rebrand(
        cfg_dir,
        "atlas",
        new_display_name="ATLAS",
        home=home,
        platform=_make_linux_platform(),
        dry_run=False,
    )
    assert reb_real["committed"] is True
    assert reb_real["accepted_protocols"] == ["harness-pack/v1", "atlas-pack/v1"]
    assert reb_real["preserved_batteries"] == list(BATTERY_PRESETS["recommended"])

    atlas_ident = tomllib.loads((home / ".config/atlas/identity.toml").read_text("utf-8"))
    assert atlas_ident["framework"]["slug"] == "atlas"
    assert atlas_ident["framework"]["cli_binary"] == "atlas"
    assert atlas_ident["framework"]["env_prefix"] == "ATLAS"

    atlas_lock = tomllib.loads((home / ".config/atlas/packs.lock").read_text("utf-8"))
    lock_entries = atlas_lock.get("packs") or atlas_lock.get("pack") or []
    assert lock_entries[0]["name"] == "local-pack-demo"
    assert (home / ".local/bin/atlas").exists()
    assert (home / ".local/bin/atlas-mcp").exists()
    assert (home / ".local/bin/atlas-hook").exists()
    creds_mode = stat.S_IMODE((home / ".config/atlas/secrets/credentials.env").stat().st_mode)
    assert creds_mode == 0o600


# ---------------------------------------------------------------------------
# 6. 5-Layer SHA-256 Zero-Leakage publish-audit Firewall (AC-1, AC-2, AC-20)
# ---------------------------------------------------------------------------


def test_publish_audit_catches_all_five_layers_and_passes_clean_repo(tmp_path: Path) -> None:
    clean_repo = tmp_path / "clean-core"
    (clean_repo / "src" / "demo").mkdir(parents=True)
    (clean_repo / "src" / "demo" / "engine.py").write_text(
        '"""Domain-agnostic core module."""\n\nVERSION = "2.0.0"\n',
        encoding="utf-8",
    )
    (clean_repo / "README.md").write_text(
        "# Core Harness\n\nClean English documentation.\n",
        encoding="utf-8",
    )
    (clean_repo / "PUBLISH_ALLOWLIST.toml").write_text(
        '[allowlist]\npaths = ["README.md", "src/demo/engine.py", "PUBLISH_RECEIPT.json"]\n',
        encoding="utf-8",
    )
    (clean_repo / "PUBLISH_RECEIPT.json").write_text(
        json.dumps({"passed": True, "eloquence_score": 91.5}),
        encoding="utf-8",
    )

    clean_report = run_publish_audit(clean_repo, strict=True, require_allowlist=True)
    assert clean_report.passed is True
    assert all(clean_report.layers.values())

    # Layer 1 (Allowlist violation)
    unlisted = clean_repo / "unlisted.txt"
    unlisted.write_text("stray file\n", encoding="utf-8")
    r_allow = run_publish_audit(clean_repo, strict=True, require_allowlist=True)
    assert r_allow.passed is False
    assert r_allow.layers["allowlist"] is False
    unlisted.unlink()

    # Layer 2 (Secrets & entropy detection)
    sec_repo = tmp_path / "sec-leak"
    sec_repo.mkdir()
    fake_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    (sec_repo / "leak.py").write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")
    r_sec = run_publish_audit(sec_repo, strict=True)
    assert r_sec.passed is False
    assert r_sec.layers["secrets_entropy"] is False

    # Layer 3a (0-Cyrillic gate via runtime unicode escape so test source has 0 Cyrillic)
    cyr_repo = tmp_path / "cyr-leak"
    cyr_repo.mkdir()
    cyr_word = "\u041f\u0440\u0438\u0432\u0456\u0442"
    (cyr_repo / "note.md").write_text(f"Greeting: {cyr_word}\n", encoding="utf-8")
    r_cyr = run_publish_audit(cyr_repo, strict=True)
    assert r_cyr.passed is False
    assert any(f.layer == "cyrillic" for f in r_cyr.findings)

    # Layer 3b (Built-in SHA-256 token & path digests via runtime hex decode: 0 plaintext!)
    priv_repo = tmp_path / "priv-leak"
    priv_repo.mkdir()
    runtime_token = bytes.fromhex("767565").decode("ascii")
    runtime_path = bytes.fromhex("2f686f6d652f736572686969").decode("ascii")
    (priv_repo / "cfg.py").write_text(
        f'DOMAIN = "{runtime_token}"\nROOT = "{runtime_path}/.ai"\n',
        encoding="utf-8",
    )
    r_priv = run_publish_audit(priv_repo, strict=True)
    assert r_priv.passed is False
    assert any(f.rule_id == "PRIV-TOKEN" for f in r_priv.findings)
    assert any(f.rule_id == "PRIV-PATH" for f in r_priv.findings)

    # Layer 3c (Dynamic loading of local packs-private-fleet.factory.yaml)
    fleet_yaml = tmp_path / "packs-private-fleet.factory.yaml"
    fleet_yaml.write_text(
        "apiVersion: ofs/v1\nmetadata:\n  repos:\n    - omega-vault-demo\n    - zeta-internal\n",
        encoding="utf-8",
    )
    fleet_digests = load_private_fleet_digests(fleet_yaml)
    assert hashlib.sha256(b"omega-vault-demo").hexdigest() in fleet_digests

    dyn_repo = tmp_path / "dyn-leak"
    dyn_repo.mkdir()
    (dyn_repo / "mod.py").write_text('PACK = "omega-vault-demo"\n', encoding="utf-8")
    r_dyn = run_publish_audit(dyn_repo, strict=True, private_fleet_path=fleet_yaml)
    assert r_dyn.passed is False
    assert r_dyn.dynamic_private_packs_loaded >= 2

    # Layer 4 (Clean-room zero-pack static import violation)
    pack_repo = tmp_path / "pack-import-leak"
    pack_repo.mkdir()
    (pack_repo / "bad_core.py").write_text("import harness_pack_demo\n", encoding="utf-8")
    r_clean = run_publish_audit(pack_repo, strict=True)
    assert r_clean.passed is False
    assert r_clean.layers["clean_room"] is False

    # Layer 5 (Rostra/Eloquence receipt below 80.0)
    doc_repo = tmp_path / "doc-fail"
    doc_repo.mkdir()
    (doc_repo / "PUBLISH_RECEIPT.json").write_text(
        json.dumps({"passed": False, "eloquence_score": 65.0}),
        encoding="utf-8",
    )
    r_doc = run_publish_audit(doc_repo, strict=True)
    assert r_doc.passed is False
    assert r_doc.layers["rostra_eloquence"] is False

    # Layer 5 (DOC-006 synthetic Diataxis register meta-banner outside fenced code blocks)
    banner_repo = tmp_path / "banner-fail"
    banner_repo.mkdir()
    (banner_repo / "README.md").write_text(
        "# Title\n\n*Diataxis register: Explanation.*\n\nClean text.\n",
        encoding="utf-8",
    )
    (banner_repo / "PUBLISH_ALLOWLIST.toml").write_text(
        '[allowlist]\npaths = ["README.md", "PUBLISH_ALLOWLIST.toml", "PUBLISH_RECEIPT.json"]\n',
        encoding="utf-8",
    )
    (banner_repo / "PUBLISH_RECEIPT.json").write_text(
        json.dumps({"passed": True, "eloquence_score": 92.0}),
        encoding="utf-8",
    )
    r_banner = run_publish_audit(banner_repo, strict=True)
    assert r_banner.passed is False
    assert r_banner.layers["rostra_eloquence"] is False
    assert any(
        f.rule_id == "DOC-006" and f.layer == "docs_receipt" and f.severity == "error"
        for f in r_banner.findings
    )

    fenced_repo = tmp_path / "banner-fenced-ok"
    fenced_repo.mkdir()
    (fenced_repo / "README.md").write_text(
        "# Title\n\n```markdown\n*Diataxis register: Explanation.*\n```\n\nClean text.\n",
        encoding="utf-8",
    )
    (fenced_repo / "PUBLISH_ALLOWLIST.toml").write_text(
        '[allowlist]\npaths = ["README.md", "PUBLISH_ALLOWLIST.toml", "PUBLISH_RECEIPT.json"]\n',
        encoding="utf-8",
    )
    (fenced_repo / "PUBLISH_RECEIPT.json").write_text(
        json.dumps({"passed": True, "eloquence_score": 92.0}),
        encoding="utf-8",
    )
    r_fenced = run_publish_audit(fenced_repo, strict=True)
    assert r_fenced.passed is True
    assert not any(f.rule_id == "DOC-006" for f in r_fenced.findings)


# ---------------------------------------------------------------------------
# 7. Standalone install.py Bootstrap Smoke Test & Merkle Helper
# ---------------------------------------------------------------------------


def test_standalone_install_py_dry_run_and_merkle_determinism(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    install_script = repo_root / "install.py"
    assert install_script.exists()

    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    proc = subprocess.run(
        [sys.executable, str(install_script), "--non-interactive", "--dry-run", "--json"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["ok"] is True
    assert data["dry_run"] is True
    assert not (tmp_path / ".config").exists()

    # Verify Merkle root determinism regardless of input order.
    pairs_a = [("b.toml", "2" * 64), ("a.toml", "1" * 64), ("c.toml", "3" * 64)]
    pairs_b = list(reversed(pairs_a))
    assert compute_merkle_root(pairs_a) == compute_merkle_root(pairs_b)


def test_installer_output_validates_with_foundation_config_loader(tmp_path: Path) -> None:
    from tqr.config import load_config, validate_config_dir

    home = tmp_path / "sdk_compat_home"
    home.mkdir()
    rc = run_installer(
        ["--non-interactive", "--slug", "tqr", "--preset", "recommended", "--no-modify-path"],
        home_override=home,
        platform_override=_make_linux_platform(),
        output_fn=lambda _m: None,
    )
    assert rc == 0

    cfg_dir = home / ".config" / "tqr"
    errors = validate_config_dir(cfg_dir)
    assert errors == []

    loaded = load_config(cfg_dir)
    assert loaded.identity.slug == "tqr"
    assert loaded.active_profile == "default"
    assert loaded.preserve_legacy_ai is True
    assert loaded.enabled_batteries == list(BATTERY_PRESETS["recommended"])


# ---------------------------------------------------------------------------
# 8. Wave-9 Regression Suite (P0-1, P0-4, P0-5, P0-6/P1-1, P1-5, P1-8)
# ---------------------------------------------------------------------------


def test_move_path_rollback_preserves_directory_no_data_loss(tmp_path: Path) -> None:
    """P0-1 regression: move_path + fail_at_step=2 must restore source dir intact."""
    cfg_dir = tmp_path / ".config" / "tqr"
    state_dir = tmp_path / ".local" / "state" / "tqr"
    cfg_dir.mkdir(parents=True)
    old_vault = tmp_path / "old_vault"
    old_vault.mkdir(parents=True)
    user_file = old_vault / "critical_notes.txt"
    expected_payload = "user data that must survive relocation failure\n"
    user_file.write_text(expected_payload, encoding="utf-8")
    new_vault = tmp_path / "relocated_root" / "new_vault"

    plan = ExecutionPlan(
        operation="relocate",
        slug="tqr",
        display_name="TQR",
        config_dir=cfg_dir,
        state_dir=state_dir,
    )
    plan.add(
        PlanAction(
            kind="move_path",
            source=old_vault,
            target=new_vault,
            description="Relocate existing vault directory",
        )
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=cfg_dir / "config.toml",
            content='schema_version = "1.0"\n',
            mode=0o644,
            description="Step 2 injected failure after move_path",
        )
    )

    engine = TransactionEngine(state_dir=state_dir, config_dir=cfg_dir, slug="tqr")
    res = engine.execute(plan, dry_run=False, fail_at_step=2)

    src_exists_after = old_vault.is_dir()
    src_file_intact = user_file.is_file() and user_file.read_text(encoding="utf-8") == expected_payload
    dst_exists_after = new_vault.exists()
    data_permanently_lost = not (src_exists_after and src_file_intact)

    assert res.committed is False
    assert res.rolled_back is True
    assert src_exists_after is True
    assert src_file_intact is True
    assert dst_exists_after is False
    assert data_permanently_lost is False


def test_rollback_generation_restores_declarative_config_and_pre_wave9_fallback(
    tmp_path: Path,
) -> None:
    """P0-4 regression: rollback_generation restores config.toml and declarative files."""
    import shutil

    from tqr.config import load_config

    home = tmp_path / "rb_cfg_home"
    home.mkdir()
    rc = run_installer(
        ["--non-interactive", "--slug", "tqr", "--preset", "recommended", "--no-modify-path"],
        home_override=home,
        platform_override=_make_linux_platform(),
        output_fn=lambda _m: None,
    )
    assert rc == 0

    cfg_dir = home / ".config" / "tqr"
    state_dir = home / ".local" / "state" / "tqr"

    # Verify gen-0001 snapshotted non-secret declarative configs and excluded secrets.
    gen1_cfg = state_dir / "generations" / "gen-0001" / "config"
    assert (gen1_cfg / "config.toml").is_file()
    assert (gen1_cfg / "identity.toml").is_file()
    assert (gen1_cfg / "packs.lock").is_file()
    assert (gen1_cfg / "profiles" / "default.toml").is_file()
    assert not (gen1_cfg / "secrets").exists()
    assert load_config(cfg_dir).active_profile == "default"

    # Switch profile to minimal (gen-0002).
    sw = switch_profile(cfg_dir, "minimal", state_dir=state_dir, dry_run=False)
    assert sw["committed"] is True
    assert sw["generation"] == "gen-0002"
    assert load_config(cfg_dir).active_profile == "minimal"

    # Dry-run rollback must leave live config.toml untouched.
    rb_dry = rollback_generation(state_dir, target="gen-0001", dry_run=True)
    assert rb_dry["committed"] is False
    assert rb_dry["config_restored"] is False
    assert load_config(cfg_dir).active_profile == "minimal"

    # Live rollback to gen-0001 must restore config.toml (active reverts minimal -> default).
    rb_live = rollback_generation(state_dir, target="gen-0001", dry_run=False)
    assert rb_live["committed"] is True
    assert rb_live["config_restored"] is True
    assert "config.toml" in rb_live["restored_files"]
    assert get_current_generation(state_dir) == "gen-0001"
    assert load_config(cfg_dir).active_profile == "default"

    # Tampering with a snapshotted config file must fail Merkle verification and block rollback.
    tampered_file = state_dir / "generations" / "gen-0002" / "config" / "config.toml"
    tampered_file.write_text("# tampered\n", encoding="utf-8")
    merkle_ok, _ = verify_generation_merkle(state_dir / "generations" / "gen-0002")
    assert merkle_ok is False
    with pytest.raises(ValueError, match="corrupted generation"):
        rollback_generation(state_dir, target="gen-0002", dry_run=False)

    # Pre-Wave-9 compatibility: remove gen-0001/config/ and verify effective-config.toml fallback.
    sw3 = switch_profile(cfg_dir, "minimal", state_dir=state_dir, dry_run=False)
    assert sw3["generation"] == "gen-0003"
    assert load_config(cfg_dir).active_profile == "minimal"
    shutil.rmtree(gen1_cfg)
    assert not gen1_cfg.exists()
    rb_legacy = rollback_generation(state_dir, target="gen-0001", dry_run=False)
    assert rb_legacy["committed"] is True
    assert rb_legacy["config_restored"] is True
    assert load_config(cfg_dir).active_profile == "default"


def test_day2_operations_preserve_install_receipt_and_legacy_snapshot(tmp_path: Path) -> None:
    """P0-5 regression: Day-2 ops preserve install-receipt.json & write gen-NNNN/tx-receipt.json."""
    home = tmp_path / "receipt_home"
    home.mkdir()
    assert (
        run_installer(
            ["--non-interactive", "--slug", "tqr", "--preset", "recommended", "--no-modify-path"],
            home_override=home,
            platform_override=_make_linux_platform(),
            output_fn=lambda _m: None,
        )
        == 0
    )

    cfg_dir = home / ".config" / "tqr"
    state_dir = home / ".local" / "state" / "tqr"
    install_receipt_path = state_dir / "install-receipt.json"
    receipt_doc = json.loads(install_receipt_path.read_text(encoding="utf-8"))
    receipt_doc["legacy_snapshot"] = {"ai": {"head": "abc123", "status_line_count": 0}}
    install_receipt_path.write_text(
        json.dumps(receipt_doc, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    orig_bytes = install_receipt_path.read_bytes()
    orig_created_files = len(receipt_doc["created_files"])
    orig_created_dirs = len(receipt_doc["created_dirs"])
    assert orig_created_files > 1
    assert orig_created_dirs > 0

    # Execute Day-2 profile switch and path relocation.
    sw = switch_profile(cfg_dir, "minimal", state_dir=state_dir, dry_run=False)
    assert sw["generation"] == "gen-0002"
    rel = relocate_paths(
        cfg_dir,
        "workflows_dir",
        home / "relocated-workflows",
        state_dir=state_dir,
        platform=_make_linux_platform(),
        dry_run=False,
    )
    assert rel["generation"] == "gen-0003"

    # install-receipt.json MUST remain byte-for-byte intact.
    assert install_receipt_path.read_bytes() == orig_bytes
    after_doc = json.loads(install_receipt_path.read_text(encoding="utf-8"))
    assert after_doc["operation"] == "install"
    assert "legacy_snapshot" in after_doc
    assert len(after_doc["created_files"]) == orig_created_files
    assert len(after_doc["created_dirs"]) == orig_created_dirs

    # Day-2 operation receipts MUST exist under generations/gen-NNNN/tx-receipt.json.
    tx2 = json.loads(
        (state_dir / "generations" / "gen-0002" / "tx-receipt.json").read_text(encoding="utf-8")
    )
    tx3 = json.loads(
        (state_dir / "generations" / "gen-0003" / "tx-receipt.json").read_text(encoding="utf-8")
    )
    assert tx2["operation"] == "switch-profile"
    assert tx3["operation"] == "relocate"


def test_transaction_lock_serializes_concurrent_writes(tmp_path: Path) -> None:
    """P1-8 regression: state_dir/.tx.lock is re-entrant per thread and serializes concurrency."""
    import concurrent.futures

    from tqr.lifecycle.transactions import transaction_lock

    home = tmp_path / "lock_home"
    home.mkdir()
    assert (
        run_installer(
            ["--non-interactive", "--slug", "tqr", "--preset", "minimal", "--no-modify-path"],
            home_override=home,
            platform_override=_make_linux_platform(),
            output_fn=lambda _m: None,
        )
        == 0
    )

    cfg_dir = home / ".config" / "tqr"
    state_dir = home / ".local" / "state" / "tqr"
    lock_file = state_dir / ".tx.lock"
    assert lock_file.is_file()
    assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600

    # Nested acquisition on the same thread MUST be re-entrant (zero self-deadlock).
    reentered = False
    with transaction_lock(state_dir), transaction_lock(state_dir):
        reentered = True
    assert reentered is True

    def _worker(idx: int) -> str | None:
        engine = TransactionEngine(state_dir=state_dir, config_dir=cfg_dir, slug="tqr")
        plan = ExecutionPlan(
            operation="update",
            slug="tqr",
            display_name="TQR",
            config_dir=cfg_dir,
            state_dir=state_dir,
        )
        plan.add(
            PlanAction(
                kind="write_file",
                target=cfg_dir / f"conf.d/50-worker-{idx}.toml",
                content=f"worker = {idx}\n",
                mode=0o644,
                description=f"Concurrent worker {idx} drop-in",
            )
        )
        res = engine.execute(plan, dry_run=False, create_generation=True)
        assert res.committed is True
        return res.generation

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        gens = list(pool.map(_worker, range(6)))

    assert len(set(gens)) == 6
    wal_ok, wal_errs = verify_wal_chain(state_dir / "wal.jsonl")
    assert wal_ok is True, wal_errs


def test_publish_audit_blocks_all_six_bypass_probes_quarantine_and_clean_room(
    tmp_path: Path,
) -> None:
    """P0-6/P1-1 regression: verify all 6 bypass probes, quarantine locks, fleet walk & CLEAN-002."""
    from tqr.lifecycle import PROHIBITED_TOKEN_DIGESTS

    assert len(PROHIBITED_TOKEN_DIGESTS) == 41

    # Build runtime-assembled synthetic probe tokens so this test file remains 100% clean.
    gh_pat = "gh" + "p_" + ("A1b2C3d4" * 3)
    hex64_secret = "".join(f"{i:02x}" for i in range(32))
    high_entropy_val = "".join(["Xk9m", "P2vQ", "7nR4", "tW8y", "Z3cB", "6j"])
    split_priv_expr = (
        '"'
        + bytes.fromhex("76").decode("ascii")
        + '" + "'
        + bytes.fromhex("7565").decode("ascii")
        + '"'
    )

    # 1. Combined 6-bypass probe repo (reproducing rev_core_genesis_report.json bypass probe)
    outside_secret = tmp_path / "outside_creds.txt"
    outside_secret.write_text(f"PAT={gh_pat}\n", encoding="utf-8")

    probe_repo = tmp_path / "bypass-probe"
    probe_repo.mkdir()
    os.symlink(outside_secret, probe_repo / "linked_secret.txt")
    (probe_repo / "cfg.py").write_text(
        f'api_key = "{hex64_secret}"\n'
        f'bearer_token = "{high_entropy_val}"\n'
        f"NAME = {split_priv_expr}\n",
        encoding="utf-8",
    )
    (probe_repo / "env.txt").write_text(f"API_KEY={high_entropy_val}\n", encoding="utf-8")
    (probe_repo / "cache.db").write_bytes(f"SQLite format 3\x00{gh_pat}".encode("ascii"))

    # Default strict=True MUST fail (allowlist + symlink + binary + 64-hex + bearer + unquoted + split).
    combined = run_publish_audit(probe_repo, strict=True)
    rule_ids = {f.rule_id for f in combined.findings}
    assert combined.passed is False
    assert "ALLOW-001" in rule_ids
    assert "SYMLINK-001" in rule_ids
    assert "BIN-001" in rule_ids
    assert "SEC-ENTROPY" in rule_ids
    assert "PRIV-TOKEN" in rule_ids

    # Verify each individual bypass probe fails even with require_allowlist=False.
    individual_cases: list[tuple[str, str]] = [
        ("p1_symlink", "SYMLINK-001"),
        ("p2_hex64", "SEC-ENTROPY"),
        ("p3_bearer", "SEC-ENTROPY"),
        ("p4_unquoted", "SEC-ENTROPY"),
        ("p5_split_priv", "PRIV-TOKEN"),
        ("p6_binary_db", "BIN-001"),
    ]
    for case_name, expected_rule in individual_cases:
        cdir = tmp_path / case_name
        cdir.mkdir()
        if case_name == "p1_symlink":
            os.symlink(outside_secret, cdir / "escape.txt")
        elif case_name == "p2_hex64":
            (cdir / "k.py").write_text(f'api_key = "{hex64_secret}"\n', encoding="utf-8")
        elif case_name == "p3_bearer":
            (cdir / "b.py").write_text(f'bearer_token = "{high_entropy_val}"\n', encoding="utf-8")
        elif case_name == "p4_unquoted":
            (cdir / "u.conf").write_text(f"API_KEY={high_entropy_val}\n", encoding="utf-8")
        elif case_name == "p5_split_priv":
            (cdir / "s.py").write_text(f"TAG = {split_priv_expr}\n", encoding="utf-8")
        elif case_name == "p6_binary_db":
            (cdir / "state.db").write_bytes(b"SQLite format 3\x00")
        rep = run_publish_audit(cdir, strict=True, require_allowlist=False)
        assert rep.passed is False, f"{case_name} unexpectedly passed"
        assert any(f.rule_id == expected_rule for f in rep.findings), (
            f"{case_name} missing {expected_rule}: {rep.findings}"
        )

    # 2. Standalone quarantine lock in pack.toml (flat & [pack] table) & factory.yaml.
    q_pack = tmp_path / "q-pack"
    q_pack.mkdir()
    (q_pack / "pack.toml").write_text(
        'name = "demo-internal"\ntier = "private"\nprivate_quarantined = true\nallow_public_release = false\n',
        encoding="utf-8",
    )
    rep_q1 = run_publish_audit(q_pack, strict=True, require_allowlist=False)
    assert rep_q1.passed is False
    assert any(f.rule_id == "QUARANTINE-LOCK-001" for f in rep_q1.findings)

    q_pack_nested = tmp_path / "q-pack-nested"
    q_pack_nested.mkdir()
    (q_pack_nested / "pack.toml").write_text(
        '[pack]\nname = "secret-box"\nprivate_quarantined = true\nallow_public_release = false\n',
        encoding="utf-8",
    )
    rep_q1b = run_publish_audit(q_pack_nested, strict=True, require_allowlist=False)
    assert rep_q1b.passed is False
    assert any(f.rule_id == "QUARANTINE-LOCK-001" for f in rep_q1b.findings)

    q_fac = tmp_path / "q-factory"
    q_fac.mkdir()
    (q_fac / "factory.yaml").write_text(
        "apiVersion: ofs/v1\nkind: SoftwareFactory\nmetadata:\n"
        "  name: secret-line\n  private_quarantined: true\n  allow_public_release: false\n",
        encoding="utf-8",
    )
    rep_q2 = run_publish_audit(q_fac, strict=True, require_allowlist=False)
    assert rep_q2.passed is False
    assert any(f.rule_id == "QUARANTINE-LOCK-001" for f in rep_q2.findings)

    # 3. Nested _discover_default_private_fleet() from <umbrella>/demo-packs/public/nested-pack.
    nested_packs = tmp_path / "umbrella" / "demo-packs"
    nested_pub = nested_packs / "public" / "nested-pack"
    nested_pub.mkdir(parents=True)
    (nested_packs / "packs-private-fleet.factory.yaml").write_text(
        "apiVersion: ofs/v1\nmetadata:\n  repos:\n    - hidden-cobalt\n",
        encoding="utf-8",
    )
    (nested_pub / "mod.py").write_text('REF = "hidden-cobalt"\n', encoding="utf-8")
    rep_nested = run_publish_audit(nested_pub, strict=True, require_allowlist=False)
    assert rep_nested.passed is False
    assert rep_nested.dynamic_private_packs_loaded >= 1

    # 4. Expanded CLEAN-002 / CLEAN-003 prefixes (blocks cross-pack/private; allows self public pack).
    core_bad = tmp_path / "core-bad-imports"
    core_bad.mkdir()
    (core_bad / "bad.py").write_text(
        "import tqr_private_" + "alpha\n"
        "import tqr_domain_" + "beta\n"
        "import tqr_battery_" + "gamma\n"
        "import tqr_genesis\n"
        "import tqr_pack_sdk\n",
        encoding="utf-8",
    )
    (core_bad / "pyproject.toml").write_text(
        '[project]\nname = "tqr-core"\ndependencies = ["tqr-private-alpha>=1.0", "tqr-battery-gamma"]\n',
        encoding="utf-8",
    )
    rep_clean = run_publish_audit(core_bad, strict=True, require_allowlist=False)
    assert rep_clean.passed is False
    clean2_hits = [f for f in rep_clean.findings if f.rule_id == "CLEAN-002"]
    clean3_hits = [f for f in rep_clean.findings if f.rule_id == "CLEAN-003"]
    assert len(clean2_hits) == 5
    assert len(clean3_hits) == 2

    # Self-owned public pack importing its own package must PASS CLEAN-002.
    pub_self = tmp_path / "pub-self-pack"
    (pub_self / "src" / "tqr_domain_sample").mkdir(parents=True)
    (pub_self / "src" / "tqr_domain_sample" / "__init__.py").write_text("", encoding="utf-8")
    (pub_self / "tests").mkdir()
    (pub_self / "tests" / "test_sample.py").write_text(
        "import tqr_domain_" + "sample\n",
        encoding="utf-8",
    )
    (pub_self / "PUBLISH_ALLOWLIST.toml").write_text(
        '[allowlist]\npaths = ["PUBLISH_ALLOWLIST.toml", "src/tqr_domain_sample/__init__.py", "tests/test_sample.py"]\n',
        encoding="utf-8",
    )
    rep_self = run_publish_audit(pub_self, strict=True)
    assert rep_self.passed is True

    # 5. Strict require_receipt=True gate.
    rep_no_receipt = run_publish_audit(pub_self, strict=True, require_receipt=True)
    assert rep_no_receipt.passed is False
    assert any(f.rule_id == "DOC-002" for f in rep_no_receipt.findings)


def test_publish_audit_enforces_private_only_experiences_and_okf_protocol_exemption(
    tmp_path: Path,
) -> None:
    """Experiences files must always be private (PRIV-EXP-001); bare 'okf' protocol prose stays allowed."""
    # 1. Public repo with experiences/ directory fails closed with PRIV-EXP-001.
    pub_exp_dir = tmp_path / "pub-exp-dir"
    (pub_exp_dir / "experiences").mkdir(parents=True)
    (pub_exp_dir / "experiences" / "EXP-001.md").write_text("# Private lesson\n", encoding="utf-8")
    rep_dir = run_publish_audit(pub_exp_dir, strict=True, require_allowlist=False)
    assert rep_dir.passed is False
    assert any(f.rule_id == "PRIV-EXP-001" for f in rep_dir.findings)

    # 2. Public repo with standalone EXP-042.md outside experiences/ also fails with PRIV-EXP-001.
    pub_exp_file = tmp_path / "pub-exp-file"
    (pub_exp_file / "docs").mkdir(parents=True)
    (pub_exp_file / "docs" / "EXP-042.md").write_text("# Standalone lesson\n", encoding="utf-8")
    rep_file = run_publish_audit(pub_exp_file, strict=True, require_allowlist=False)
    assert rep_file.passed is False
    assert any(f.rule_id == "PRIV-EXP-001" for f in rep_file.findings)

    # 3. Private quarantined pack fails public audit with QUARANTINE-LOCK-001, not PRIV-EXP-001.
    priv_pack = tmp_path / "priv-pack"
    (priv_pack / "experiences").mkdir(parents=True)
    (priv_pack / "pack.toml").write_text(
        'name = "demo"\ntier = "private"\nprivate_quarantined = true\nallow_public_release = false\n',
        encoding="utf-8",
    )
    (priv_pack / "experiences" / "EXP-007.md").write_text("# Private lesson\n", encoding="utf-8")
    rep_priv = run_publish_audit(priv_pack, strict=True, require_allowlist=False)
    assert rep_priv.passed is False
    assert any(f.rule_id == "QUARANTINE-LOCK-001" for f in rep_priv.findings)
    assert not any(f.rule_id == "PRIV-EXP-001" for f in rep_priv.findings)

    # 4. Private fleet listing 'okf' preserves bare OKF protocol prose while blocking pack package names.
    fleet_yaml = tmp_path / "packs-private-fleet.factory.yaml"
    fleet_yaml.write_text("metadata:\n  repos:\n    - okf\n", encoding="utf-8")

    okf_prose_repo = tmp_path / "okf-prose-repo"
    okf_prose_repo.mkdir()
    (okf_prose_repo / "README.md").write_text("Uses OKF v0.3 frontmatter schema.\n", encoding="utf-8")
    rep_prose = run_publish_audit(
        okf_prose_repo,
        strict=True,
        require_allowlist=False,
        private_fleet_path=fleet_yaml,
    )
    assert rep_prose.passed is True, rep_prose.findings

    okf_pkg_repo = tmp_path / "okf-pkg-repo"
    okf_pkg_repo.mkdir()
    pkg_tok = "_".join(("tqr", "domain", "okf"))
    (okf_pkg_repo / "README.md").write_text(f"References {pkg_tok} package.\n", encoding="utf-8")
    rep_pkg = run_publish_audit(
        okf_pkg_repo,
        strict=True,
        require_allowlist=False,
        private_fleet_path=fleet_yaml,
    )
    assert rep_pkg.passed is False
    assert any(f.rule_id == "PRIV-TOKEN" for f in rep_pkg.findings)

    # 5. Private fleet listing 'directives' preserves English prose "control directives" while blocking tqr_domain_directives.
    dir_fleet_yaml = tmp_path / "packs-private-fleet-directives.factory.yaml"
    dir_fleet_yaml.write_text("metadata:\n  repos:\n    - directives\n", encoding="utf-8")

    dir_prose_repo = tmp_path / "dir-prose-repo"
    dir_prose_repo.mkdir()
    (dir_prose_repo / "README.md").write_text("Uses control directives for agent prompts.\n", encoding="utf-8")
    rep_dir_prose = run_publish_audit(
        dir_prose_repo,
        strict=True,
        require_allowlist=False,
        private_fleet_path=dir_fleet_yaml,
    )
    assert rep_dir_prose.passed is True, rep_dir_prose.findings

    dir_pkg_repo = tmp_path / "dir-pkg-repo"
    dir_pkg_repo.mkdir()
    dir_pkg_tok = "_".join(("tqr", "domain", "directives"))
    (dir_pkg_repo / "README.md").write_text(f"References {dir_pkg_tok} package.\n", encoding="utf-8")
    rep_dir_pkg = run_publish_audit(
        dir_pkg_repo,
        strict=True,
        require_allowlist=False,
        private_fleet_path=dir_fleet_yaml,
    )
    assert rep_dir_pkg.passed is False
    assert any(f.rule_id == "PRIV-TOKEN" for f in rep_dir_pkg.findings)


def test_okf_v02_v03_stdlib_multiline_self_verify_and_calendar_dates() -> None:
    """P1-5 regression: OKF v0.2/v0.3, stdlib multi-line verified list, date normalization, 9999-99-99."""
    from datetime import UTC, date, datetime

    from tqr.protocols.okf import (
        _fallback_parse_yaml_block,
        validate_okf_document,
        validate_okf_frontmatter,
    )

    # 1. Multi-line list-of-dicts self-verification MUST fail BOTH with PyYAML and without PyYAML.
    self_verify_yaml = "\n".join(
        [
            "okf_version: 0.3",
            "type: Reference",
            "title: Self Verified Spec",
            "status: stable",
            "generated:",
            "  by: human:alice",
            "  at: 2026-01-01T00:00:00Z",
            "verified:",
            "  - by: human:alice",
            "    at: 2026-01-02T00:00:00Z",
            "stale_after: 2027-06-24",
        ]
    )
    self_verify_md = f"---\n{self_verify_yaml}\n---\n# Body\n"

    res_full = validate_okf_document(self_verify_md)
    assert res_full.valid is False
    assert any("author != verifier" in err for err in res_full.errors)

    parsed_stdlib = _fallback_parse_yaml_block(self_verify_yaml)
    assert isinstance(parsed_stdlib["verified"], list)
    assert isinstance(parsed_stdlib["verified"][0], dict)
    assert parsed_stdlib["verified"][0]["by"] == "human:alice"
    res_stdlib = validate_okf_frontmatter(parsed_stdlib)
    assert res_stdlib.valid is False
    assert any("author != verifier" in err for err in res_stdlib.errors)

    # 2. Unquoted ISO timestamps/dates normalized cleanly from PyYAML datetime/date objects.
    valid_unquoted_md = self_verify_md.replace("  - by: human:alice", "  - by: human:bob")
    res_valid = validate_okf_document(valid_unquoted_md)
    assert res_valid.valid is True, res_valid.errors
    assert res_valid.frontmatter["okf_version"] == "0.3"
    assert res_valid.frontmatter["generated"]["at"] == "2026-01-01T00:00:00Z"
    assert res_valid.frontmatter["stale_after"] == "2027-06-24"

    # Direct datetime.date / datetime.datetime normalization in validate_okf_frontmatter.
    res_dt = validate_okf_frontmatter(
        {
            "okf_version": "0.2",
            "type": "Standard",
            "title": "Date Object Normalization",
            "status": "review",
            "generated": {
                "by": "agent:builder",
                "at": datetime(2026, 12, 25, 9, 0, 0, tzinfo=UTC),
            },
            "verified": [
                {
                    "by": "agent:verifier",
                    "at": datetime(2026, 12, 25, 9, 5, 0, tzinfo=UTC),
                }
            ],
            "stale_after": date(2027, 6, 25),
        }
    )
    assert res_dt.valid is True, res_dt.errors

    # 3. OKF v0.2 and v0.3 bundle root frontmatter support + invalid version rejection.
    for ver in ("0.2", "0.3"):
        res_bundle = validate_okf_frontmatter(
            {
                "okf_version": ver,
                "title": "Knowledge Bundle Root",
                "description": "Root index for OKF bundle",
                "license": "MIT",
            }
        )
        assert res_bundle.valid is True, res_bundle.errors

    res_bad_ver = validate_okf_frontmatter(
        {
            "okf_version": "0.9",
            "type": "Reference",
            "title": "Bad Version",
            "status": "draft",
            "generated": {"by": "agent:a", "at": "2026-12-25T00:00:00Z"},
        }
    )
    assert res_bad_ver.valid is False
    assert any("Unsupported okf_version" in err for err in res_bad_ver.errors)

    # 4. Invalid ISO calendar dates (9999-99-99, 2026-02-30) MUST be rejected.
    for bad_date in ("9999-99-99", "2026-02-30"):
        res_bad_date = validate_okf_frontmatter(
            {
                "type": "Reference",
                "title": "Impossible Calendar Date",
                "status": "draft",
                "generated": {"by": "agent:a", "at": "2026-12-25T00:00:00Z"},
                "stale_after": bad_date,
            }
        )
        assert res_bad_date.valid is False
        assert any("YYYY-MM-DD" in err for err in res_bad_date.errors)


def test_tx_batch_rust_and_python_parity_noop_skip_and_wal_truncate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Rust Opcode 13 and Python fallback parity, no-op mtime preservation, and WAL O(1) rollback."""
    import time

    from tqr.installer.planner import _append_agy_plugin_bundle_actions

    for label, force_py in (("rust", "0"), ("python", "1")):
        monkeypatch.setenv("TQR_FORCE_PY_KERNEL", force_py)
        root = tmp_path / f"case_{label}"
        cfg_dir = root / "cfg"
        state_dir = root / "state"
        work_dir = root / "work"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "config.toml").write_text('schema_version = "1.0"\n', encoding="utf-8")
        src_copy = root / "src.txt"
        src_copy.write_text("copied-payload\n", encoding="utf-8")
        stale_file = work_dir / "stale.tmp"
        work_dir.mkdir(parents=True)
        stale_file.write_text("remove-me", encoding="utf-8")

        f_main = work_dir / "sub" / "doc.md"
        f_json = work_dir / "cfg.json"
        f_block = work_dir / "shell.rc"
        f_copy = work_dir / "copied.txt"
        f_link = work_dir / "latest.md"

        plan = ExecutionPlan(
            operation="adapt",
            slug="tqr",
            display_name="TQR",
            config_dir=cfg_dir,
            state_dir=state_dir,
        )
        plan.add(PlanAction(kind="mkdir", target=work_dir / "empty_dir", mode=0o755, description="mkdir"))
        plan.add(PlanAction(kind="write_file", target=f_main, content="alpha\n", mode=0o644, description="write"))
        plan.add(PlanAction(kind="merge_json", target=f_json, content='{"ok":true}\n', mode=0o644, description="json"))
        plan.add(
            PlanAction(
                kind="merge_block",
                target=f_block,
                content="# block\n",
                mode=0o644,
                description="block",
                metadata={"slug": "tqr"},
            )
        )
        plan.add(PlanAction(kind="copy_file", target=f_copy, source=src_copy, mode=0o644, description="copy"))
        plan.add(PlanAction(kind="symlink", target=f_link, link_target="sub/doc.md", description="link"))
        plan.add(PlanAction(kind="remove_file", target=stale_file, description="rm"))

        engine = TransactionEngine(state_dir=state_dir, config_dir=cfg_dir)
        res1 = engine.execute(plan, dry_run=False, create_generation=False)
        assert res1.committed is True, res1.error
        assert res1.actions_executed == 7
        assert f_main.read_text(encoding="utf-8") == "alpha\n"
        assert f_copy.read_text(encoding="utf-8") == "copied-payload\n"
        assert f_link.is_symlink() and os.readlink(f_link) == "sub/doc.md"
        assert not stale_file.exists()

        wal_ok, wal_errs = verify_wal_chain(state_dir / "wal.jsonl")
        assert wal_ok is True, f"{label} WAL invalid: {wal_errs}"

        # Second identical run must skip unchanged writes and preserve exact st_mtime_ns.
        orig_mtime_ns = f_main.stat().st_mtime_ns
        time.sleep(0.02)
        res2 = engine.execute(plan, dry_run=False, create_generation=False)
        assert res2.committed is True, res2.error
        assert f_main.stat().st_mtime_ns == orig_mtime_ns
        wal_ok2, wal_errs2 = verify_wal_chain(state_dir / "wal.jsonl")
        assert wal_ok2 is True, f"{label} WAL invalid after no-op run: {wal_errs2}"

        # Rollback on fail_at_step must truncate wal.jsonl back to exact pre-tx byte length.
        wal_path = state_dir / "wal.jsonl"
        pre_wal_bytes = wal_path.stat().st_size
        fail_plan = ExecutionPlan(
            operation="adapt",
            slug="tqr",
            display_name="TQR",
            config_dir=cfg_dir,
            state_dir=state_dir,
        )
        fail_plan.add(PlanAction(kind="write_file", target=f_main, content="mutated\n", mode=0o644, description="mut"))
        fail_plan.add(PlanAction(kind="write_file", target=work_dir / "second.md", content="x\n", mode=0o644, description="s2"))
        res_fail = engine.execute(fail_plan, dry_run=False, fail_at_step=2, create_generation=False)
        assert res_fail.committed is False
        assert res_fail.rolled_back is True
        assert f_main.read_text(encoding="utf-8") == "alpha\n"
        assert wal_path.stat().st_size == pre_wal_bytes
        wal_ok3, wal_errs3 = verify_wal_chain(wal_path)
        assert wal_ok3 is True, f"{label} WAL invalid after rollback: {wal_errs3}"

    # Verify agy-plugin bundle_dirs deduplication when live plugin path symlinks to staged_plugin_dir.
    dedup_root = tmp_path / "dedup_agy"
    host_root = dedup_root / "home"
    data_dir = dedup_root / "data"
    staged_dir = data_dir / "host-adapters" / "agy-plugin" / "tqr"
    live_dir = host_root / ".gemini" / "config" / "plugins" / "tqr"
    staged_dir.mkdir(parents=True)
    live_dir.parent.mkdir(parents=True)
    os.symlink(staged_dir, live_dir)
    p_dedup = ExecutionPlan(
        operation="adapt",
        slug="tqr",
        display_name="TQR",
        config_dir=dedup_root / "cfg",
        state_dir=dedup_root / "state",
    )
    _append_agy_plugin_bundle_actions(
        p_dedup,
        slug="tqr",
        display_name="TQR",
        mcp_server_name="tqr-mcp",
        mcp_entry={"command": "tqr-mcp", "args": []},
        hook_cmd="tqr-hook",
        max_chars=8000,
        resolved_host_root=host_root,
        data_dir=data_dir,
        skills_dir=data_dir / "skills",
        apply_live_hosts=True,
        skill_contents=[("demo/SKILL.md", "---\nname: demo\ndescription: Demo\n---\nBody\n")],
        rule_contents=[],
        agent_contents=[],
    )
    plugin_json_actions = [a for a in p_dedup.actions if a.target.name == "plugin.json"]
    assert len(plugin_json_actions) == 1
    assert plugin_json_actions[0].target == staged_dir / "plugin.json"
