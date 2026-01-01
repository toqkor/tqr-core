"""Comprehensive coverage and edge-case tests for identity, config, lifecycle, and plugin manager."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import tomllib
import unittest
import zipfile
from pathlib import Path
from typing import Any
from unittest import mock

from tqr.config import (
    DEFAULT_LOOPBACK_HOST,
    TqrConfig,
    _apply_profile_overlay,
    _fallback_validate_documents,
    _upgrade_schema_forward_compat,
    _validate_with_jsonschema,
    is_secret_config_relpath,
    iter_declarative_config_files,
    load_config,
    validate_config_dir,
)
from tqr.identity import (
    DEFAULT_PACK_PROTOCOL,
    BrandProfile,
    default_accepted_protocols,
    load_brand_profile,
    resolve_default_config_dir,
    validate_slug,
)
from tqr.installer.planner import (
    render_config_schema_json,
    render_config_toml,
    render_identity_toml,
)
from tqr.installer.preflight import PlatformInfo, detect_platform
from tqr.installer.presets import InstallerSelection, default_paths_for_slug
from tqr.lifecycle.generations import (
    _update_profile_section_toml,
    create_backup_snapshot,
    get_current_generation,
    list_backups,
    list_generations,
    next_generation_id,
    rollback_generation,
    switch_profile,
    verify_generation_merkle,
)
from tqr.lifecycle.publish_audit import (
    _is_forbidden_pack_dependency,
    _is_forbidden_pack_import,
    _is_high_entropy_secret,
    _is_within_root,
    _iter_scannable_files,
    _load_digests_file,
    _normalize_binary_extensions,
    _normalize_digest_map,
    _normalize_prohibited_suffixes,
    _parse_fleet_repos_yaml,
    _parse_yaml_quarantine_flags,
    _shannon_entropy,
    load_private_fleet_digests,
    run_publish_audit,
)
from tqr.lifecycle.relocate_rebrand import (
    _replace_toml_string_key,
    rebrand,
    relocate_paths,
)
from tqr.lifecycle.transactions import (
    GENESIS_HASH,
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
    TransactionResult,
    _collect_config_merkle_entries,
    _is_within_path,
    _next_generation_number,
    _read_wal_tail,
    append_wal_entry,
    atomic_symlink,
    atomic_write_bytes,
    compute_merkle_root,
    sha256_file,
    transaction_lock,
    verify_wal_chain,
)
from tqr.plugins import manager as pm
from tqr.plugins.manager import (
    activate_plugin,
    deactivate_plugin,
    discover_catalog,
    install_plugin,
    list_plugins,
    preflight_verify_plugin,
    search_catalog,
    uninstall_plugin,
    update_plugin,
)
from tqr.sdk.hookspecs import hookimpl
from tqr.sdk.pack_manifest import PackInfo
from tqr.sdk.registry import PackRegistry


def _make_workspace(
    root: Path,
    *,
    slug: str = "demo",
    display_name: str = "DEMO",
    profile: str = "default",
    with_schema: bool = True,
    extra_config_toml: str = "",
) -> tuple[Path, TqrConfig]:
    """Create an isolated Flat-XDG workspace for clean-room testing."""
    home = root / "home"
    paths = default_paths_for_slug(slug, home=home)
    cfg_dir = Path(paths["config_dir"])
    data_dir = Path(paths["data_dir"])
    state_dir = Path(paths["state_dir"])
    cache_dir = Path(paths["cache_dir"])
    packs_dir = Path(paths["packs_dir"])

    for directory in (
        cfg_dir / "conf.d",
        cfg_dir / "profiles",
        cfg_dir / "secrets",
        data_dir / "workflows",
        data_dir / "vaults",
        state_dir / "generations",
        state_dir / "logs",
        cache_dir,
        Path(paths["core_dir"]),
        Path(paths["genesis_dir"]),
        packs_dir / "batteries",
        packs_dir / "public",
        packs_dir / "private",
        home / ".ai",
    ):
        directory.mkdir(parents=True, exist_ok=True)

    selection = InstallerSelection(
        slug=slug,
        display_name=display_name,
        preset="custom",
        batteries=(),
        active_profile=profile,
        legacy_ai_path=str(home / ".ai"),
        paths=paths,
    )
    platform = detect_platform()
    (cfg_dir / "identity.toml").write_text(render_identity_toml(selection), encoding="utf-8")
    if with_schema:
        (cfg_dir / "config.schema.json").write_text(render_config_schema_json(), encoding="utf-8")
    cfg_text = render_config_toml(selection, platform)
    if extra_config_toml:
        cfg_text = cfg_text.rstrip() + "\n\n" + extra_config_toml.strip() + "\n"
    (cfg_dir / "config.toml").write_text(cfg_text, encoding="utf-8")
    (cfg_dir / "secrets" / "credentials.env").write_text("# empty\n", encoding="utf-8")
    return cfg_dir, load_config(config_dir=cfg_dir, profile=profile)


def _write_plugin(
    target_dir: Path,
    *,
    name: str = "alpha-plugin",
    version: str = "1.0.0",
    tier: str = "public",
    requires_core: str | None = None,
    core_api_range: str | None = None,
    depends_on: list[str] | None = None,
    module_name: str | None = None,
    py_body: str | None = None,
    hooks_json_content: str | None = None,
    hooks_sub_content: str | None = None,
    fail_hook: str | None = None,
    extra_toml: str = "",
) -> Path:
    """Create a synthetic HarnessPack plugin directory on disk."""
    target_dir.mkdir(parents=True, exist_ok=True)
    mod_name = module_name or f"{name.replace('-', '_')}_mod"
    lines = [
        'pack_protocol = "harness-pack/v1.1"',
        f'name = "{name}"',
        f'version = "{version}"',
        f'tier = "{tier}"',
        f'entry_module = "{mod_name}:AlphaPlugin"',
        f'description = "Synthetic plugin {name} v{version}"',
    ]
    if tier == "private":
        lines.append("private_quarantined = true")
        lines.append("allow_public_release = false")
    else:
        lines.append("private_quarantined = false")
        lines.append("allow_public_release = true")
    if requires_core:
        lines.append(f'requires_core = "{requires_core}"')
    if core_api_range:
        lines.append(f'core_api_range = "{core_api_range}"')
    if depends_on:
        deps_str = ", ".join(json.dumps(item) for item in depends_on)
        lines.append(f"depends_on = [{deps_str}]")
    if extra_toml:
        lines.append(extra_toml.strip())
    (target_dir / "pack.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    if py_body is None:
        fail_literal = repr(fail_hook)
        py_body = textwrap.dedent(
            f'''\
            from __future__ import annotations
            import json
            from pathlib import Path
            from typing import Any
            from tqr.sdk.hookspecs import hookimpl

            FAIL_HOOK = {fail_literal}

            class AlphaPlugin:
                def _log(self, config: Any, event: str, pack_info: Any) -> dict[str, Any]:
                    if FAIL_HOOK == event:
                        raise RuntimeError(f"Simulated failure in {{event}}")
                    if config is not None:
                        sdir = Path(config.state_dir) / "{name}"
                        sdir.mkdir(parents=True, exist_ok=True)
                        with (sdir / "events.jsonl").open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps({{"event": event, "version": "{version}"}}) + "\\n")
                    return {{"event": event, "version": "{version}"}}

                @hookimpl
                def register_plugin_lifecycle(self) -> dict[str, Any]:
                    return {{
                        "on_install": lambda config, pack_info: self._log(config, "on_install", pack_info),
                        "on_activate": lambda config, pack_info: self._log(config, "on_activate", pack_info),
                        "on_update": lambda config, pack_info: self._log(config, "on_update", pack_info),
                        "on_deactivate": lambda config, pack_info: self._log(config, "on_deactivate", pack_info),
                        "on_uninstall": lambda config, pack_info: self._log(config, "on_uninstall", pack_info),
                    }}
            '''
        )
    (target_dir / f"{mod_name}.py").write_text(py_body, encoding="utf-8")

    if hooks_json_content is not None:
        (target_dir / "hooks.json").write_text(hooks_json_content, encoding="utf-8")
    if hooks_sub_content is not None:
        hooks_dir = target_dir / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (hooks_dir / "custom.json").write_text(hooks_sub_content, encoding="utf-8")
    return target_dir


def _git_env(repo: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Demo Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Demo Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }


def _run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=_git_env(repo),
        check=True,
    )


def _init_git_repo(repo_dir: Path) -> str:
    """Initialize a local git repository and commit all files, returning HEAD sha."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-b", "main", str(repo_dir)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=_git_env(repo_dir),
        check=True,
    )
    _run_git(repo_dir, "config", "user.name", "Demo Tester")
    _run_git(repo_dir, "config", "user.email", "tester@example.com")
    _run_git(repo_dir, "config", "commit.gpgsign", "false")
    _run_git(repo_dir, "add", "-A")
    _run_git(repo_dir, "commit", "-m", "initial commit")
    return _run_git(repo_dir, "rev-parse", "HEAD").stdout.strip()


class TestIdentityEdgeCases(unittest.TestCase):
    """Edge-case coverage for tqr.identity."""

    def test_validate_slug_and_brand_profile_guards(self) -> None:
        self.assertEqual(validate_slug("alpha-1"), "alpha-1")
        for bad_slug in ("", "A", "1abc", "UPPER", "has_underscore", "a" * 25, 123):
            with self.assertRaises(ValueError):
                validate_slug(bad_slug)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            BrandProfile(display_name="")
        with self.assertRaises(ValueError):
            BrandProfile(display_name="X" * 65)
        with self.assertRaises(ValueError):
            BrandProfile(env_prefix="bad-lower")
        with self.assertRaises(ValueError):
            BrandProfile(mode="unsupported-mode")
        with self.assertRaises(ValueError):
            BrandProfile(pack_protocol="custom-pack/v9")
        with self.assertRaises(ValueError):
            BrandProfile(accepted_protocols=(DEFAULT_PACK_PROTOCOL, "INVALID PROTO"))
        with self.assertRaises(ValueError):
            BrandProfile(accepted_protocols=("demo-pack/v1",))

        # Empty accepted_protocols falls back to default_accepted_protocols(slug).
        bp = BrandProfile(slug="demo", env_prefix="DEMO", cli_binary="demo", accepted_protocols=())
        self.assertEqual(bp.accepted_protocols, default_accepted_protocols("demo"))
        self.assertEqual(bp.mcp_server_name, "demo-mcp")
        self.assertEqual(bp.hook_binary_name, "demo-hook")
        self.assertEqual(bp.plugin_namespace, "demo")
        self.assertEqual(bp.env_var("profile"), "DEMO_PROFILE")

        toml_dict = bp.to_toml_dict()
        self.assertEqual(toml_dict["schema_version"], "1.0")
        self.assertEqual(toml_dict["framework"]["slug"], "demo")

        derived = BrandProfile.for_slug("nova-ops", display_name="Nova Ops", mode="independent-fork")
        self.assertEqual(derived.env_prefix, "NOVA_OPS")
        self.assertEqual(derived.display_name, "Nova Ops")

    def test_resolve_default_config_dir_and_load_brand_profile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            custom_dir = tmp / "custom-cfg"
            xdg_dir = tmp / "xdg-cfg"

            with mock.patch.dict(
                os.environ,
                {"ALPHA_CONFIG_DIR": str(custom_dir)},
                clear=False,
            ):
                self.assertEqual(resolve_default_config_dir("alpha"), custom_dir)

            env_clean = {
                k: v
                for k, v in os.environ.items()
                if k not in ("ALPHA_CONFIG_DIR", "HARNESS_CONFIG_DIR", "XDG_CONFIG_HOME")
            }
            env_clean["HARNESS_CONFIG_DIR"] = str(custom_dir)
            with mock.patch.dict(os.environ, env_clean, clear=True):
                self.assertEqual(resolve_default_config_dir("alpha"), custom_dir)

            env_clean.pop("HARNESS_CONFIG_DIR", None)
            env_clean["XDG_CONFIG_HOME"] = str(xdg_dir)
            with mock.patch.dict(os.environ, env_clean, clear=True):
                self.assertEqual(resolve_default_config_dir("alpha"), xdg_dir / "alpha")

            # Missing identity.toml falls back to clean-room default BrandProfile.
            missing_dir = tmp / "missing"
            self.assertEqual(load_brand_profile(missing_dir).slug, "tqr")

            # Corrupt TOML raises TOMLDecodeError.
            bad_toml_dir = tmp / "bad-toml"
            bad_toml_dir.mkdir()
            (bad_toml_dir / "identity.toml").write_text("slug = [unterminated\n", encoding="utf-8")
            with self.assertRaises(tomllib.TOMLDecodeError):
                load_brand_profile(bad_toml_dir)

            # Non-list accepted_protocols raises ValueError.
            bad_proto_dir = tmp / "bad-proto"
            bad_proto_dir.mkdir()
            (bad_proto_dir / "identity.toml").write_text(
                '[framework]\nslug = "demo"\naccepted_protocols = "harness-pack/v1"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_brand_profile(bad_proto_dir)

            # Flat TOML without [framework] table loads cleanly.
            flat_dir = tmp / "flat-id"
            flat_dir.mkdir()
            (flat_dir / "identity.toml").write_text('slug = "nova"\n', encoding="utf-8")
            loaded = load_brand_profile(flat_dir)
            self.assertEqual(loaded.slug, "nova")
            self.assertEqual(loaded.env_prefix, "NOVA")


class TestConfigLoaderAndValidator(unittest.TestCase):
    """Comprehensive tests for tqr.config loading, merging, properties, and validation."""

    def test_secret_relpath_and_iter_declarative_files(self) -> None:
        self.assertTrue(is_secret_config_relpath("secrets/api.env"))
        self.assertTrue(is_secret_config_relpath("secrets\\creds.toml"))
        self.assertTrue(is_secret_config_relpath("nested/token.key"))
        self.assertTrue(is_secret_config_relpath("tls.pem"))
        self.assertTrue(is_secret_config_relpath("local.env"))
        self.assertFalse(is_secret_config_relpath("conf.d/10-main.toml"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(iter_declarative_config_files(root / "nonexistent"), [])

            cfg_dir = root / "cfg"
            (cfg_dir / "conf.d").mkdir(parents=True)
            (cfg_dir / "profiles").mkdir(parents=True)
            (cfg_dir / "secrets").mkdir(parents=True)
            (cfg_dir / "config.toml").write_text('schema_version = "1.0"\n', encoding="utf-8")
            (cfg_dir / "extra.toml").write_text("a = 1\n", encoding="utf-8")
            (cfg_dir / "conf.d" / "10-a.toml").write_text("b = 2\n", encoding="utf-8")
            (cfg_dir / "profiles" / "default.toml").write_text("c = 3\n", encoding="utf-8")
            (cfg_dir / "secrets" / "hidden.toml").write_text("d = 4\n", encoding="utf-8")
            os.symlink(cfg_dir / "config.toml", cfg_dir / "link.toml")

            rels = [p.relative_to(cfg_dir).as_posix() for p in iter_declarative_config_files(cfg_dir)]
            self.assertIn("config.toml", rels)
            self.assertIn("extra.toml", rels)
            self.assertIn("conf.d/10-a.toml", rels)
            self.assertIn("profiles/default.toml", rels)
            self.assertNotIn("link.toml", rels)
            self.assertNotIn("secrets/hidden.toml", rels)

    def test_conf_d_lexical_merge_profiles_env_and_properties(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, _ = _make_workspace(root, slug="demo")

            # Lexical conf.d merge: 02 overrides 01.
            (cfg_dir / "conf.d" / "01-base.toml").write_text(
                '[server]\nport = 8120\n[custom]\nflag = "first"\n',
                encoding="utf-8",
            )
            (cfg_dir / "conf.d" / "02-override.toml").write_text(
                '[server]\nport = 8130\n[custom]\nflag = "second"\n',
                encoding="utf-8",
            )
            (cfg_dir / "profiles" / "work-clean.toml").write_text(
                'schema_version = "1.0"\n'
                "top_scalar = 42\n"
                '[profile]\nmode = "modular"\npreserve_legacy_ai = true\n'
                '[server]\nbind_host = "::1"\n',
                encoding="utf-8",
            )

            with mock.patch.dict(
                os.environ,
                {
                    "DEMO_PROFILE": "work-clean",
                    "XDG_DATA_HOME": str(root / "xdg-data"),
                    "XDG_STATE_HOME": str(root / "xdg-state"),
                    "XDG_CACHE_HOME": str(root / "xdg-cache"),
                },
                clear=False,
            ):
                cfg = load_config(config_dir=cfg_dir)

            self.assertEqual(cfg.active_profile, "work-clean")
            self.assertEqual(cfg.server_port, 8130)
            self.assertEqual(cfg.server_host, "::1")
            self.assertEqual(cfg.raw["custom"]["flag"], "second")
            self.assertEqual(cfg.raw["top_scalar"], 42)
            self.assertIn("identity", cfg.to_dict())

            # Test property fallbacks: missing packs_dir, explicit maintenance_dir, custom subdirs, IPv6 server_base_url.
            cfg.raw["paths"].pop("packs_dir", None)
            self.assertEqual(cfg.packs_dir, cfg.umbrella_src_dir / "demo-packs")
            cfg.raw["paths"]["maintenance_dir"] = str(root / "maint-custom")
            self.assertEqual(cfg.maintenance_dir, root / "maint-custom")
            cfg.raw["paths"].pop("maintenance_dir")
            self.assertEqual(cfg.maintenance_dir, cfg.umbrella_src_dir / "demo-maintenance")

            custom_plugins = root / "custom-plugins"
            cfg.raw["paths"]["plugins_dir"] = str(custom_plugins)
            self.assertEqual(cfg.plugins_dir, custom_plugins)
            cfg.raw["paths"].pop("skills_dir", None)
            self.assertEqual(cfg.skills_dir, cfg.data_dir / "skills")
            self.assertEqual(cfg.rules_dir, cfg.data_dir / "rules")
            self.assertEqual(cfg.workflows_dir, cfg.data_dir / "workflows")
            self.assertEqual(cfg.indexes_dir, cfg.data_dir / "indexes")
            self.assertEqual(cfg.vaults_dir, cfg.data_dir / "vaults")
            self.assertEqual(cfg.max_hook_chars, 8000)

            cfg.raw["server"].pop("base_url", None)
            self.assertEqual(cfg.server_base_url, "http://[::1]:8130")
            cfg.server_host = DEFAULT_LOOPBACK_HOST
            self.assertEqual(cfg.server_base_url, f"http://{DEFAULT_LOOPBACK_HOST}:8130")

            # Also verify zero-file defaults with XDG env vars.
            with mock.patch.dict(
                os.environ,
                {
                    "XDG_DATA_HOME": str(root / "xdg-data"),
                    "XDG_STATE_HOME": str(root / "xdg-state"),
                    "XDG_CACHE_HOME": str(root / "xdg-cache"),
                },
                clear=False,
            ):
                default_cfg = load_config(config_dir=root / "zero-files")
                self.assertEqual(default_cfg.data_dir, root / "xdg-data" / "tqr")

            # Direct _apply_profile_overlay check for non-dict value.
            overlaid = _apply_profile_overlay({"profile": {}}, {"extra_list": [1, 2]}, "minimal")
            self.assertEqual(overlaid["extra_list"], [1, 2])
            self.assertEqual(overlaid["profile"]["active"], "minimal")

    def test_validate_config_dir_all_error_paths_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Non-existent dir.
            errs = validate_config_dir(root / "missing")
            self.assertTrue(any("does not exist" in e for e in errs))

            # Missing required files.
            empty_dir = root / "empty"
            empty_dir.mkdir()
            errs = validate_config_dir(empty_dir)
            self.assertTrue(any("identity.toml" in e for e in errs))
            self.assertTrue(any("config.toml" in e for e in errs))

            # Malformed identity.toml, config.toml, conf.d, profiles.
            bad_dir = root / "bad-toml"
            (bad_dir / "conf.d").mkdir(parents=True)
            (bad_dir / "profiles").mkdir(parents=True)
            (bad_dir / "identity.toml").write_text("bad = [\n", encoding="utf-8")
            (bad_dir / "config.toml").write_text("bad = [\n", encoding="utf-8")
            (bad_dir / "conf.d" / "01-bad.toml").write_text("bad = [\n", encoding="utf-8")
            (bad_dir / "profiles" / "bad.toml").write_text("bad = [\n", encoding="utf-8")
            errs = validate_config_dir(bad_dir)
            self.assertTrue(any("identity.toml" in e for e in errs))
            self.assertTrue(any("config.toml" in e for e in errs))
            self.assertTrue(any("conf.d/01-bad.toml" in e for e in errs))
            self.assertTrue(any("profiles/bad.toml" in e for e in errs))

            # Malformed config.schema.json (non-dict and syntax error) + schema without $defs.
            cfg_dir, _ = _make_workspace(root / "ws1", slug="demo", with_schema=True)
            (cfg_dir / "conf.d" / "01-good.toml").write_text("[server]\nport = 8020\n", encoding="utf-8")
            (cfg_dir / "profiles" / "ok.toml").write_text("[profile]\nmode = \"modular\"\n", encoding="utf-8")
            self.assertEqual(validate_config_dir(cfg_dir), [])

            (cfg_dir / "config.schema.json").write_text("[]", encoding="utf-8")
            errs = validate_config_dir(cfg_dir)
            self.assertTrue(any("root JSON value must be an object" in e for e in errs))

            (cfg_dir / "config.schema.json").write_text("{invalid", encoding="utf-8")
            errs = validate_config_dir(cfg_dir)
            self.assertTrue(any("Failed to parse config.schema.json" in e for e in errs))

            # Schema without $defs triggers both _validate_with_jsonschema(no $defs) and fallback validator.
            (cfg_dir / "config.schema.json").write_text('{"type": "object"}', encoding="utf-8")
            self.assertEqual(validate_config_dir(cfg_dir), [])

            # Simulate jsonschema ImportError -> pure-Python fallback path.
            with mock.patch.dict(sys.modules, {"jsonschema": None}):
                self.assertEqual(validate_config_dir(cfg_dir), [])

            # Exercise _upgrade_schema_forward_compat on an older v2.1 schema missing newer enums/sections.
            old_schema: dict[str, Any] = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {
                    "ProfileConfig": {
                        "type": "object",
                        "properties": {
                            "active": {"type": "string", "enum": ["default", "minimal"]},
                            "available": {
                                "type": "array",
                                "items": {"type": "string", "enum": ["default"]},
                            },
                        },
                    },
                    "ConfigDocument": {"type": "object", "properties": {}},
                    "EffectiveConfigDocument": {"type": "object", "properties": {}},
                },
            }
            upgraded = _upgrade_schema_forward_compat(old_schema)
            self.assertIn("work-clean", upgraded["$defs"]["ProfileConfig"]["properties"]["active"]["enum"])
            self.assertIn("home-private", upgraded["$defs"]["ProfileConfig"]["properties"]["available"]["items"]["enum"])
            self.assertIn("plugins", upgraded["$defs"]["ConfigDocument"]["properties"])
            self.assertEqual(_upgrade_schema_forward_compat({"type": "object"}), {"type": "object"})

            # Trigger _validate_with_jsonschema error formatting (root and nested paths).
            issues = _validate_with_jsonschema(
                {"type": "object", "required": ["x"], "properties": {"x": {"type": "integer"}}},
                "doc.toml",
                {"x": "not-int"},
            )
            self.assertTrue(any("doc.toml (x)" in msg for msg in issues))
            root_issues = _validate_with_jsonschema({"type": "object", "required": ["x"]}, "doc.toml", {})
            self.assertTrue(any(msg.startswith("doc.toml:") for msg in root_issues))

    def test_fallback_validator_catches_every_invalid_field(self) -> None:
        # Missing tables everywhere.
        errs = _fallback_validate_documents({"schema_version": "0.9"}, {"schema_version": "0.9"})
        self.assertTrue(any("identity.toml: schema_version" in e for e in errs))
        self.assertTrue(any("missing [framework]" in e for e in errs))
        self.assertTrue(any("config.toml: schema_version" in e for e in errs))
        self.assertTrue(any("missing [profile]" in e for e in errs))
        self.assertTrue(any("missing [paths]" in e for e in errs))
        self.assertTrue(any("missing [batteries]" in e for e in errs))
        self.assertTrue(any("missing [server]" in e for e in errs))
        self.assertTrue(any("missing [secrets]" in e for e in errs))

        # Invalid fields inside every section.
        bad_identity: dict[str, Any] = {
            "schema_version": "1.0",
            "framework": {
                "slug": "BAD",
                "cli_binary": "BAD",
                "env_prefix": "bad",
                "mode": "bogus",
                "pack_protocol": "wrong/v1",
                "accepted_protocols": ["demo/v1"],
            },
        }
        bad_config: dict[str, Any] = {
            "schema_version": "1.0",
            "profile": {
                "active": "unknown-prof",
                "preserve_legacy_ai": False,
                "legacy_ai_path": "relative/path",
            },
            "paths": {
                "umbrella_src_dir": "relative",
                "core_dir": "/mnt/c/hot",
                "genesis_dir": "/tmp/a",
                "packs_dir": "/tmp/b",
                "config_dir": "/tmp/c",
                "data_dir": "/tmp/d",
                "state_dir": "/tmp/e",
                "cache_dir": "/tmp/f",
                "plugins_dir": "/tmp/g",
                "skills_dir": "/tmp/h",
                "rules_dir": "/tmp/i",
                "workflows_dir": "/tmp/j",
                "indexes_dir": "/tmp/k",
                "default_pack_install_dir": "/tmp/l",
                "maintenance_dir": "/mnt/d/maint",
                "vaults_dir": "rel-vaults",
                "packs_search_paths": ["/mnt/c/bad-search", "rel-search"],
            },
            "batteries": {
                "preset": "invalid-preset",
                "enabled": ["not-a-battery"],
            },
            "server": {
                "bind_host": "0.0.0.0",
                "port": 80,
            },
            "host_adapters": {
                "max_hook_chars": 99999,
            },
            "secrets": {
                "dir": "wrong",
                "secrets_refs": ["bad/ref.txt"],
            },
            "publish_audit": {
                "extra_binary_extensions": [123],
                "extra_prohibited_suffixes": "not-list",
                "prohibited_digests_files": [None],
            },
            "plugins": {
                "catalogs": [42],
            },
        }
        errs = _fallback_validate_documents(bad_identity, bad_config)
        joined = "\n".join(errs)
        for snippet in (
            "invalid framework.slug",
            "invalid framework.cli_binary",
            "invalid framework.env_prefix",
            "invalid framework.mode",
            "framework.pack_protocol",
            "accepted_protocols must include",
            "invalid profile.active",
            "preserve_legacy_ai must be true",
            "legacy_ai_path must be an absolute path",
            "must be an absolute path",
            "must not reside on /mnt/<drive>",
            "paths.maintenance_dir must not reside on /mnt/<drive>",
            "paths.vaults_dir must be an absolute path",
            "invalid hot-state search path",
            "invalid batteries.preset",
            "invalid battery id",
            "server.bind_host must be loopback",
            "server.port out of range",
            "max_hook_chars must be in 256..8000",
            "secrets.dir must be 'secrets'",
            "invalid secrets_ref",
            "publish_audit.extra_binary_extensions",
            "plugins.catalogs",
        ):
            self.assertIn(snippet, joined)

        # Secondary invalid shapes: invalid entry in accepted_protocols, relative maintenance_dir,
        # empty packs_search_paths, non-list batteries.enabled, empty secrets_refs, non-dict optional sections.
        bad_id2 = {
            "schema_version": "1.0",
            "framework": {
                "slug": "demo",
                "cli_binary": "demo",
                "env_prefix": "DEMO",
                "mode": "standard",
                "pack_protocol": DEFAULT_PACK_PROTOCOL,
                "accepted_protocols": [DEFAULT_PACK_PROTOCOL, "INVALID"],
            },
        }
        bad_cfg2: dict[str, Any] = {
            "schema_version": "1.0",
            "profile": {"active": "default", "preserve_legacy_ai": True, "legacy_ai_path": "/tmp/ai"},
            "paths": {
                "maintenance_dir": "rel/maint",
                "vaults_dir": "/tmp/v",
                "packs_search_paths": [],
            },
            "batteries": {"preset": "custom", "enabled": "not-list"},
            "server": {"bind_host": DEFAULT_LOOPBACK_HOST, "port": True},
            "secrets": {"dir": "secrets", "secrets_refs": []},
            "publish_audit": "not-table",
            "plugins": "not-table",
        }
        errs2 = _fallback_validate_documents(bad_id2, bad_cfg2)
        joined2 = "\n".join(errs2)
        self.assertIn("invalid entry in accepted_protocols", joined2)
        self.assertIn("paths.maintenance_dir must be an absolute path", joined2)
        self.assertIn("packs_search_paths must be a non-empty list", joined2)
        self.assertIn("batteries.enabled must be a list", joined2)
        self.assertIn("server.port out of range", joined2)
        self.assertIn("secrets.secrets_refs must be a non-empty list", joined2)
        self.assertIn("[publish_audit] must be a table", joined2)
        self.assertIn("[plugins] must be a table", joined2)


class TestRelocateAndRebrand(unittest.TestCase):
    """Coverage for tqr.lifecycle.relocate_rebrand."""

    def test_replace_toml_string_key_all_branches(self) -> None:
        # Insert key before next section header.
        raw1 = '[paths]\nother = "/a"\n\n[server]\nport = 8010\n'
        out1 = _replace_toml_string_key(raw1, "paths", "cache_dir", "/b")
        self.assertEqual(tomllib.loads(out1)["paths"]["cache_dir"], "/b")

        # Insert key at EOF while inside target section.
        raw2 = '[paths]\nother = "/a"\n'
        out2 = _replace_toml_string_key(raw2, "paths", "cache_dir", "/c")
        self.assertEqual(tomllib.loads(out2)["paths"]["cache_dir"], "/c")

        # Append missing section entirely.
        raw3 = '[server]\nport = 8010\n'
        out3 = _replace_toml_string_key(raw3, "paths", "cache_dir", "/d")
        self.assertEqual(tomllib.loads(out3)["paths"]["cache_dir"], "/d")

    def test_relocate_paths_validation_move_existing_and_drvfs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root, slug="demo")

            with self.assertRaises(ValueError):
                relocate_paths(cfg_dir, "unsupported_key", root / "dest")

            with self.assertRaises(FileNotFoundError):
                relocate_paths(root / "no-config", "cache_dir", root / "dest")

            # DrvFS rejection on WSL2.
            wsl_platform = PlatformInfo(
                os_name="wsl2",
                arch="x86_64",
                python_version=(3, 14, 0),
                has_git=True,
                has_cargo=False,
                kernel_mode="python-fallback",
                secrets_backend="env_file_0600",
                case_insensitive_fs=False,
                systemd_available=False,
                raw_system="Linux",
            )
            with self.assertRaises(ValueError):
                relocate_paths(cfg_dir, "cache_dir", "/mnt/c/bad-cache", platform=wsl_platform)

            # Dry-run relocate leaves files untouched.
            new_cache = root / "relocated-cache"
            dry = relocate_paths(cfg_dir, "cache_dir", new_cache, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertFalse(new_cache.exists())

            # Real relocate with move_existing=True preserves existing files.
            marker = cfg.cache_dir / "keep.txt"
            marker.write_text("cache-data", encoding="utf-8")
            moved = relocate_paths(cfg_dir, "cache_dir", new_cache, move_existing=True)
            self.assertTrue(moved["committed"])
            self.assertEqual((new_cache / "keep.txt").read_text(encoding="utf-8"), "cache-data")

            # Uncommitted transaction raises RuntimeError.
            fake_fail = TransactionResult(
                tx_id="tx-fail",
                operation="relocate",
                dry_run=False,
                committed=False,
                rolled_back=True,
                generation=None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=None,
                actions_planned=1,
                actions_executed=0,
                preview="",
                error="simulated tx error",
            )
            with (
                mock.patch.object(TransactionEngine, "execute", return_value=fake_fail),
                self.assertRaises(RuntimeError),
            ):
                relocate_paths(cfg_dir, "vaults_dir", root / "new-vaults")

    def test_rebrand_dry_run_migration_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, _ = _make_workspace(root, slug="alpha")

            with self.assertRaises(ValueError):
                rebrand(cfg_dir, "INVALID_SLUG")

            with self.assertRaises(FileNotFoundError):
                rebrand(root / "empty-dir", "beta")

            with self.assertRaises(ValueError):
                rebrand(cfg_dir, "alpha")

            # Add packs.lock, conf.d file + subdir (to skip non-files), remove profiles dir to test missing subdir skip.
            (cfg_dir / "packs.lock").write_text(
                'accepted_protocols = ["harness-pack/v1", "alpha-pack/v1"]\n',
                encoding="utf-8",
            )
            (cfg_dir / "conf.d" / "10-custom.toml").write_text("[custom]\nok = true\n", encoding="utf-8")
            (cfg_dir / "conf.d" / "nested_dir").mkdir()
            shutil.rmtree(cfg_dir / "profiles")

            # Dry-run succeeds without creating target config dir.
            home = root / "home"
            dry = rebrand(cfg_dir, "beta", home=home, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertFalse(Path(dry["new_config_dir"]).exists())

            # Real rebrand commits and creates shims + config.
            res = rebrand(cfg_dir, "beta", new_display_name="BETA", home=home, dry_run=False)
            self.assertTrue(res["committed"])
            self.assertTrue((Path(res["new_config_dir"]) / "identity.toml").is_file())
            self.assertTrue((Path(res["bin_dir"]) / "beta").is_file())

            # Preflight failure on DrvFS home.
            wsl_platform = PlatformInfo(
                os_name="wsl2",
                arch="x86_64",
                python_version=(3, 14, 0),
                has_git=True,
                has_cargo=False,
                kernel_mode="python-fallback",
                secrets_backend="env_file_0600",
                case_insensitive_fs=False,
                systemd_available=False,
                raw_system="Linux",
            )
            with self.assertRaises(ValueError):
                rebrand(cfg_dir, "gamma", home=Path("/mnt/c/home"), platform=wsl_platform)

            # Uncommitted tx error raises RuntimeError.
            fake_fail = TransactionResult(
                tx_id="tx-fail",
                operation="rebrand",
                dry_run=False,
                committed=False,
                rolled_back=True,
                generation=None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=None,
                actions_planned=1,
                actions_executed=0,
                preview="",
                error="simulated rebrand error",
            )
            with (
                mock.patch.object(TransactionEngine, "execute", return_value=fake_fail),
                self.assertRaises(RuntimeError),
            ):
                rebrand(cfg_dir, "gamma", home=home)

            # preserve_legacy_ai = false raises LegacyImmutabilityError.
            cfg_text = (cfg_dir / "config.toml").read_text(encoding="utf-8").replace(
                "preserve_legacy_ai = true", "preserve_legacy_ai = false"
            )
            (cfg_dir / "config.toml").write_text(cfg_text, encoding="utf-8")
            with self.assertRaises(LegacyImmutabilityError):
                rebrand(cfg_dir, "delta", home=home)


class TestTransactionEngineAndWal(unittest.TestCase):
    """Coverage for tqr.lifecycle.transactions WAL, atomic helpers, actions, and rollbacks."""

    def test_wal_verification_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(compute_merkle_root([]), hashlib.sha256(b"").hexdigest())
            self.assertEqual(_next_generation_number(root / "no-state"), 1)
            recs, empty_root = _collect_config_merkle_entries(root / "no-cfg")
            self.assertEqual(recs, [])
            self.assertEqual(empty_root, hashlib.sha256(b"").hexdigest())

            # Missing WAL.
            wal = root / "wal.jsonl"
            ok, errs = verify_wal_chain(wal)
            self.assertFalse(ok)
            self.assertTrue(any("not found" in e for e in errs))

            # Directory as WAL triggers OSError branch.
            wal_dir = root / "wal-dir"
            wal_dir.mkdir()
            ok, errs = verify_wal_chain(wal_dir)
            self.assertFalse(ok)
            self.assertTrue(any("Unable to read WAL" in e for e in errs))

            # Empty WAL.
            wal.write_text("", encoding="utf-8")
            self.assertEqual(_read_wal_tail(wal), (0, GENESIS_HASH))
            ok, errs = verify_wal_chain(wal)
            self.assertFalse(ok)
            self.assertTrue(any("empty" in e for e in errs))

            # Append two valid entries + blank line -> valid.
            e1 = append_wal_entry(wal, tx_id="tx-1", action="TX_BEGIN", target=root)
            e2 = append_wal_entry(wal, tx_id="tx-1", action="TX_COMMIT", target=root)
            with wal.open("a", encoding="utf-8") as fh:
                fh.write("\n")
            ok, errs = verify_wal_chain(wal)
            self.assertTrue(ok, errs)
            self.assertEqual(e2["prev_hash"], e1["entry_hash"])

            # Invalid JSON line.
            bad_json_wal = root / "bad-json.jsonl"
            bad_json_wal.write_text("{not-json\n", encoding="utf-8")
            ok, errs = verify_wal_chain(bad_json_wal)
            self.assertFalse(ok)
            self.assertTrue(any("Invalid JSON" in e for e in errs))

            # Non-object JSON record.
            non_obj_wal = root / "non-obj.jsonl"
            non_obj_wal.write_text("[1, 2, 3]\n", encoding="utf-8")
            ok, errs = verify_wal_chain(non_obj_wal)
            self.assertFalse(ok)
            self.assertTrue(any("Non-object WAL" in e for e in errs))

            # Tampered prev_hash and entry_hash.
            tampered = dict(e1)
            tampered["prev_hash"] = "f" * 64
            tampered["entry_hash"] = "a" * 64
            tampered_wal = root / "tampered.jsonl"
            tampered_wal.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
            ok, errs = verify_wal_chain(tampered_wal)
            self.assertFalse(ok)
            self.assertTrue(any("prev_hash break" in e for e in errs))
            self.assertTrue(any("entry_hash mismatch" in e for e in errs))

    def test_atomic_helpers_reentrant_lock_and_within_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Atomic write & symlink error cleanup when destination is a non-empty directory.
            non_empty = root / "occupied"
            non_empty.mkdir()
            (non_empty / "child.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(OSError):
                atomic_write_bytes(non_empty, b"data")
            with self.assertRaises(OSError):
                atomic_symlink(non_empty, "some-target")
            # Ensure no leftover .tmp files exist.
            self.assertFalse(any(p.name.startswith(".occupied.tmp") for p in root.iterdir()))

            # 3-level re-entrant transaction lock exercises remaining > 0 branch.
            state_dir = root / "state"
            with (
                transaction_lock(state_dir),
                transaction_lock(state_dir),
                transaction_lock(state_dir),
            ):
                self.assertTrue((state_dir / ".tx.lock").exists())

            # _is_within_path via symlink resolving inside protected root.
            guarded = root / "legacy"
            guarded.mkdir()
            inside_file = guarded / "keep.txt"
            inside_file.write_text("precious", encoding="utf-8")
            ext_link = root / "sneaky-link"
            os.symlink(inside_file, ext_link)
            self.assertTrue(_is_within_path(ext_link, guarded))
            with mock.patch("os.path.abspath", side_effect=OSError("boom")):
                self.assertFalse(_is_within_path(ext_link, guarded))

    def test_all_plan_action_kinds_dry_run_rollback_and_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            state_dir = root / "state"
            legacy_dir = root / "legacy-ai"
            cfg_dir.mkdir()
            legacy_dir.mkdir()
            src_copy = root / "src.txt"
            src_copy.write_text("copied-content", encoding="utf-8")
            move_src = root / "to-move"
            move_src.mkdir()
            (move_src / "data.txt").write_text("important", encoding="utf-8")
            rc_file = root / "shell.rc"
            rc_file.write_text(
                "export PATH=$PATH:/usr/local/bin\n"
                "# >>> demo harness managed block >>>\n"
                "export DEMO_HOME=/tmp/demo\n"
                "# <<< demo harness managed block <<<\n"
                "alias ll='ls -la'\n",
                encoding="utf-8",
            )
            to_delete = root / "obsolete.txt"
            to_delete.write_text("bye", encoding="utf-8")

            # LegacyImmutabilityError blocks target and move_path source.
            engine = TransactionEngine(
                state_dir=state_dir,
                config_dir=cfg_dir,
                slug="demo",
                display_name="DEMO",
                legacy_guard_paths=[legacy_dir],
            )
            bad_plan = ExecutionPlan("bad", "demo", "DEMO", cfg_dir, state_dir)
            bad_plan.add(PlanAction(kind="write_file", target=legacy_dir / "x", description="nope", content="x"))
            with self.assertRaises(LegacyImmutabilityError):
                engine.execute(bad_plan)

            bad_move = ExecutionPlan("bad-move", "demo", "DEMO", cfg_dir, state_dir)
            bad_move.add(PlanAction(kind="move_path", target=root / "dst", source=legacy_dir, description="nope"))
            with self.assertRaises(LegacyImmutabilityError):
                engine.execute(bad_move)

            # Full plan covering mkdir, write_file, copy_file, symlink, chmod, merge_json, merge_block,
            # remove_file, move_path, sqlite_exec.
            db_path = root / "app.db"
            plan = ExecutionPlan(
                operation="install",
                slug="demo",
                display_name="DEMO",
                config_dir=cfg_dir,
                state_dir=state_dir,
                metadata={"legacy_snapshot": {"files": 1}},
            )
            plan.add(PlanAction(kind="mkdir", target=root / "sub", mode=0o755, description="Make sub"))
            plan.add(PlanAction(kind="write_file", target=cfg_dir / "config.toml", content='a = "1"\n', mode=0o644, description="Write config"))
            plan.add(PlanAction(kind="copy_file", target=root / "sub" / "copy.txt", source=src_copy, mode=0o644, description="Copy file"))
            plan.add(PlanAction(kind="symlink", target=root / "sub" / "link.txt", link_target="copy.txt", description="Create symlink"))
            plan.add(PlanAction(kind="chmod", target=root / "sub" / "copy.txt", mode=0o600, description="Chmod file"))
            plan.add(PlanAction(kind="merge_json", target=root / "sub" / "m.json", content='{"ok": true}\n', description="Write JSON"))
            plan.add(PlanAction(kind="merge_block", target=rc_file, content=rc_file.read_text(encoding="utf-8"), metadata={"slug": "demo"}, description="Shell block"))
            plan.add(PlanAction(kind="remove_file", target=to_delete, description="Delete obsolete"))
            plan.add(PlanAction(kind="move_path", target=root / "moved-dir", source=move_src, description="Move dir"))
            plan.add(PlanAction(kind="sqlite_exec", target=db_path, content="CREATE TABLE t (id INTEGER); INSERT INTO t VALUES (1);", description="Init DB"))

            # Verify serialization and dry-run parity.
            plan_dict = plan.to_dict()
            self.assertEqual(plan_dict["action_count"], 10)
            dry_res = engine.execute(plan, dry_run=True)
            self.assertTrue(dry_res.dry_run)
            self.assertFalse(dry_res.committed)
            self.assertEqual(dry_res.to_dict()["actions_planned"], 10)
            self.assertTrue(to_delete.exists())

            # Test doctor_check failure -> full rollback including move_path reversal.
            doc_fail = engine.execute(plan, doctor_check=lambda: ["health check failed"])
            self.assertFalse(doc_fail.committed)
            self.assertTrue(doc_fail.rolled_back)
            self.assertIn("health check failed", doc_fail.error or "")
            self.assertTrue(move_src.exists())
            self.assertFalse((root / "moved-dir").exists())
            self.assertTrue(to_delete.exists())

            # Test post-action staging failure (fail_at_step > len(actions)).
            post_fail = engine.execute(plan, fail_at_step=99)
            self.assertFalse(post_fail.committed)
            self.assertTrue(post_fail.rolled_back)
            self.assertTrue(move_src.exists())

            # Execute plan for real.
            ok_res = engine.execute(plan, create_generation=True)
            self.assertTrue(ok_res.committed)
            self.assertTrue((root / "moved-dir" / "data.txt").is_file())
            self.assertFalse(to_delete.exists())
            with sqlite3.connect(str(db_path)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM t").fetchone()[0], 1)

            # Second install preserves legacy_snapshot from existing install-receipt.json.
            plan2 = ExecutionPlan("install", "demo", "DEMO", cfg_dir, state_dir)
            plan2.add(PlanAction(kind="write_file", target=cfg_dir / "note.txt", content="v2\n", description="Write note"))
            ok_res2 = engine.execute(plan2, create_generation=True)
            self.assertTrue(ok_res2.committed)
            receipt_data = json.loads((state_dir / "install-receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt_data.get("legacy_snapshot"), {"files": 1})

            # Non-install operation with create_generation=False uses fallback tx-receipts path.
            plan_nogen = ExecutionPlan("adhoc", "demo", "DEMO", cfg_dir, state_dir)
            plan_nogen.add(PlanAction(kind="write_file", target=root / "adhoc.txt", content="ok\n", description="Adhoc"))
            nogen_res = engine.execute(plan_nogen, create_generation=False)
            self.assertTrue(nogen_res.committed)
            self.assertIsNotNone(nogen_res.receipt_path)
            self.assertIn("tx-receipts", str(nogen_res.receipt_path))

            # Error paths for invalid action parameters inside _apply_action (trigger rollback).
            for bad_action in (
                PlanAction(kind="copy_file", target=root / "c.txt", source=root / "missing.txt", description="bad copy"),
                PlanAction(kind="symlink", target=root / "l.txt", link_target=None, description="bad symlink"),
                PlanAction(kind="chmod", target=root / "c.txt", mode=None, description="bad chmod"),
                PlanAction(kind="move_path", target=root / "m.txt", source=root / "missing-src", description="bad move"),
                PlanAction(kind="bogus_kind", target=root / "x.txt", description="bad kind"),  # type: ignore[arg-type]
            ):
                ep = ExecutionPlan("err-test", "demo", "DEMO", cfg_dir, state_dir)
                ep.add(bad_action)
                res_err = engine.execute(ep, create_generation=False)
                self.assertFalse(res_err.committed)
                self.assertTrue(res_err.rolled_back)

            # Test rollback_from_receipt: missing receipt, dry_run, and real rollback (shell block strip + non-empty dir).
            with self.assertRaises(FileNotFoundError):
                engine.rollback_from_receipt(root / "no-receipt.json")

            # Use the first receipt from gen-0001 which contains shell_blocks, files, symlinks, dirs.
            gen1_receipt = state_dir / "generations" / "gen-0001" / "tx-receipt.json"
            # Put an extra file inside root/sub so rmdir catches OSError gracefully.
            (root / "sub" / "extra-keep.txt").write_text("stay", encoding="utf-8")

            rb_dry = engine.rollback_from_receipt(gen1_receipt, dry_run=True)
            self.assertTrue(rb_dry.dry_run)
            self.assertIn("STRIP_SHELL_BLOCK", rb_dry.preview)

            rb_ok = engine.rollback_from_receipt(gen1_receipt, dry_run=False)
            self.assertTrue(rb_ok.committed)
            self.assertTrue(rb_ok.rolled_back)
            cleaned_rc = rc_file.read_text(encoding="utf-8")
            self.assertNotIn("DEMO_HOME", cleaned_rc)
            self.assertIn("alias ll='ls -la'", cleaned_rc)

            # Trigger post-generation-commit failure (atomic_symlink fails when current is a non-empty dir)
            # to exercise committed_gen_dir cleanup on rollback.
            state2 = root / "state2"
            (state2 / "current").mkdir(parents=True)
            (state2 / "current" / "blocker.txt").write_text("block", encoding="utf-8")
            engine2 = TransactionEngine(state_dir=state2, config_dir=cfg_dir, slug="demo")
            p_block = ExecutionPlan("block", "demo", "DEMO", cfg_dir, state2)
            p_block.add(PlanAction(kind="write_file", target=root / "tmpfile.txt", content="hi", description="write"))
            block_res = engine2.execute(p_block, create_generation=True)
            self.assertFalse(block_res.committed)
            self.assertTrue(block_res.rolled_back)
            self.assertFalse((state2 / "generations" / "gen-0001").exists())


class TestGenerationsBackupsProfiles(unittest.TestCase):
    """Coverage for tqr.lifecycle.generations."""

    def test_generation_listing_merkle_verification_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            cfg_dir = root / "cfg"
            cfg_dir.mkdir()

            self.assertEqual(next_generation_id(state_dir), "gen-0001")
            self.assertEqual(list_generations(state_dir), [])
            self.assertIsNone(get_current_generation(state_dir))
            with self.assertRaises(FileNotFoundError):
                rollback_generation(state_dir)

            # Missing & corrupt manifest in verify_generation_merkle.
            bad_gen = state_dir / "generations" / "gen-0001"
            bad_gen.mkdir(parents=True)
            ok, msg = verify_generation_merkle(bad_gen)
            self.assertFalse(ok)
            self.assertIn("Missing manifest.json", msg)

            (bad_gen / "manifest.json").write_text("{corrupt", encoding="utf-8")
            ok, msg = verify_generation_merkle(bad_gen)
            self.assertFalse(ok)
            self.assertIn("Invalid manifest.json", msg)

            # Non-generation dir and regular file ignored by list_generations & next_generation_id.
            (state_dir / "generations" / "notes.txt").write_text("skip", encoding="utf-8")
            (state_dir / "generations" / "other-dir").mkdir()
            gens = list_generations(state_dir)
            self.assertEqual(len(gens), 1)
            self.assertFalse(gens[0].manifest_valid)
            self.assertEqual(gens[0].to_dict()["generation_id"], "gen-0001")
            self.assertEqual(next_generation_id(state_dir), "gen-0002")

            # Clean state for real transactional generations.
            shutil.rmtree(state_dir)
            cfg_dir2, cfg2 = _make_workspace(root / "ws", slug="demo")
            st2 = cfg2.state_dir
            engine = TransactionEngine(state_dir=st2, config_dir=cfg_dir2, slug="demo")

            p1 = ExecutionPlan("step1", "demo", "DEMO", cfg_dir2, st2)
            p1.add(PlanAction(kind="write_file", target=cfg_dir2 / "extra.toml", content='v = "1"\n', description="v1"))
            r1 = engine.execute(p1, create_generation=True)
            self.assertEqual(r1.generation, "gen-0001")

            # Earliest generation cannot roll back further when target=None.
            with self.assertRaises(ValueError):
                rollback_generation(st2)

            p2 = ExecutionPlan("step2", "demo", "DEMO", cfg_dir2, st2)
            p2.add(PlanAction(kind="write_file", target=cfg_dir2 / "extra.toml", content='v = "2"\n', description="v2"))
            r2 = engine.execute(p2, create_generation=True)
            self.assertEqual(r2.generation, "gen-0002")

            # Missing explicit target.
            with self.assertRaises(FileNotFoundError):
                rollback_generation(st2, target="gen-9999")

            # Dry-run rollback to previous generation.
            dry_rb = rollback_generation(st2, dry_run=True)
            self.assertTrue(dry_rb["dry_run"])
            self.assertEqual(dry_rb["target_generation"], "gen-0001")

            # Remove extra.toml before real rollback to cover restoring a previously-nonexistent file.
            (cfg_dir2 / "extra.toml").unlink()
            real_rb = rollback_generation(st2)
            self.assertTrue(real_rb["committed"])
            self.assertEqual((cfg_dir2 / "extra.toml").read_text(encoding="utf-8"), 'v = "1"\n')

            # Missing current symlink falls back to latest generation when target=None.
            (st2 / "current").unlink()
            fallback_rb = rollback_generation(st2)
            self.assertEqual(fallback_rb["target_generation"], "gen-0002")

            # Test Merkle verification failure modes on copies of gen-0001.
            gen1_dir = st2 / "generations" / "gen-0001"
            manifest_orig = json.loads((gen1_dir / "manifest.json").read_text(encoding="utf-8"))

            # 1) Merkle root mismatch.
            m_bad = dict(manifest_orig)
            m_bad["merkle_root"] = "0" * 64
            (gen1_dir / "manifest.json").write_text(json.dumps(m_bad), encoding="utf-8")
            ok, msg = verify_generation_merkle(gen1_dir)
            self.assertFalse(ok)
            self.assertIn("Merkle root mismatch", msg)
            with self.assertRaises(ValueError):
                rollback_generation(st2, target="gen-0001")
            (gen1_dir / "manifest.json").write_text(json.dumps(manifest_orig), encoding="utf-8")

            # 2) Unrecorded file in config/ snapshot.
            unrec = gen1_dir / "config" / "unrecorded.toml"
            unrec.write_text("x = 1\n", encoding="utf-8")
            ok, msg = verify_generation_merkle(gen1_dir)
            self.assertFalse(ok)
            self.assertIn("Unrecorded file", msg)
            unrec.unlink()

            # 3) Symlink inside config/ snapshot.
            sym_in_snap = gen1_dir / "config" / "sym.toml"
            os.symlink("config.toml", sym_in_snap)
            ok, msg = verify_generation_merkle(gen1_dir)
            self.assertFalse(ok)
            self.assertIn("Symlink forbidden", msg)
            sym_in_snap.unlink()

            # 4) Missing file listed in snapshot_files.
            saved_extra = (gen1_dir / "config" / "extra.toml").read_bytes()
            (gen1_dir / "config" / "extra.toml").unlink()
            ok, msg = verify_generation_merkle(gen1_dir)
            self.assertFalse(ok)
            self.assertIn("Missing snapshotted config file", msg)
            (gen1_dir / "config" / "extra.toml").write_bytes(saved_extra)

            # 5) Config snapshot digest mismatch.
            (gen1_dir / "config" / "extra.toml").write_text("tampered = true\n", encoding="utf-8")
            ok, msg = verify_generation_merkle(gen1_dir)
            self.assertFalse(ok)
            self.assertIn("digest mismatch", msg)
            (gen1_dir / "config" / "extra.toml").write_bytes(saved_extra)

            # 6) Mid-restore exception restores pre_backups cleanly.
            # Turn target extra.toml into a non-empty directory so atomic_write_bytes raises OSError.
            (cfg_dir2 / "extra.toml").unlink()
            (cfg_dir2 / "extra.toml").mkdir()
            (cfg_dir2 / "extra.toml" / "hold").write_text("x", encoding="utf-8")
            (cfg_dir2 / "config.toml").write_text("# pre-rollback-sentinel\n", encoding="utf-8")
            with self.assertRaises(OSError):
                rollback_generation(st2, target="gen-0001")
            self.assertEqual((cfg_dir2 / "config.toml").read_text(encoding="utf-8"), "# pre-rollback-sentinel\n")
            shutil.rmtree(cfg_dir2 / "extra.toml")

            # 7) Pre-Wave-9 legacy generation (no config/ dir, only effective-config.toml) + config_dir resolution.
            gen3 = st2 / "generations" / "gen-0003"
            gen3.mkdir(parents=True)
            eff_bytes = (gen1_dir / "effective-config.toml").read_bytes()
            (gen3 / "effective-config.toml").write_bytes(eff_bytes)
            eff_sha, _ = sha256_file(gen3 / "effective-config.toml")
            gen3_manifest = {
                "generation": "gen-0003",
                "merkle_root": compute_merkle_root([("config.toml", eff_sha)]),
                "config_files": [
                    {"relpath": "config.toml", "abs_path": str(cfg_dir2 / "config.toml"), "sha256": eff_sha}
                ],
            }
            (gen3 / "manifest.json").write_text(json.dumps(gen3_manifest), encoding="utf-8")
            self.assertTrue(verify_generation_merkle(gen3)[0])
            rb3 = rollback_generation(st2, target="gen-0003")
            self.assertTrue(rb3["committed"])
            self.assertEqual(rb3["restored_files"], ["config.toml"])

            # Tamper effective-config.toml -> digest mismatch.
            (gen3 / "effective-config.toml").write_text("tampered = 1\n", encoding="utf-8")
            ok, msg = verify_generation_merkle(gen3)
            self.assertFalse(ok)
            self.assertIn("effective-config.toml digest mismatch", msg)

            # 8) Legacy generation without config/ or effective-config.toml using active_profile + effective fallback.
            gen4 = st2 / "generations" / "gen-0004"
            gen4.mkdir(parents=True)
            gen4_manifest = {
                "generation": "gen-0004",
                "active_profile": "legacy-ai",
                "merkle_root": compute_merkle_root([]),
                "config_files": [],
            }
            (gen4 / "manifest.json").write_text(json.dumps(gen4_manifest), encoding="utf-8")
            # Also test config_dir resolved from effective-config.toml when abs_path is absent.
            rb4 = rollback_generation(st2, target="gen-0004", config_dir=cfg_dir2)
            self.assertTrue(rb4["committed"])
            self.assertEqual(tomllib.loads((cfg_dir2 / "config.toml").read_text(encoding="utf-8"))["profile"]["active"], "legacy-ai")

            # Test secret file skipped inside config/ snapshot during restore payload collection.
            secret_snap = gen1_dir / "config" / "secrets" / "skip.env"
            secret_snap.parent.mkdir(parents=True, exist_ok=True)
            secret_snap.write_text("KEY=val\n", encoding="utf-8")
            from tqr.lifecycle.generations import (
                _collect_generation_restore_payload,
                _resolve_generation_config_dir,
            )

            payload = _collect_generation_restore_payload(gen1_dir, manifest_orig, cfg_dir2)
            self.assertFalse(any(rel.endswith("skip.env") for rel, _ in payload))
            # Resolve config_dir from effective-config.toml and return None when nothing exists.
            (gen4 / "effective-config.toml").write_bytes(eff_bytes)
            self.assertEqual(_resolve_generation_config_dir(gen4, {"config_files": []}, None), cfg_dir2)
            (gen4 / "effective-config.toml").unlink()
            self.assertIsNone(_resolve_generation_config_dir(gen4, {"config_files": []}, None))

    def test_backups_and_switch_profile_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root, slug="demo")
            st = cfg.state_dir

            self.assertEqual(list_backups(st), [])
            db_file = st / "app.sqlite3"
            with sqlite3.connect(str(db_file)) as conn:
                conn.execute("CREATE TABLE kv (k TEXT, v TEXT)")
                conn.execute("INSERT INTO kv VALUES ('a', '1')")
                conn.commit()

            dry_bk = create_backup_snapshot(cfg_dir, st, dry_run=True)
            self.assertTrue(dry_bk["dry_run"])
            self.assertEqual(dry_bk["sqlite_db_count"], 1)

            real_bk = create_backup_snapshot(cfg_dir, st, dry_run=False)
            self.assertTrue(real_bk["committed"])
            # Add a stray file and corrupt backup dir to exercise list_backups edge cases.
            (st / "backups" / "stray.txt").write_text("ignore", encoding="utf-8")
            corrupt_bk = st / "backups" / "backup-corrupt"
            corrupt_bk.mkdir()
            (corrupt_bk / "manifest.json").write_text("{bad", encoding="utf-8")
            listed = list_backups(st)
            self.assertEqual(len(listed), 2)
            self.assertTrue(any(item.get("corrupted") for item in listed))

            # _update_profile_section_toml edge cases: missing keys before next section and at EOF.
            t1 = _update_profile_section_toml("[profile]\npreserve_legacy_ai = true\n\n[server]\nport = 8010\n", "minimal", "modular")
            self.assertEqual(tomllib.loads(t1)["profile"]["active"], "minimal")
            self.assertEqual(tomllib.loads(t1)["profile"]["mode"], "modular")
            t2 = _update_profile_section_toml("[profile]\npreserve_legacy_ai = true\n", "legacy-ai", "legacy-ai")
            self.assertEqual(tomllib.loads(t2)["profile"]["active"], "legacy-ai")
            self.assertEqual(tomllib.loads(t2)["profile"]["mode"], "legacy-ai")

            # switch_profile error paths.
            with self.assertRaises(FileNotFoundError):
                switch_profile(root / "no-cfg", "minimal")

            with self.assertRaises(ValueError):
                switch_profile(cfg_dir, "nonexistent-profile")

            # Valid switch + dry_run.
            dry_sw = switch_profile(cfg_dir, "minimal", dry_run=True)
            self.assertTrue(dry_sw["dry_run"])
            ok_sw = switch_profile(cfg_dir, "work-clean", dry_run=False)
            self.assertTrue(ok_sw["committed"])
            self.assertEqual(ok_sw["active_profile"], "work-clean")

            # Uncommitted tx raises RuntimeError.
            fake_fail = TransactionResult(
                tx_id="tx-fail",
                operation="switch-profile",
                dry_run=False,
                committed=False,
                rolled_back=True,
                generation=None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=None,
                actions_planned=1,
                actions_executed=0,
                preview="",
                error="simulated",
            )
            with (
                mock.patch.object(TransactionEngine, "execute", return_value=fake_fail),
                self.assertRaises(RuntimeError),
            ):
                switch_profile(cfg_dir, "default")

            # Omitting preserve_legacy_ai triggers post-reparse LegacyImmutabilityError.
            raw_cfg = (cfg_dir / "config.toml").read_text(encoding="utf-8")
            (cfg_dir / "config.toml").write_text(
                raw_cfg.replace("preserve_legacy_ai = true\n", ""),
                encoding="utf-8",
            )
            with self.assertRaises(LegacyImmutabilityError):
                switch_profile(cfg_dir, "default")

            # Explicit preserve_legacy_ai = false triggers initial LegacyImmutabilityError.
            (cfg_dir / "config.toml").write_text(
                raw_cfg.replace("preserve_legacy_ai = true", "preserve_legacy_ai = false"),
                encoding="utf-8",
            )
            with self.assertRaises(LegacyImmutabilityError):
                switch_profile(cfg_dir, "default")


class TestPublishAuditFirewall(unittest.TestCase):
    """Comprehensive 5-layer coverage for tqr.lifecycle.publish_audit."""

    def test_helpers_entropy_yaml_and_normalizers(self) -> None:
        self.assertEqual(_shannon_entropy(""), 0.0)
        self.assertFalse(_is_high_entropy_secret("short"))
        self.assertFalse(_is_high_entropy_secret("EXAMPLE_VALUE_1234567890"))
        hex64 = hashlib.sha256(b"demo-seed").hexdigest()
        self.assertFalse(_is_high_entropy_secret(hex64, credential_key=False))
        self.assertTrue(_is_high_entropy_secret(hex64, credential_key=True))
        self.assertFalse(_is_high_entropy_secret("onlyalphabeticcharacters"))

        # Inline & indented YAML fleet parsing.
        yaml_inline = "# comment\nmetadata:\n  repos: [synth-one, \"synth_two\"]\n"
        self.assertEqual(_parse_fleet_repos_yaml(yaml_inline), ["synth-one", "synth_two"])
        yaml_block = "metadata:\n  repos:\n    - synth-alpha\n    - synth_beta\n  other: true\n"
        self.assertEqual(_parse_fleet_repos_yaml(yaml_block), ["synth-alpha", "synth_beta"])

        # Stdlib YAML quarantine fallback (simulate PyYAML absent).
        quarantine_yaml = (
            "# header\n"
            "metadata:\n"
            "  private_quarantined: true\n"
            "  allow_public_release: false\n"
            "spec:\n"
            "  enabled: true\n"
        )
        with mock.patch.dict(sys.modules, {"yaml": None}):
            pq, apr = _parse_yaml_quarantine_flags(quarantine_yaml)
            self.assertTrue(pq)
            self.assertFalse(apr)

        # Normalizer edge cases.
        valid_bins, bad_bins = _normalize_binary_extensions([".svg", 123, "badext", ".db"])
        self.assertEqual(valid_bins, {".svg"})
        self.assertEqual(len(bad_bins), 3)
        self.assertEqual(_normalize_prohibited_suffixes([".bak", 456, "..evil", ".tmp"]), {".bak", ".tmp"})
        self.assertEqual(_normalize_digest_map(["not-a-map"]), {})
        self.assertEqual(_normalize_digest_map({123: "x", "short": "y", hex64: "ok"}), {hex64: "ok"})

        self.assertFalse(_is_forbidden_pack_import("", set()))
        self.assertTrue(_is_forbidden_pack_import("tqr_private_demo", {"tqr_private_demo"}))
        self.assertFalse(_is_forbidden_pack_dependency(""))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Directory as fleet file -> OSError handled cleanly.
            self.assertEqual(load_private_fleet_digests(tmp), {})
            fleet_file = tmp / "fleet.yaml"
            fleet_file.write_text("metadata:\n  repos:\n    - synth_pack\n    - synth-two\n", encoding="utf-8")
            digests = load_private_fleet_digests(fleet_file)
            self.assertIn(hashlib.sha256(b"synth-pack").hexdigest(), digests)
            self.assertIn(hashlib.sha256(b"synth_two").hexdigest(), digests)

            # _load_digests_file edge cases: missing, json, malformed, non-mapping.
            self.assertEqual(_load_digests_file(tmp / "nope.toml"), ({}, {}))
            j_ok = tmp / "d.json"
            j_ok.write_text(json.dumps({"token_digests": {hex64: "tok"}, "path_digests": {hex64: "pth"}}), encoding="utf-8")
            self.assertEqual(_load_digests_file(j_ok), ({hex64: "tok"}, {hex64: "pth"}))
            j_bad = tmp / "bad.json"
            j_bad.write_text("{oops", encoding="utf-8")
            self.assertEqual(_load_digests_file(j_bad), ({}, {}))
            j_list = tmp / "list.json"
            j_list.write_text("[]", encoding="utf-8")
            self.assertEqual(_load_digests_file(j_list), ({}, {}))

            # _iter_scannable_files & _is_within_root OSError branch.
            (tmp / "a.txt").write_text("ok", encoding="utf-8")
            self.assertTrue(len(_iter_scannable_files(tmp)) >= 1)
            with mock.patch.object(Path, "resolve", side_effect=OSError("broken")):
                self.assertFalse(_is_within_root(tmp / "a.txt", tmp))

    def test_extensions_config_hooks_symlinks_obfuscation_and_layers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(FileNotFoundError):
                run_publish_audit(root / "missing-repo")

            # Discover sibling *-packs/packs-private-fleet.factory.yaml automatically.
            parent_ws = root / "umbrella"
            (parent_ws / "demo-packs").mkdir(parents=True)
            (parent_ws / "demo-packs" / "packs-private-fleet.factory.yaml").write_text(
                "metadata:\n  repos:\n    - synth-fleet-secret\n",
                encoding="utf-8",
            )
            repo = parent_ws / "public-repo"
            repo.mkdir()
            (repo / "PUBLISH_ALLOWLIST.toml").write_text(
                '[allowlist]\npaths = ["README.md", "icon.svg", "ok.py"]\nglobs = ["docs/*.md"]\n\n'
                '[allowlist.extensions]\nbinary_extensions = [".svg"]\n',
                encoding="utf-8",
            )
            (repo / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
            (repo / "docs").mkdir()
            (repo / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
            (repo / "icon.svg").write_bytes(b"\xff\xfe\x00binary-svg")
            (repo / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")

            clean_rep = run_publish_audit(repo, strict=True)
            self.assertTrue(clean_rep.passed, clean_rep.findings)
            self.assertEqual(clean_rep.dynamic_private_packs_loaded, 2)
            self.assertEqual(clean_rep.to_dict()["finding_count"], 0)
            self.assertEqual(
                next(
                    f.to_dict()
                    for f in run_publish_audit(repo, strict=True, require_receipt=True).findings
                )["rule_id"],
                "DOC-002",
            )

            # Invalid [allowlist.extensions] shapes (non-list and prohibited .db).
            (repo / "PUBLISH_ALLOWLIST.toml").write_text(
                '[allowlist]\npaths = ["README.md"]\n[allowlist.extensions]\nbinary_extensions = ".svg"\n',
                encoding="utf-8",
            )
            r_nonlist = run_publish_audit(repo, strict=True)
            self.assertTrue(any(f.rule_id == "ALLOW-EXT-001" for f in r_nonlist.findings))

            (repo / "PUBLISH_ALLOWLIST.toml").write_text(
                '[allowlist]\npaths = ["README.md"]\n[allowlist.extensions]\nbinary_extensions = [".db", "badext"]\n',
                encoding="utf-8",
            )
            r_badext = run_publish_audit(repo, strict=True)
            self.assertTrue(any(f.rule_id == "ALLOW-EXT-001" for f in r_badext.findings))

            # Omitted binary_extensions key inside [allowlist.extensions] is harmless.
            (repo / "PUBLISH_ALLOWLIST.toml").write_text(
                '[allowlist]\npaths = ["README.md"]\n[allowlist.extensions]\n',
                encoding="utf-8",
            )
            r_emptyext = run_publish_audit(repo, strict=False, require_allowlist=False)
            self.assertFalse(any(f.rule_id == "ALLOW-EXT-001" for f in r_emptyext.findings))

            # Malformed PUBLISH_ALLOWLIST.toml -> ALLOW-002.
            (repo / "PUBLISH_ALLOWLIST.toml").write_text("paths = [unterminated\n", encoding="utf-8")
            r_badallow = run_publish_audit(repo, strict=True)
            self.assertTrue(any(f.rule_id == "ALLOW-002" for f in r_badallow.findings))

            # Non-list paths + non-mapping allowlist section handled cleanly by loaders.
            from tqr.lifecycle.publish_audit import (
                _load_allowlist_extensions,
                _load_explicit_allowlist_paths,
            )

            (repo / "PUBLISH_ALLOWLIST.toml").write_text('allowlist = "bad"\n', encoding="utf-8")
            self.assertEqual(_load_allowlist_extensions(repo), (set(), []))
            (repo / "PUBLISH_ALLOWLIST.toml").write_text('paths = "not-a-list"\n', encoding="utf-8")
            self.assertEqual(_load_explicit_allowlist_paths(repo), set())
            (repo / "PUBLISH_ALLOWLIST.toml").unlink()

            # Test config [publish_audit] + registry register_audit_extensions() + multi-line concat obfuscation
            # + symlinks (inside root, dir symlink, escaping root) + .db/.so/.env + <script> + Cyrillic + secrets.
            dirty = root / "dirty-repo"
            dirty.mkdir()
            (dirty / "private").mkdir()
            (dirty / "private" / "leak.txt").write_text("private asset\n", encoding="utf-8")
            (dirty / "data.db").write_bytes(b"sqlite")
            (dirty / "lib.so").write_bytes(b"\x7fELF")
            (dirty / "secret.env").write_text("TOKEN=123\n", encoding="utf-8")
            (dirty / "custom.dump").write_bytes(b"dump")
            (dirty / "asset.onnx").write_bytes(b"\xff\xfe")
            (dirty / "syntax_err.py").write_text("def broken(:\n", encoding="utf-8")
            (dirty / "bad_import.py").write_text(
                "from harness_pack_alpha import core\n"
                "import tqr_battery_demo\n",
                encoding="utf-8",
            )
            (dirty / "pyproject.toml").write_text("project = [broken\n", encoding="utf-8")
            (dirty / "pack.toml").write_text("name = [broken\n", encoding="utf-8")
            (dirty / "nonutf.md").write_bytes(b"\xff\xfe\xfd")
            (dirty / "xss.md").write_text(
                "# Doc\n<" + "script>alert(1)</" + "script>\n",
                encoding="utf-8",
            )

            # Build synthetic prohibited token & path digests (100% clean-room).
            tok_plain = "synthforbiddenword"
            tok_digest = hashlib.sha256(tok_plain.encode("utf-8")).hexdigest()
            path_plain = "/synth/secretpath"
            path_digest = hashlib.sha256(path_plain.encode("utf-8")).hexdigest()
            reg_tok = "regforbiddentok"
            reg_digest = hashlib.sha256(reg_tok.encode("utf-8")).hexdigest()

            # Multi-line string concatenation obfuscation + single-line concat + Cyrillic via chr() + secret pattern.
            fake_tok = "".join(["g", "h", "p", "_", "A" * 24])
            cyr_word = chr(0x041F) + chr(0x0440) + chr(0x0438)
            (dirty / "obfuscated.py").write_text(
                'A = "synthfor" +\n'
                '"biddenword"\n'
                'B = "/synth/" + "secretpath"\n'
                f'C = "{reg_tok}"\n'
                f'D = "{cyr_word}"\n'
                f'E = "{fake_tok}"\n'
                "api_key = a1B2c3D4e5F6g7H8i9J0k1L2\n",
                encoding="utf-8",
            )

            # Symlinks: inside root file, inside root dir, escaping root.
            outside = root / "outside.txt"
            outside.write_text("out", encoding="utf-8")
            (dirty / "sub").mkdir()
            os.symlink(dirty / "xss.md", dirty / "inside_link.md")
            os.symlink(dirty / "sub", dirty / "dir_link")
            os.symlink(outside, dirty / "escape_link.txt")

            # Digests files (TOML + JSON) loaded via config.raw["publish_audit"].
            cfg_base = root / "audit-cfg"
            cfg_base.mkdir()
            (cfg_base / "extra_digests.toml").write_text(
                f'[token_digests]\n"{tok_digest}" = "synth_tok"\n',
                encoding="utf-8",
            )
            (cfg_base / "extra_paths.json").write_text(
                json.dumps({"path_digests": {path_digest: "synth_path"}}),
                encoding="utf-8",
            )

            class _FakeCfg:
                def __init__(self) -> None:
                    self.config_dir = cfg_base
                    self.raw = {
                        "publish_audit": {
                            "extra_binary_extensions": [".onnx"],
                            "extra_prohibited_suffixes": [".dump"],
                            "prohibited_digests_files": [
                                "extra_digests.toml",
                                str(cfg_base / "extra_paths.json"),
                                "",
                            ],
                        }
                    }

            class _AuditPlugin:
                @hookimpl
                def register_audit_extensions(self) -> dict[str, Any]:
                    return {
                        "binary_extensions": [".glb"],
                        "prohibited_suffixes": [".bak"],
                        "prohibited_token_digests": {reg_digest: "reg_tok"},
                    }

            class _BadAuditPlugin:
                @hookimpl
                def register_audit_extensions(self) -> Any:
                    return "not-a-mapping"

            reg = PackRegistry(verify_lock=False)
            reg.register_plugin(_AuditPlugin(), pack_info=PackInfo(
                name="audit-ext-pack",
                version="1.0.0",
                protocol="harness-pack/v1.1",
                tier="public",
                path=dirty,
            ))
            reg.register_plugin(_BadAuditPlugin(), pack_info=PackInfo(
                name="audit-ext-bad",
                version="1.0.0",
                protocol="harness-pack/v1.1",
                tier="public",
                path=dirty,
            ))

            rep = run_publish_audit(
                dirty,
                strict=False,
                require_allowlist=False,
                config=_FakeCfg(),
                registry=reg,
                extra_prohibited_digests={hashlib.sha256(b"kwextra").hexdigest(): "kw_tok"},
                extra_prohibited_path_digests={hashlib.sha256(b"/kw/path").hexdigest(): "kw_path"},
            )
            self.assertFalse(rep.passed)
            rule_ids = {f.rule_id for f in rep.findings}
            for expected_rule in (
                "QUARANTINE-LOCK-001",
                "SYMLINK-001",
                "SEC-ENV",
                "BIN-001",
                "SEC-001",
                "SEC-ENTROPY",
                "LANG-001",
                "PRIV-TOKEN",
                "PRIV-PATH",
                "CLEAN-001",
                "CLEAN-002",
                "CLEAN-004",
                "DOC-001",
            ):
                self.assertIn(expected_rule, rule_ids, f"Missing {expected_rule} in {rule_ids}")

            # Verify escaping vs inside symlink messages.
            sym_msgs = [f.message for f in rep.findings if f.rule_id == "SYMLINK-001"]
            self.assertTrue(any("escaping repository root" in m for m in sym_msgs))
            self.assertTrue(any("inside repository" in m for m in sym_msgs))

            # Non-mapping config raw and collect_audit_extensions raising exception handled safely.
            with mock.patch("tqr.sdk.bridges.collect_audit_extensions", side_effect=RuntimeError("boom")):
                rep_safe = run_publish_audit(
                    repo,
                    strict=False,
                    require_allowlist=False,
                    config="not-a-mapping",
                    registry=reg,
                )
                self.assertTrue(rep_safe.passed)

            # Unreadable factory.yaml triggers QUARANTINE-LOCK-001 error branch.
            quar = root / "quar-repo"
            quar.mkdir()
            fy = quar / "factory.yaml"
            fy.write_text("metadata:\n  private_quarantined: false\n", encoding="utf-8")
            with mock.patch.object(Path, "read_text", side_effect=OSError("denied")):
                q_rep = run_publish_audit(quar, strict=False, require_allowlist=False, check_clean_room=False)
                self.assertTrue(any(f.rule_id == "QUARANTINE-LOCK-001" for f in q_rep.findings))

    def test_docs_receipt_layer_all_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "doc-repo"
            repo.mkdir()
            (repo / "README.md").write_text("# Clean\n", encoding="utf-8")

            # Missing required receipt -> DOC-002.
            r1 = run_publish_audit(repo, strict=True, require_allowlist=False, require_receipt=True)
            self.assertTrue(any(f.rule_id == "DOC-002" for f in r1.findings))

            # Explicit nonexistent receipt -> DOC-002.
            r2 = run_publish_audit(repo, strict=True, require_allowlist=False, docs_receipt_path=root / "nope.json")
            self.assertTrue(any(f.rule_id == "DOC-002" for f in r2.findings))

            # Non-dict JSON receipt -> DOC-005.
            rec = repo / "PUBLISH_RECEIPT.json"
            rec.write_text("[]", encoding="utf-8")
            r3 = run_publish_audit(repo, strict=True, require_allowlist=False)
            self.assertTrue(any(f.rule_id == "DOC-005" for f in r3.findings))

            # Bad JSON receipt fields: rostra_verdict FAIL, non-numeric score, blank target.
            rec.write_text(
                json.dumps(
                    {
                        "passed": True,
                        "rostra_verdict": "FAIL",
                        "eloquence_score": True,
                        "target": "   ",
                    }
                ),
                encoding="utf-8",
            )
            r4 = run_publish_audit(repo, strict=True, require_allowlist=False)
            r4_ids = {f.rule_id for f in r4.findings}
            self.assertIn("DOC-003", r4_ids)
            self.assertIn("DOC-004", r4_ids)
            self.assertIn("DOC-005", r4_ids)

            # Invalid JSON syntax -> DOC-005.
            rec.write_text("{broken", encoding="utf-8")
            r5 = run_publish_audit(repo, strict=True, require_allowlist=False)
            self.assertTrue(any(f.rule_id == "DOC-005" for f in r5.findings))
            rec.unlink()

            # Markdown receipt without PASS -> DOC-003; with PASS -> passes.
            md_rec = root / "receipt.md"
            md_rec.write_text("Verdict: pending\n", encoding="utf-8")
            r6 = run_publish_audit(repo, strict=True, require_allowlist=False, docs_receipt_path=md_rec)
            self.assertTrue(any(f.rule_id == "DOC-003" for f in r6.findings))
            md_rec.write_text("Verdict: PASS\n", encoding="utf-8")
            r7 = run_publish_audit(repo, strict=True, require_allowlist=False, docs_receipt_path=md_rec)
            self.assertTrue(r7.passed, r7.findings)


class TestPluginManagerLifecycle(unittest.TestCase):
    """Comprehensive edge-case coverage for tqr.plugins.manager."""

    def test_helpers_semver_toml_callbacks_and_catalog_discovery(self) -> None:
        # _toml_scalar float & _dump_toml skipping None.
        dumped = pm._dump_toml({"ratio": 1.5, "skip": None, "items": [{"a": 1, "b": None}]})
        self.assertIn("ratio = 1.5", dumped)
        self.assertNotIn("skip", dumped)

        # _satisfies_semver_range all operators and error paths.
        self.assertFalse(pm._satisfies_semver_range("not-a-ver", ">=1.0.0"))
        self.assertTrue(pm._satisfies_semver_range("2.3.0", "*"))
        self.assertTrue(pm._satisfies_semver_range("2.3.0", ">=2.0.0, , <=3.0.0"))
        self.assertTrue(pm._satisfies_semver_range("2.3.0", "2.3.0"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", "2.4.0"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", "invalid"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", ">=invalid"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", "<=2.0.0"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", ">2.3.0"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", "<2.3.0"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", "==2.4.0"))
        self.assertFalse(pm._satisfies_semver_range("2.3.0", "!=2.3.0"))
        self.assertTrue(pm._satisfies_semver_range("2.3.5", "~=2.3.0"))
        self.assertFalse(pm._satisfies_semver_range("2.4.0", "~=2.3.0"))
        self.assertTrue(pm._is_newer_version("beta", "alpha"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root, slug="demo")

            # Corrupt packs.lock & legacy [[pack]] table.
            (cfg_dir / "packs.lock").write_text("bad = [\n", encoding="utf-8")
            self.assertEqual(pm._read_packs_lock(cfg)["packs"], [])
            (cfg_dir / "packs.lock").write_text('[[pack]]\nname = "a"\n', encoding="utf-8")
            self.assertEqual(len(pm._read_packs_lock(cfg)["packs"]), 1)

            # _read_config_toml fallback when config.toml is absent.
            saved_cfg = (cfg_dir / "config.toml").read_text(encoding="utf-8")
            (cfg_dir / "config.toml").unlink()
            self.assertNotIn("framework", pm._read_config_toml(cfg))
            (cfg_dir / "config.toml").write_text(saved_cfg, encoding="utf-8")

            # Multiple catalog sources: explicit dir, config.raw["plugins"]["catalogs"] (relative + dir + empty),
            # auto-discovery sibling *-packs/catalog.toml, and malformed catalog skipped.
            cat_dir1 = root / "cat1"
            cat_dir1.mkdir()
            plug_a = _write_plugin(cat_dir1 / "public" / "alpha-plugin", name="alpha-plugin", version="1.2.0")
            (cat_dir1 / "catalog.toml").write_text(
                'plugins = [\n'
                '  "not-a-mapping",\n'
                '  { name = "BAD NAME" },\n'
                '  { name = "alpha-plugin", tier = "public", version = "1.2.0", relative_path = "public/alpha-plugin", description = "Alpha tool" },\n'
                ']\n'
                '[presets]\nrecommended = ["alpha-plugin"]\n',
                encoding="utf-8",
            )
            bad_cat = cfg_dir / "bad_cat.toml"
            bad_cat.write_text("plugins = [broken\n", encoding="utf-8")

            cat_dir2 = cfg_dir / "rel_cat"
            cat_dir2.mkdir()
            (cat_dir2 / "catalog.toml").write_text(
                '[[plugins]]\nname = "beta-battery"\ntier = "battery"\nversion = "2.0.0"\ndescription = "Beta"\n',
                encoding="utf-8",
            )

            cfg.raw["plugins"] = {"catalogs": ["", 123, "rel_cat", "bad_cat.toml", str(cat_dir1)]}
            cat = discover_catalog(cfg, catalog_path=cat_dir1)
            names = [p["name"] for p in cat["plugins"]]
            self.assertIn("alpha-plugin", names)
            self.assertIn("beta-battery", names)
            self.assertEqual(cat["presets"]["recommended"], ["alpha-plugin"])

            # search_catalog with tier and query filters.
            s_tier = search_catalog(cfg, tier="battery", catalog_path=cat_dir1)
            self.assertEqual([p["name"] for p in s_tier["results"]], ["beta-battery"])
            s_miss = search_catalog(cfg, query="does-not-exist", catalog_path=cat_dir1)
            self.assertEqual(s_miss["total"], 0)

            # Auto-discovery sibling *-packs/catalog.toml under core_dir.parent.
            cfg.raw.pop("plugins", None)
            sib_packs = cfg.core_dir.parent / "other-packs"
            sib_packs.mkdir(parents=True, exist_ok=True)
            (sib_packs / "catalog.toml").write_text(
                '[[plugins]]\nname = "sib-pack"\ntier = "public"\nversion = "1.0.0"\n',
                encoding="utf-8",
            )
            sib_cat = discover_catalog(cfg)
            self.assertTrue(any(p["name"] == "sib-pack" for p in sib_cat["plugins"]))

            # _purge_stale_pack_modules guards & _call_lifecycle_callback signatures.
            pi_empty = PackInfo(name="alpha-plugin", version="1.0.0", protocol="harness-pack/v1.1", tier="public", path=plug_a, entry_module=None)
            pm._purge_stale_pack_modules(pi_empty)
            pi_blank = PackInfo(name="alpha-plugin", version="1.0.0", protocol="harness-pack/v1.1", tier="public", path=plug_a, entry_module=":Cls")
            pm._purge_stale_pack_modules(pi_blank)
            pi_tqr = PackInfo(name="alpha-plugin", version="1.0.0", protocol="harness-pack/v1.1", tier="public", path=plug_a, entry_module="tqr.fake:Cls")
            pm._purge_stale_pack_modules(pi_tqr)

            self.assertEqual(pm._call_lifecycle_callback(lambda **kw: kw["pack_info"].name, cfg, pi_empty), "alpha-plugin")
            self.assertEqual(pm._call_lifecycle_callback(lambda config, pack_info: (config.identity.slug, pack_info.name), cfg, pi_empty), ("demo", "alpha-plugin"))
            self.assertEqual(pm._call_lifecycle_callback(lambda config: config.identity.slug, cfg, pi_empty), "demo")
            self.assertEqual(pm._call_lifecycle_callback(lambda pack_info: pack_info.name, cfg, pi_empty), "alpha-plugin")
            self.assertEqual(pm._call_lifecycle_callback(lambda a, b: (a.identity.slug, b.name), cfg, pi_empty), ("demo", "alpha-plugin"))
            self.assertEqual(pm._call_lifecycle_callback(lambda a: a.identity.slug, cfg, pi_empty), "demo")
            self.assertEqual(pm._call_lifecycle_callback(lambda: "zero", cfg, pi_empty), "zero")

            # _invoke_plugin_lifecycle_hook edge cases.
            self.assertFalse(pm._invoke_plugin_lifecycle_hook(cfg, pi_empty, "invalid_hook")["invoked"])
            pi_badmod = PackInfo(name="alpha-plugin", version="1.0.0", protocol="harness-pack/v1.1", tier="public", path=plug_a, entry_module="missing_mod_xyz:NoCls")
            self.assertFalse(pm._invoke_plugin_lifecycle_hook(cfg, pi_badmod, "on_install")["invoked"])
            with mock.patch.object(pm, "_load_local_entry_module", return_value=object()), mock.patch.object(
                pm, "collect_plugin_lifecycle", return_value=["not-a-dict", {"other": lambda: None}]
            ):
                self.assertFalse(pm._invoke_plugin_lifecycle_hook(cfg, pi_badmod, "on_install")["invoked"])

    def test_archives_zip_whl_tar_traversal_and_preflight_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _cfg_dir, cfg = _make_workspace(root, slug="demo")
            plugin_src = _write_plugin(root / "src-zip", name="zip-plugin", version="1.0.0")

            # Valid .zip and .whl archive installs.
            zip_path = root / "zip-plugin.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                for f in plugin_src.rglob("*"):
                    if f.is_file():
                        zf.write(f, f"zip-plugin-1.0.0/{f.relative_to(plugin_src).as_posix()}")

            whl_path = root / "zip_plugin-1.0.0-py3-none-any.whl"
            shutil.copyfile(zip_path, whl_path)

            # Archive --link rejected & SHA-256 mismatch rejected.
            self.assertFalse(install_plugin(cfg, str(zip_path), link=True)["ok"])
            self.assertFalse(install_plugin(cfg, str(zip_path), expected_sha256="not-hex")["ok"])
            self.assertFalse(install_plugin(cfg, str(zip_path), expected_sha256="0" * 64)["ok"])

            # Good .whl install with matching expected_sha256 & valid .tar.gz install.
            whl_sha = pm._sha256_file(whl_path)
            res_whl = install_plugin(cfg, str(whl_path), expected_sha256=whl_sha)
            self.assertTrue(res_whl["ok"], res_whl)

            tgz_path = root / "tar-plugin.tar.gz"
            tar_src = _write_plugin(root / "src-tar", name="tar-plugin", version="1.0.0")
            with tarfile.open(tgz_path, "w:gz") as tf:
                tf.add(tar_src, arcname="tar-plugin-1.0.0")
            res_tgz = install_plugin(cfg, str(tgz_path), expected_sha256=pm._sha256_file(tgz_path))
            self.assertTrue(res_tgz["ok"], res_tgz)

            # Reinstall same managed version hits existed_before cleanup branch.
            res_re = install_plugin(cfg, str(zip_path))
            self.assertTrue(res_re["ok"], res_re)

            # Corrupt / traversal tar.gz (symlink + ../escape).
            bad_tar_sym = root / "bad-sym.tar.gz"
            with tarfile.open(bad_tar_sym, "w:gz") as tf:
                ti = tarfile.TarInfo("evil-link")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            self.assertFalse(install_plugin(cfg, str(bad_tar_sym))["ok"])

            bad_tar_trav = root / "bad-trav.tar.gz"
            with tarfile.open(bad_tar_trav, "w:gz") as tf:
                ti = tarfile.TarInfo("../escape.txt")
                ti.size = 3
                tf.addfile(ti, io.BytesIO(b"bad"))
            self.assertFalse(install_plugin(cfg, str(bad_tar_trav))["ok"])

            # Zip with symlink entry, zip with traversal, and zip without pack.toml.
            bad_zip_sym = root / "bad-sym.zip"
            with zipfile.ZipFile(bad_zip_sym, "w") as zf:
                zi = zipfile.ZipInfo("sym")
                zi.external_attr = 0o120777 << 16
                zf.writestr(zi, "/etc/passwd")
            self.assertFalse(install_plugin(cfg, str(bad_zip_sym))["ok"])

            bad_zip_trav = root / "bad-trav.zip"
            with zipfile.ZipFile(bad_zip_trav, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            self.assertFalse(install_plugin(cfg, str(bad_zip_trav))["ok"])

            empty_zip = root / "no-manifest.zip"
            with zipfile.ZipFile(empty_zip, "w") as zf:
                zf.writestr("dir_a/readme.txt", "hi")
                zf.writestr("dir_b/other.txt", "hi")
            self.assertFalse(install_plugin(cfg, str(empty_zip))["ok"])

            # Archive with multiple top-level dirs where second has pack.toml + root pack.toml.
            multi_zip = root / "multi.zip"
            with zipfile.ZipFile(multi_zip, "w") as zf:
                zf.writestr("aaa_docs/note.txt", "doc")
                for f in plugin_src.rglob("*"):
                    if f.is_file():
                        zf.write(f, f"zzz_pkg/{f.relative_to(plugin_src).as_posix()}")
            self.assertTrue(install_plugin(cfg, str(multi_zip), dry_run=True)["ok"])

            root_zip = root / "flat.zip"
            with zipfile.ZipFile(root_zip, "w") as zf:
                for f in plugin_src.rglob("*"):
                    if f.is_file():
                        zf.write(f, f.relative_to(plugin_src).as_posix())
            self.assertTrue(install_plugin(cfg, str(root_zip), dry_run=True)["ok"])

            # Pre-flight rejections:
            # 1) expected_version mismatch, requires_core failure, core_api_range failure, missing depends_on.
            bad_ver = _write_plugin(
                root / "bad-ver",
                name="bad-ver",
                version="1.0.0",
                requires_core=">=99.0.0",
                core_api_range=">=99.0.0",
                depends_on=["missing-dep"],
            )
            _, errs = preflight_verify_plugin(cfg, bad_ver, expected_version="2.0.0", lock_entries={"other": {}})
            joined = "\n".join(errs)
            self.assertIn("expected version", joined)
            self.assertIn("requires_core", joined)
            self.assertIn("core_api_range", joined)
            self.assertIn("depends_on", joined)

            # 2) AST injection: os.popen, subprocess shell=True, SyntaxError, Trojan BiDi char, unreadable .py,
            #    oversized hooks/custom.json (>8000 chars), unreadable hooks.json.
            bad_ast_dir = _write_plugin(
                root / "bad-ast",
                name="bad-ast",
                py_body=(
                    "import os, subprocess\n"
                    'def a(): os.popen("id")\n'
                    'def b(): subprocess.run(["id"], shell=True)\n'
                ),
                hooks_sub_content="{" + '"x":"' + ("a" * 8100) + '"}',
            )
            (bad_ast_dir / "syntax_bad.py").write_text("def oops(:\n", encoding="utf-8")
            (bad_ast_dir / "bidi.py").write_text(f'X = "{chr(0x202E)}abc"\n', encoding="utf-8")
            (bad_ast_dir / "nonutf.py").write_bytes(b"\xff\xfe\xfd")
            (bad_ast_dir / "hooks.json").write_bytes(b"\xff\xfe\xfd")
            _, ast_errs = preflight_verify_plugin(cfg, bad_ast_dir)
            ast_joined = "\n".join(ast_errs)
            self.assertIn("os.popen()", ast_joined)
            self.assertIn("shell=True", ast_joined)
            self.assertIn("syntax error", ast_joined.lower())
            self.assertIn("BiDi", ast_joined)
            self.assertIn("Unreadable Python file", ast_joined)
            self.assertIn("Unreadable hook manifest", ast_joined)
            self.assertIn("exceeds 8000-char ceiling", ast_joined)

            # 3) Local source edge cases: leading '-', direct pack.toml path, missing pack.toml, SHA mismatch, nonexistent.
            self.assertFalse(install_plugin(cfg, "--evil-flag")["ok"])
            self.assertFalse(install_plugin(cfg, str(root / "no-such-plugin"))["ok"])
            no_pack_dir = root / "no-pack"
            no_pack_dir.mkdir()
            self.assertFalse(install_plugin(cfg, str(no_pack_dir))["ok"])
            self.assertFalse(install_plugin(cfg, str(plugin_src), expected_sha256="0" * 64)["ok"])
            self.assertTrue(install_plugin(cfg, str(plugin_src / "pack.toml"), dry_run=True)["ok"])

            # Catalog source errors: SHA mismatch, link=True, unreachable source_uri.
            cat_root = root / "cat-test"
            cat_plug = _write_plugin(cat_root / "cat-plug", name="cat-plug", version="1.0.0")
            cat_file = cat_root / "catalog.toml"
            cat_file.write_text(
                '[[plugins]]\nname = "cat-plug"\ntier = "public"\nversion = "1.0.0"\nrelative_path = "cat-plug"\n'
                '[[plugins]]\nname = "ghost-plug"\ntier = "public"\nversion = "1.0.0"\n'
                '[[plugins]]\nname = "redir-plug"\ntier = "public"\nversion = "1.0.0"\n'
                f'source_uri = "{cat_plug}"\n',
                encoding="utf-8",
            )
            self.assertFalse(install_plugin(cfg, "cat-plug", expected_sha256="0" * 64, catalog_path=cat_file)["ok"])
            self.assertTrue(install_plugin(cfg, "cat-plug", link=True, dry_run=True, catalog_path=cat_file)["ok"])
            self.assertFalse(install_plugin(cfg, "ghost-plug", catalog_path=cat_file)["ok"])
            self.assertTrue(install_plugin(cfg, "redir-plug", dry_run=True, catalog_path=cat_file)["ok"])

    def test_git_install_subdirectory_ref_and_injection_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _cfg_dir, cfg = _make_workspace(root, slug="demo")

            # Injection guards for git URL, #subdirectory, and --ref.
            with self.assertRaises(ValueError):
                pm._parse_git_source("git+-evil-repo")
            with self.assertRaises(ValueError):
                pm._parse_git_source("https://example.com/r.git#subdirectory=../escape")
            with self.assertRaises(ValueError):
                pm._parse_git_source("https://example.com/r.git#subdirectory=")
            with self.assertRaises(ValueError):
                pm._clone_git_source("https://example.com/r.git", ref="--upload-pack=bad", stage_parent=root)
            with self.assertRaises(ValueError):
                pm._clone_git_source("https://example.com/r.git", ref="bad ref", stage_parent=root)

            # _is_git_source helpers.
            self.assertTrue(pm._is_git_source("/tmp/demo.git", ref=None))
            self.assertTrue(pm._is_git_source("/tmp/repo#subdirectory=sub", ref=None))

            # Build real local monorepo git repository with subdirectory plugin.
            mono = root / "mono-repo"
            _write_plugin(mono / "plugins" / "git-sub", name="git-sub", version="1.0.0")
            commit_sha = _init_git_repo(mono)
            _run_git(mono, "tag", "v1.0.0")

            # --link rejected with git source.
            self.assertFalse(install_plugin(cfg, f"file://{mono}#subdirectory=plugins/git-sub", link=True)["ok"])

            # Clone by branch/tag with #subdirectory (succeeds).
            res_sub = install_plugin(cfg, f"file://{mono}#subdirectory=plugins/git-sub", ref="v1.0.0")
            self.assertTrue(res_sub["ok"], res_sub)
            res_branch = install_plugin(cfg, f"file://{mono}#subdirectory=plugins/git-sub", ref="main", dry_run=True)
            self.assertTrue(res_branch["ok"], res_branch)

            # Clone by detached commit SHA exercises --no-checkout fallback branch, plus missing subdir error.
            res_sha = install_plugin(cfg, f"file://{mono}#subdirectory=plugins/git-sub", ref=commit_sha, dry_run=True)
            self.assertTrue(res_sha["ok"], res_sha)
            res_bad_ref = install_plugin(
                cfg, f"file://{mono}#subdirectory=plugins/git-sub", ref="nonexistent-ref-0000", dry_run=True
            )
            self.assertFalse(res_bad_ref["ok"])
            self.assertIn("Git clone failed", res_bad_ref["error"])
            res_missing_sub = install_plugin(cfg, f"file://{mono}#subdirectory=plugins/missing", ref="main")
            self.assertFalse(res_missing_sub["ok"])

            # Git repo without pack.toml at root & SHA mismatch.
            self.assertFalse(install_plugin(cfg, f"file://{mono}", ref="main")["ok"])
            self.assertFalse(
                install_plugin(cfg, f"file://{mono}#subdirectory=plugins/git-sub", expected_sha256="0" * 64)["ok"]
            )

            # Single-plugin git repo cloned by branch, commit SHA fallback, bare URL, plus nonexistent repo failure.
            single_git = root / "single-git"
            _write_plugin(single_git, name="git-direct", version="1.0.0")
            direct_sha = _init_git_repo(single_git)
            self.assertTrue(install_plugin(cfg, str(single_git), ref="main", dry_run=True)["ok"])
            self.assertTrue(install_plugin(cfg, str(single_git), ref=direct_sha, dry_run=True)["ok"])
            self.assertFalse(install_plugin(cfg, str(single_git), ref="nonexistent-sha-0000", dry_run=True)["ok"])
            self.assertTrue(install_plugin(cfg, f"file://{single_git}", dry_run=True)["ok"])
            self.assertFalse(install_plugin(cfg, f"file://{root / 'no-such-git-repo'}")["ok"])

            # Missing git binary error branch.
            with mock.patch("shutil.which", return_value=None):
                res_nogit = install_plugin(cfg, f"file://{single_git}")
                self.assertFalse(res_nogit["ok"])
                self.assertIn("git executable not found", res_nogit["error"])

    def test_full_lifecycle_battery_private_update_rollback_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir, cfg = _make_workspace(root, slug="demo")

            # 1) Install a battery plugin -> updates config.toml enabled_batteries + catalog.
            bat_src = _write_plugin(root / "src-bat", name="battery-alpha", version="1.0.0", tier="battery")
            cfg_text = (cfg_dir / "config.toml").read_text(encoding="utf-8")
            (cfg_dir / "config.toml").write_text(
                cfg_text.replace("catalog = []", 'catalog = ["battery-existing"]'),
                encoding="utf-8",
            )
            cfg = load_config(config_dir=cfg_dir)
            res_bat = install_plugin(cfg, str(bat_src))
            self.assertTrue(res_bat["ok"], res_bat)
            cfg_after = load_config(config_dir=cfg_dir)
            self.assertIn("battery-alpha", cfg_after.enabled_batteries)

            # Deactivate (dry_run + real) -> removes from enabled_batteries.
            self.assertTrue(deactivate_plugin(cfg_after, "battery-alpha", dry_run=True)["dry_run"])
            deact = deactivate_plugin(cfg_after, "battery-alpha")
            self.assertTrue(deact["ok"], deact)
            cfg_after = load_config(config_dir=cfg_dir)
            self.assertNotIn("battery-alpha", cfg_after.enabled_batteries)

            # Activate (dry_run + real + idempotent already-active) -> re-enables battery.
            self.assertTrue(activate_plugin(cfg_after, "battery-alpha", dry_run=True)["dry_run"])
            act = activate_plugin(cfg_after, "battery-alpha")
            self.assertTrue(act["ok"], act)
            act_again = activate_plugin(cfg_after, "battery-alpha")
            self.assertTrue(act_again["ok"], act_again)

            # Missing plugin activate/deactivate/update/uninstall errors.
            self.assertFalse(activate_plugin(cfg_after, "no-such-plugin")["ok"])
            self.assertFalse(deactivate_plugin(cfg_after, "no-such-plugin")["ok"])
            self.assertFalse(update_plugin(cfg_after, "no-such-plugin")["ok"])
            self.assertFalse(update_plugin(cfg_after)["ok"])
            self.assertFalse(uninstall_plugin(cfg_after, "BAD NAME")["ok"])
            self.assertFalse(uninstall_plugin(cfg_after, "no-such-plugin")["ok"])

            # 2) Private plugin active in default profile becomes suspended under work-clean & refused on install/activate.
            priv_src = _write_plugin(root / "src-priv", name="priv-demo", version="1.0.0", tier="private")
            res_priv = install_plugin(cfg_after, str(priv_src), activate=True)
            self.assertTrue(res_priv["ok"], res_priv)
            work_cfg = load_config(config_dir=cfg_dir, profile="work-clean")
            self.assertFalse(install_plugin(work_cfg, str(priv_src))["ok"])
            self.assertFalse(activate_plugin(work_cfg, "priv-demo")["ok"])

            # 3) list_plugins status matrix + update_available detection (version bump & managed SHA change).
            ws_pack = _write_plugin(cfg.packs_dir / "public" / "ws-demo", name="ws-demo", version="1.0.0")
            cat_file = root / "cat.toml"
            cat_file.write_text(
                '[[plugins]]\nname = "battery-alpha"\ntier = "battery"\nversion = "1.5.0"\n'
                '[[plugins]]\nname = "uninstalled-one"\ntier = "public"\nversion = "1.0.0"\n',
                encoding="utf-8",
            )
            listed = list_plugins(work_cfg, registry=PackRegistry.discover(work_cfg), catalog_path=cat_file)
            by_name = {p["name"]: p for p in listed["plugins"]}
            self.assertEqual(by_name["priv-demo"]["status"], "suspended")
            self.assertEqual(by_name["ws-demo"]["install_mode"], "workspace")
            self.assertEqual(by_name["uninstalled-one"]["status"], "not_installed")
            self.assertTrue(by_name["battery-alpha"]["update_available"])

            # Also check local source SHA drift detection in managed mode & invalid lock state normalization.
            _write_plugin(bat_src, name="battery-alpha", version="1.0.0", tier="battery", extra_toml='# modified')
            upd_avail, _ = pm._check_source_update_available(
                installed_version="1.0.0",
                installed_sha="0" * 64,
                source_uri=str(bat_src),
                catalog_entry=None,
                install_mode="managed",
            )
            self.assertTrue(upd_avail)
            _write_plugin(bat_src, name="battery-alpha", version="1.1.0", tier="battery")
            upd_ver, avail_v = pm._check_source_update_available(
                installed_version="1.0.0",
                installed_sha=None,
                source_uri=str(bat_src),
                catalog_entry=None,
                install_mode="managed",
            )
            self.assertTrue(upd_ver)
            self.assertEqual(avail_v, "1.1.0")

            # 4) update_plugin: dry-run, up-to-date, broken v2 pre-flight rollback, failing on_update rollback,
            #    renamed manifest rejection, missing source_uri, and --all batch update.
            upd_dry = update_plugin(cfg_after, "battery-alpha", dry_run=True)
            self.assertTrue(upd_dry["ok"])
            self.assertTrue(upd_dry["dry_run"])

            # Good update to v1.1.0.
            upd_ok = update_plugin(cfg_after, "battery-alpha")
            self.assertTrue(upd_ok["ok"], upd_ok)
            self.assertEqual(upd_ok["to_version"], "1.1.0")

            # Already up to date.
            upd_same = update_plugin(cfg_after, "battery-alpha")
            self.assertTrue(upd_same["ok"])
            self.assertTrue(upd_same["up_to_date"])

            # Failing on_update hook in v1.2.0 triggers automatic rollback to v1.1.0.
            _write_plugin(bat_src, name="battery-alpha", version="1.2.0", tier="battery", fail_hook="on_update")
            upd_fail_hook = update_plugin(cfg_after, "battery-alpha")
            self.assertFalse(upd_fail_hook["ok"])
            self.assertTrue(upd_fail_hook["rolled_back"])
            cur_target = os.readlink(cfg_after.data_dir / "installed-packs" / "battery-alpha" / "current")
            self.assertEqual(cur_target, "1.1.0")

            # Broken v1.3.0 (bad AST) rejected in pre-flight and rolled back.
            _write_plugin(bat_src, name="battery-alpha", version="1.3.0", tier="battery", py_body="def bad(:\n")
            upd_broken = update_plugin(cfg_after, "battery-alpha")
            self.assertFalse(upd_broken["ok"])
            self.assertTrue(upd_broken["rolled_back"])

            # Renamed manifest rejected (remove stale syntax-broken module first).
            shutil.rmtree(bat_src)
            _write_plugin(bat_src, name="wrong-name", version="1.4.0", tier="battery")
            upd_renamed = update_plugin(cfg_after, "battery-alpha")
            self.assertFalse(upd_renamed["ok"])
            self.assertIn("does not match", upd_renamed["error"])

            # Restore clean v1.2.0 and test linked plugin update + update_plugin(all_plugins=True).
            shutil.rmtree(bat_src)
            _write_plugin(bat_src, name="battery-alpha", version="1.2.0", tier="battery")
            linked_src = _write_plugin(root / "linked-plug", name="linked-plug", version="1.0.0")
            self.assertTrue(install_plugin(cfg_after, str(linked_src), link=True)["ok"])
            _write_plugin(linked_src, name="linked-plug", version="1.1.0")

            # Add a plugin with broken source path to exercise failed[] bucket in all_plugins=True.
            broken_src = _write_plugin(root / "vanish-plug", name="vanish-plug", version="1.0.0")
            self.assertTrue(install_plugin(cfg_after, str(broken_src))["ok"])
            shutil.rmtree(broken_src)

            batch = update_plugin(cfg_after, all_plugins=True)
            self.assertFalse(batch["ok"])
            self.assertIn("battery-alpha", batch["updated"])
            self.assertIn("linked-plug", batch["updated"])
            self.assertIn("priv-demo", batch["up_to_date"])
            self.assertIn("vanish-plug", batch["failed"])

            # 5) uninstall_plugin: dry-run, linked preserves workspace dir, managed removes managed dir,
            #    state preserved by default vs purged with purge_state=True (both dir and file state).
            self.assertTrue(uninstall_plugin(cfg_after, "linked-plug", dry_run=True)["dry_run"])
            un_link = uninstall_plugin(cfg_after, "linked-plug", purge_state=False)
            self.assertTrue(un_link["ok"])
            self.assertFalse(un_link["removed_managed_dir"])
            self.assertTrue(linked_src.exists())

            state_bat = cfg_after.state_dir / "battery-alpha"
            self.assertTrue(state_bat.exists())
            un_keep = uninstall_plugin(cfg_after, "battery-alpha", purge_state=False)
            self.assertTrue(un_keep["ok"])
            self.assertTrue(un_keep["removed_managed_dir"])
            self.assertTrue(un_keep["state_preserved"])
            self.assertTrue(state_bat.exists())

            # Reinstall and uninstall with purge_state=True (dir state) and file state.
            self.assertTrue(install_plugin(cfg_after, str(bat_src))["ok"])
            un_purge = uninstall_plugin(cfg_after, "battery-alpha", purge_state=True)
            self.assertTrue(un_purge["ok"])
            self.assertTrue(un_purge["state_purged"])
            self.assertFalse(state_bat.exists())

            state_file = cfg_after.state_dir / "vanish-plug"
            if state_file.is_dir():
                shutil.rmtree(state_file)
            state_file.write_text("single-file-state", encoding="utf-8")
            un_file = uninstall_plugin(cfg_after, "vanish-plug", purge_state=True)
            self.assertTrue(un_file["ok"])
            self.assertFalse(state_file.exists())

            # 6) Post-commit & hook failure rollback branches for install, activate, deactivate, update, uninstall.
            fail_inst_src = _write_plugin(root / "fail-inst", name="fail-inst", version="1.0.0", fail_hook="on_install")
            res_fi = install_plugin(cfg_after, str(fail_inst_src))
            self.assertFalse(res_fi["ok"])
            self.assertTrue(res_fi["rolled_back"])

            fail_deact_src = _write_plugin(root / "fail-deact", name="fail-deact", version="1.0.0", fail_hook="on_deactivate")
            self.assertTrue(install_plugin(cfg_after, str(fail_deact_src))["ok"])
            res_fd = deactivate_plugin(cfg_after, "fail-deact")
            self.assertFalse(res_fd["ok"])
            self.assertIn("on_deactivate hook failed", res_fd["error"])

            # Post-commit adapt_workspace failure triggers rollback in activate & deactivate.
            with mock.patch.object(pm, "adapt_workspace", return_value={"committed": False, "error": "adapt boom"}):
                self.assertTrue(activate_plugin(cfg_after, "priv-demo")["rolled_back"])
                self.assertTrue(deactivate_plugin(cfg_after, "priv-demo")["rolled_back"])

            # TransactionEngine uncommitted path for install, activate, deactivate, update, uninstall.
            fake_tx_fail = TransactionResult(
                tx_id="tx-fail",
                operation="op",
                dry_run=False,
                committed=False,
                rolled_back=True,
                generation=None,
                merkle_root=None,
                wal_head_hash=None,
                receipt_path=None,
                actions_planned=1,
                actions_executed=0,
                preview="",
                error="tx rejected",
            )
            fresh_src = _write_plugin(root / "tx-fail-plug", name="tx-fail-plug", version="1.0.0")
            with mock.patch.object(TransactionEngine, "execute", return_value=fake_tx_fail):
                self.assertTrue(install_plugin(cfg_after, str(fresh_src))["rolled_back"])
                self.assertTrue(activate_plugin(cfg_after, "priv-demo")["rolled_back"])
                self.assertTrue(deactivate_plugin(cfg_after, "priv-demo")["rolled_back"])
                _write_plugin(priv_src, name="priv-demo", version="1.1.0", tier="private")
                self.assertTrue(update_plugin(cfg_after, "priv-demo")["rolled_back"])
                self.assertTrue(uninstall_plugin(cfg_after, "priv-demo")["rolled_back"])

            # Test _restore_post_commit_rollback without prev_generation (unlinking current_link & restoring bytes).
            no_gen_dir = root / "no-gen-ws"
            ng_cfg_dir, ng_cfg = _make_workspace(no_gen_dir, slug="demo")
            cur_link = ng_cfg.data_dir / "installed-packs" / "tmp-p" / "current"
            cur_link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink("1.0.0", cur_link)
            (ng_cfg_dir / "packs.lock").write_text("temp = 1\n", encoding="utf-8")
            pm._restore_post_commit_rollback(
                ng_cfg,
                prev_generation=None,
                prev_lock_bytes=None,
                prev_cfg_bytes=None,
                current_link=cur_link,
                prev_current_target=None,
            )
            self.assertFalse(cur_link.is_symlink())
            self.assertFalse((ng_cfg_dir / "packs.lock").exists())

            # Test _update_single_plugin when source_uri is empty: falls back to catalog or returns error.
            lock_path = cfg_dir / "packs.lock"
            lock_doc = pm._read_packs_lock(cfg_after)
            for item in lock_doc["packs"]:
                if item.get("name") == "priv-demo":
                    item["state"] = "corrupt-state"
            lock_doc["packs"].append(
                {
                    "name": "ghost-locked",
                    "version": "1.0.0",
                    "tier": "public",
                    "protocol": "harness-pack/v1.1",
                    "path": "",
                    "source_uri": "",
                    "install_mode": "managed",
                    "state": "active",
                }
            )
            lock_path.write_text(pm._dump_toml(lock_doc), encoding="utf-8")
            # list_plugins normalizes corrupt-state -> active.
            norm_list = list_plugins(cfg_after)
            self.assertTrue(any(p["name"] == "priv-demo" and p["status"] == "active" for p in norm_list["plugins"]))
            no_src_res = update_plugin(cfg_after, "ghost-locked")
            self.assertFalse(no_src_res["ok"])
            self.assertIn("No update source", no_src_res["error"])

            # Catalog fallback for empty source_uri when plugin appears in catalog.toml.
            ghost_src = _write_plugin(root / "ghost-cat-src", name="ghost-locked", version="1.1.0")
            ghost_cat = root / "ghost-cat.toml"
            ghost_cat.write_text(
                '[[plugins]]\nname = "ghost-locked"\ntier = "public"\nversion = "1.1.0"\n'
                f'source_uri = "{ghost_src}"\n',
                encoding="utf-8",
            )
            cat_upd = update_plugin(cfg_after, "ghost-locked", dry_run=True, catalog_path=ghost_cat)
            self.assertTrue(cat_upd["ok"], cat_upd)
            self.assertEqual(cat_upd["to_version"], "1.1.0")

            # Verify ws-demo discovered without lock entry can be activated via _find_installed_pack fallback.
            self.assertTrue(ws_pack.is_dir())
            act_ws = activate_plugin(cfg_after, "ws-demo")
            self.assertTrue(act_ws["ok"], act_ws)


if __name__ == "__main__":
    unittest.main()
