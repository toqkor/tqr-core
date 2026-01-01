"""Comprehensive clean-room unit tests for TQR Core SDK, Installer, and Hooks modules.

Uses unittest.TestCase so all tests run cleanly under both `python3 -m unittest` and `pytest`.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import io
import json
import re
import sys
import tempfile
import textwrap
import tomllib
import types
import unittest
import urllib.error
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from tqr.config import TqrConfig, load_config
from tqr.hooks import middleware as mw_mod
from tqr.hooks import prevention_triad as triad_mod
from tqr.hooks import runner as runner_mod
from tqr.installer import planner as planner_mod
from tqr.installer import preflight as preflight_mod
from tqr.installer import presets as presets_mod
from tqr.installer import updater as updater_mod
from tqr.installer import wizard as wizard_mod
from tqr.kernel.fsm_pdd import ProductModel, TaskState
from tqr.protocols.gate0 import Gate0Violation
from tqr.protocols.quipu import attest_payload
from tqr.sdk import bridges as bridges_mod
from tqr.sdk import client as client_mod
from tqr.sdk import pack_manifest as manifest_mod
from tqr.sdk import registry as registry_mod
from tqr.sdk import schemas as schemas_mod
from tqr.sdk.hookspecs import HarnessPackSpec, hookimpl, hookspec
from tqr.sdk.pack_manifest import PackInfo, load_pack_manifest, validate_pack_manifest
from tqr.sdk.registry import PackRegistry


@dataclass
class _TopLevelPlainDC:
    x: int


def _make_workspace(
    base_dir: Path,
    *,
    slug: str = "tqr",
    active_profile: str = "default",
    enabled_batteries: list[str] | None = None,
    host_adapters: list[str] | None = None,
) -> tuple[Path, Path, TqrConfig]:
    """Build an isolated flat-XDG workspace inside a temp directory."""
    home = base_dir / "home"
    cfg_dir = home / ".config" / slug
    data_dir = home / ".local" / "share" / slug
    state_dir = home / ".local" / "state" / slug
    cache_dir = home / ".cache" / slug
    umbrella = home / "src" / slug
    packs_dir = umbrella / f"{slug}-packs"
    legacy_ai = home / ".ai"

    for sub in (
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
        sub.mkdir(parents=True, exist_ok=True)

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

    bats = enabled_batteries if enabled_batteries is not None else ["battery-alpha"]
    hosts = host_adapters if host_adapters is not None else ["antigravity"]
    bats_toml = json.dumps(bats)
    hosts_toml = json.dumps(hosts)
    loopback = planner_mod.DEFAULT_LOOPBACK_HOST

    (cfg_dir / "config.toml").write_text(
        textwrap.dedent(
            f"""\
            schema_version = "1.0"

            [profile]
            active = "{active_profile}"
            available = ["default", "minimal", "legacy-ai", "home-private", "work-clean"]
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
            preset = "recommended"
            enabled = {bats_toml}

            [server]
            bind_host = "{loopback}"
            port = 8010
            base_url = "http://{loopback}:8010"
            legacy_coexistence_port = 8001
            auto_start_server = false

            [host_adapters]
            enabled = {hosts_toml}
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
    (cfg_dir / "config.schema.json").write_text(
        planner_mod.render_config_schema_json(), encoding="utf-8"
    )
    (cfg_dir / "secrets" / "credentials.env").write_text("# empty\n", encoding="utf-8")

    cfg = load_config(config_dir=cfg_dir, profile=active_profile)
    return home, cfg_dir, cfg


def _write_pack_manifest(
    pack_dir: Path,
    *,
    name: str,
    version: str = "1.0.0",
    tier: str = "public",
    protocol: str = "harness-pack/v1.1",
    entry_module: str | None = None,
    plugin_class: str | None = None,
    extra_lines: list[str] | None = None,
    nested_table: bool = False,
) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if nested_table:
        lines.append("[pack]")
    lines.extend(
        [
            f'name = "{name}"',
            f'version = "{version}"',
            f'tier = "{tier}"',
            f'pack_protocol = "{protocol}"',
            f'description = "Synthetic pack {name}"',
        ]
    )
    if tier == "private":
        lines.append("private_quarantined = true")
        lines.append("allow_public_release = false")
    if entry_module:
        lines.append(f'entry_module = "{entry_module}"')
    if plugin_class:
        lines.append(f'plugin_class = "{plugin_class}"')
    if extra_lines:
        lines.extend(extra_lines)
    manifest_path = pack_dir / "pack.toml"
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest_path


# ===========================================================================
# 1. src/tqr/sdk/hookspecs.py
# ===========================================================================


class TestHookspecs(unittest.TestCase):
    """Exercise all 22 default HarnessPackSpec hook methods and markers."""

    def test_all_22_default_hookspec_methods_return_none(self) -> None:
        spec = HarnessPackSpec()
        self.assertIsNone(spec.register_cli_commands(None))
        zero_arg_methods = [
            "register_mcp_tools",
            "register_fastapi_routers",
            "register_workbench_views",
            "register_gate0_rules",
            "register_host_assets",
            "register_palace_wings",
            "register_factory_lines",
            "register_workflows",
            "register_data_vaults",
            "register_agents",
            "register_skill_chains",
            "register_pretool_middleware",
            "register_posttool_verifiers",
            "register_security_profiles",
            "register_command_advisor",
            "register_org_topology",
            "register_mcp_resources",
            "register_context_codecs",
            "register_workbench_assets",
            "register_audit_extensions",
            "register_plugin_lifecycle",
        ]
        self.assertEqual(len(zero_arg_methods), 21)
        for method_name in zero_arg_methods:
            fn = getattr(spec, method_name)
            self.assertIsNone(fn(), f"{method_name} did not return None")

    def test_hookspec_and_hookimpl_markers_both_forms(self) -> None:
        @hookimpl
        def bare_impl() -> int:
            return 1

        @hookimpl(tryfirst=True)
        def kw_impl() -> int:
            return 2

        @hookspec
        def bare_spec() -> None:
            return None

        @hookspec(firstresult=True)
        def kw_spec() -> None:
            return None

        self.assertEqual(bare_impl(), 1)
        self.assertEqual(kw_impl(), 2)
        self.assertIsNone(bare_spec())
        self.assertIsNone(kw_spec())


# ===========================================================================
# 2. src/tqr/sdk/pack_manifest.py
# ===========================================================================


class TestPackManifest(unittest.TestCase):
    """Cover PackInfo validation invariants and load/validate manifest paths."""

    def test_pack_info_post_init_rejections(self) -> None:
        with self.assertRaises(ValueError):
            PackInfo(name="Bad Name", version="1.0", protocol="harness-pack/v1", tier="public", path=None)
        with self.assertRaises(ValueError):
            PackInfo(name="demo-pack", version="   ", protocol="harness-pack/v1", tier="public", path=None)
        with self.assertRaises(ValueError):
            PackInfo(name="demo-pack", version="1.0", protocol="badproto", tier="public", path=None)
        with self.assertRaises(ValueError):
            PackInfo(name="demo-pack", version="1.0", protocol="harness-pack/v1", tier="invalid", path=None)
        with self.assertRaises(ValueError):
            PackInfo(
                name="demo-priv",
                version="1.0",
                protocol="harness-pack/v1",
                tier="private",
                path=None,
                private_quarantined=True,
                allow_public_release=True,
            )
        with self.assertRaises(ValueError):
            PackInfo(
                name="demo-pack",
                version="1.0",
                protocol="harness-pack/v1",
                tier="public",
                path=None,
                max_hook_chars=0,
            )
        with self.assertRaises(ValueError):
            PackInfo(
                name="demo-pack",
                version="1.0",
                protocol="harness-pack/v1",
                tier="public",
                path=None,
                max_hook_chars=8001,
            )

    def test_load_and_validate_manifest_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Directory path resolution + nested [pack] table
            nested_dir = root / "nested-pack"
            _write_pack_manifest(
                nested_dir,
                name="nested-pack",
                protocol="harness-pack/v1",
                nested_table=True,
            )
            info = load_pack_manifest(nested_dir)
            self.assertEqual(info.name, "nested-pack")
            self.assertEqual(validate_pack_manifest(nested_dir), [])
            self.assertEqual(info.to_dict()["name"], "nested-pack")

            # Missing file
            with self.assertRaises(FileNotFoundError):
                load_pack_manifest(root / "does-not-exist" / "pack.toml")

            # Non-dict parsed table guard
            class _NonDictToml:
                def get(self, _key: str) -> Any:
                    return None

            with (
                mock.patch.object(manifest_mod.tomllib, "loads", return_value=_NonDictToml()),
                self.assertRaises(ValueError),
            ):
                load_pack_manifest(nested_dir / "pack.toml")

            # Invalid tier in TOML
            bad_tier_dir = root / "bad-tier"
            bad_tier_dir.mkdir()
            (bad_tier_dir / "pack.toml").write_text(
                'name = "bad-tier"\nversion = "1.0.0"\ntier = "mystery"\npack_protocol = "harness-pack/v1"\n',
                encoding="utf-8",
            )
            errs = validate_pack_manifest(bad_tier_dir / "pack.toml")
            self.assertEqual(len(errs), 1)
            self.assertIn("Invalid tier", errs[0])

            # Private tier with allow_public_release = true
            bad_priv = root / "bad-priv"
            bad_priv.mkdir()
            (bad_priv / "pack.toml").write_text(
                'name = "bad-priv"\nversion = "1.0.0"\ntier = "private"\n'
                'pack_protocol = "harness-pack/v1"\nallow_public_release = true\n',
                encoding="utf-8",
            )
            errs_priv = validate_pack_manifest(bad_priv / "pack.toml")
            self.assertEqual(len(errs_priv), 1)
            self.assertIn("allow_public_release", errs_priv[0])

            # Unsupported protocol
            bad_proto = root / "bad-proto"
            _write_pack_manifest(bad_proto, name="bad-proto", protocol="other-pack/v9")
            errs_proto = validate_pack_manifest(bad_proto / "pack.toml")
            self.assertEqual(len(errs_proto), 1)


# ===========================================================================
# 3. src/tqr/hooks/prevention_triad.py
# ===========================================================================


class TestPreventionTriad(unittest.TestCase):
    """Cover prevention triad edge cases, symlink/empty guards, and secure writes."""

    def test_write_secure_file_cleans_up_on_replace_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sec" / "out.json"
            with (
                mock.patch.object(triad_mod.os, "replace", side_effect=OSError("disk full")),
                self.assertRaises(OSError),
            ):
                triad_mod._write_secure_file(target, '{"ok": true}\n')
            leftovers = list((Path(tmp) / "sec").glob(".tmp_sec_*"))
            self.assertEqual(leftovers, [])

    def test_tsv_parsing_header_detection_and_ngram_edges(self) -> None:
        self.assertEqual(triad_mod.parse_tsv_rows("   \n\t\n"), [])
        # Unescaped quote makes literal split fit better than csv.reader
        awkward = 'col1\tcol2\tcol3\n"unclosed\talpha\tbeta\nplain\tgamma\tdelta\n'
        rows = triad_mod.parse_tsv_rows(awkward)
        self.assertEqual(len(rows), 3)

        self.assertFalse(triad_mod._detect_header_row([]))
        self.assertFalse(triad_mod._detect_header_row([["id", "title"]]))
        self.assertFalse(triad_mod._detect_header_row([["", "  "], ["a", "b"]]))
        self.assertFalse(
            triad_mod._detect_header_row(
                [["CWE-78", "Very long sentence that exceeds forty characters easily in header"], ["a", "b"]]
            )
        )
        self.assertFalse(triad_mod._detect_header_row([["alpha", "beta"], ["one", "two"]]))
        self.assertTrue(triad_mod._detect_header_row([["ID", "Prevention"], ["1", "Use allowlists"]]))

        # Short text returns 0.0 overlap
        self.assertEqual(triad_mod.ngram_overlap_ratio("short text", "also short", n=5), 0.0)
        self.assertGreater(
            triad_mod.ngram_overlap_ratio(
                "one two three four five six", "one two three four five six", n=5
            ),
            0.5,
        )

    def test_redaction_rephrasing_and_stage_guards(self) -> None:
        tok_gh = "gh" + "p_" + "A" * 24
        tok_sk = "sk" + "-" + "B" * 24
        tok_aws = "AK" + "IA" + "1234567890ABCDEF"
        pem_hdr = "-----" + "BEGIN RSA PRIVATE KEY-----"
        scrubbed = triad_mod.redact_sensitive_text(f"{tok_gh} {tok_sk} {tok_aws} {pem_hdr}")
        self.assertIn("[REDACTED_GH_TOKEN]", scrubbed)
        self.assertIn("[REDACTED_KEY]", scrubbed)
        self.assertIn("[REDACTED_AWS_KEY]", scrubbed)
        self.assertIn("[REDACTED_PEM]", scrubbed)

        rephrased = triad_mod.rephrase_security_control(
            "Prevent CWE-78 OWASP A03:2021 subprocess command shell exec injection."
        )
        self.assertEqual(rephrased["facet"], "subprocess_exec")
        self.assertIn("CWE-78", rephrased["cwe"])
        self.assertTrue(rephrased["gate0_clean"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / "staged"

            # Missing TSV
            with self.assertRaises(FileNotFoundError):
                triad_mod.stage_prevention_triad(root / "missing.tsv", out_dir)

            # Symlinked TSV rejected
            real_tsv = root / "real.tsv"
            real_tsv.write_text("id\tprevention\n1\tValidate input schema\n", encoding="utf-8")
            link_tsv = root / "link.tsv"
            link_tsv.symlink_to(real_tsv)
            with self.assertRaises(ValueError):
                triad_mod.stage_prevention_triad(link_tsv, out_dir)

            # Empty TSV rejected
            empty_tsv = root / "empty.tsv"
            empty_tsv.write_text("  \n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                triad_mod.stage_prevention_triad(empty_tsv, out_dir)

            # Valid staging without header
            no_hdr = root / "nohdr.tsv"
            no_hdr.write_text(
                "CWE-798\tAvoid hardcoded credential token password in vault\n"
                "CWE-22\tValidate file path symlink inside approved directory\n",
                encoding="utf-8",
            )
            receipt = triad_mod.stage_prevention_triad(no_hdr, out_dir)
            self.assertTrue(receipt["ok"])
            self.assertFalse(receipt["has_header"])
            self.assertEqual(receipt["rows_ingested"], 2)


# ===========================================================================
# 4. src/tqr/installer/preflight.py
# ===========================================================================


class TestPreflight(unittest.TestCase):
    """Cover Linux, WSL2, macOS, Windows detection and all preflight guards."""

    def test_normalize_arch_and_platform_detection_branches(self) -> None:
        self.assertEqual(preflight_mod._normalize_arch("AMD64"), "x86_64")
        self.assertEqual(preflight_mod._normalize_arch("arm64"), "aarch64")
        self.assertEqual(preflight_mod._normalize_arch("riscv64"), "riscv64")
        self.assertEqual(preflight_mod._normalize_arch("   "), "unknown")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Non-WSL Linux with directory passed as proc_version_path -> triggers OSError catch
            linux_info = preflight_mod.detect_platform(
                system_override="Linux",
                machine_override="x86_64",
                proc_version_path=root,  # directory -> read_text raises OSError
                which_fn=lambda cmd: "/usr/bin/" + cmd if cmd in {"git", "cargo", "systemctl"} else None,
            )
            self.assertEqual(linux_info.os_name, "linux")
            self.assertTrue(linux_info.has_git)
            self.assertTrue(linux_info.has_cargo)
            self.assertEqual(linux_info.to_dict()["os_name"], "linux")

            # WSL2 detection
            pv_wsl = root / "proc_version"
            pv_wsl.write_text("Linux version 5.15.0-microsoft-standard-WSL2", encoding="utf-8")
            wsl_info = preflight_mod.detect_platform(
                system_override="Linux",
                machine_override="amd64",
                proc_version_path=pv_wsl,
                which_fn=lambda _cmd: None,
                rust_available_override=False,
            )
            self.assertEqual(wsl_info.os_name, "wsl2")
            self.assertEqual(wsl_info.kernel_mode, "python-fallback")

            # macOS with security binary -> macos_keychain
            mac_info = preflight_mod.detect_platform(
                system_override="Darwin",
                machine_override="arm64",
                which_fn=lambda cmd: "/usr/bin/security" if cmd == "security" else None,
                rust_available_override=True,
            )
            self.assertEqual(mac_info.os_name, "macos")
            self.assertEqual(mac_info.secrets_backend, "macos_keychain")
            self.assertTrue(mac_info.case_insensitive_fs)

            # Unsupported Windows platform
            win_info = preflight_mod.detect_platform(
                system_override="Windows",
                machine_override="AMD64",
                python_version_override=(3, 10, 12),
                which_fn=lambda _cmd: None,
                rust_available_override=False,
            )
            self.assertEqual(win_info.os_name, "windows")

    def test_wsl2_macos_and_preflight_error_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # WSL2 blocks DrvFS in hot keys and packs_search_paths, allows cold vaults_dir
            wsl_errs = preflight_mod.validate_wsl2_paths(
                {
                    "config_dir": "/mnt/c/hot/config",
                    "vaults_dir": "/mnt/d/cold/vaults",
                    "packs_search_paths": ["/mnt/e/packs", "/opt/packs"],
                }
            )
            self.assertEqual(len(wsl_errs), 2)

            # macOS APFS guards: uppercase slug, existing_entries collision, /etc mutation,
            # non-str value skip, on-disk sibling case collision, and iterdir OSError
            (root / "Demo").mkdir()
            apfs_errs = preflight_mod.validate_macos_apfs(
                "Demo",
                {
                    "bad_etc": "/etc/demo.conf",
                    "ignored_num": 42,
                    "config_dir": root / "demo",
                },
                existing_entries=["demo"],
            )
            self.assertTrue(any("canonical lowercase" in e for e in apfs_errs))
            self.assertTrue(any("case-insensitive collision" in e for e in apfs_errs))
            self.assertTrue(any("prohibits mutating /etc" in e for e in apfs_errs))
            self.assertTrue(any("APFS collision in" in e for e in apfs_errs))

            with mock.patch.object(Path, "iterdir", side_effect=PermissionError("denied")):
                errs_perm = preflight_mod.validate_macos_apfs(
                    "demo", {"config_dir": root / "demo"}
                )
                self.assertEqual(errs_perm, [])

            # preflight_check: unsupported OS, old Python, invalid slug, relative paths
            bad_plat = preflight_mod.detect_platform(
                system_override="Windows",
                python_version_override=(3, 10, 0),
                which_fn=lambda _c: None,
                rust_available_override=False,
            )
            errs = preflight_mod.preflight_check(
                bad_plat,
                {
                    "data_dir": "relative/data",
                    "packs_search_paths": ["relative/packs"],
                },
                slug="BAD_SLUG",
            )
            self.assertTrue(any("Unsupported platform" in e for e in errs))
            self.assertTrue(any("Python >= 3.11" in e for e in errs))
            self.assertTrue(any("Invalid slug" in e for e in errs))
            self.assertTrue(any("packs_search_paths must be absolute" in e for e in errs))
            self.assertTrue(any("Configured path 'data_dir' must be absolute" in e for e in errs))

            # Flat-XDG double nesting check
            linux_plat = preflight_mod.detect_platform(
                system_override="Linux",
                proc_version_path=root / "missing",
                python_version_override=(3, 12, 0),
                which_fn=lambda _c: None,
                rust_available_override=False,
            )
            nest_errs = preflight_mod.preflight_check(
                linux_plat,
                {"config_dir": "/tmp/demo/demo/sub"},
                slug="demo",
            )
            self.assertTrue(any("double nesting" in e for e in nest_errs))


# ===========================================================================
# 5. src/tqr/sdk/schemas.py (+ Draft 2020-12 Config Schema Validation)
# ===========================================================================


class TestSdkSchemas(unittest.TestCase):
    """Cover every dataclass validation, to_dict(), canonical helper, and normalizer."""

    def test_helpers_and_canonical_functions(self) -> None:
        self.assertEqual(schemas_mod._str_tuple(None), ())
        self.assertEqual(schemas_mod._str_tuple("  alpha  "), ("alpha",))
        self.assertEqual(schemas_mod._str_tuple("   "), ())
        self.assertEqual(schemas_mod._str_tuple(12345), ())
        self.assertEqual(
            schemas_mod._str_tuple(
                ["a", "a", {"path": "b"}, {"id": "c"}, {"name": "d"}, {"skill": "e"}, {}]
            ),
            ("a", "b", "c", "d", "e"),
        )

        class _HasToDict:
            def to_dict(self) -> dict[str, Any]:
                return {"k": "v"}

        self.assertEqual(schemas_mod._as_mapping(_HasToDict()), {"k": "v"})
        with self.assertRaises(TypeError):
            schemas_mod._as_mapping(object())

        self.assertEqual(schemas_mod._clean_relpath("a//b///c\\d"), "a/b/c/d")

        # Canonical merkle root and AST cyclomatic complexity (all branch kinds)
        root_hash = schemas_mod.canonical_merkle_root(["leaf1", "leaf2"])
        self.assertEqual(len(root_hash), 64)
        src = textwrap.dedent(
            """\
            def sample(xs, flag):
                if flag and len(xs) > 1 or False:
                    for x in xs:
                        while x > 0:
                            x -= 1
                try:
                    with open("x") as f:
                        y = 1 if flag else 2
                        z = [i for i in xs if i > 0]
                except OSError:
                    pass
                match flag:
                    case True:
                        return 1
                    case _:
                        return 0
            """
        )
        cc = schemas_mod.canonical_ast_cyclomatic(src)
        self.assertGreaterEqual(cc, 10)

    def test_all_dataclass_validations_and_to_dict(self) -> None:
        # 1. CliCommandSpec
        with self.assertRaises(ValueError):
            schemas_mod.CliCommandSpec(name="  ")
        self.assertEqual(schemas_mod.CliCommandSpec(name="run", pack="p", help="h").to_dict()["name"], "run")

        # 2. McpToolSpec
        with self.assertRaises(ValueError):
            schemas_mod.McpToolSpec(name="")
        self.assertEqual(schemas_mod.McpToolSpec(name="t1").to_dict()["name"], "t1")

        # 3. FastApiRouterSpec
        with self.assertRaises(ValueError):
            schemas_mod.FastApiRouterSpec(pack=" ")
        self.assertEqual(schemas_mod.FastApiRouterSpec(pack="p", prefix="/p", routes_count=2).to_dict()["routes_count"], 2)

        # 4. WorkbenchViewSpec
        with self.assertRaises(ValueError):
            schemas_mod.WorkbenchViewSpec(id="", label="Lbl")
        with self.assertRaises(ValueError):
            schemas_mod.WorkbenchViewSpec(id="v1", label=" ")
        self.assertEqual(schemas_mod.WorkbenchViewSpec(id="v1", label="View 1").to_dict()["id"], "v1")

        # 5. Gate0RuleSpec
        with self.assertRaises(ValueError):
            schemas_mod.Gate0RuleSpec(rule_id="")
        self.assertEqual(schemas_mod.Gate0RuleSpec(rule_id="R1").to_dict()["rule_id"], "R1")

        # 6. HostAssetSpec
        with self.assertRaises(ValueError):
            schemas_mod.HostAssetSpec(pack="")
        with self.assertRaises(ValueError):
            schemas_mod.HostAssetSpec(pack="p", max_hook_chars=9000)
        self.assertEqual(schemas_mod.HostAssetSpec(pack="p").to_dict()["pack"], "p")

        # 7. DataVaultSpec
        with self.assertRaises(ValueError):
            schemas_mod.DataVaultSpec(vault_id="", relative_path="v")
        with self.assertRaises(ValueError):
            schemas_mod.DataVaultSpec(vault_id="v1", relative_path="   ")
        with self.assertRaises(ValueError):
            schemas_mod.DataVaultSpec(vault_id="v1", relative_path="../escape")
        self.assertEqual(schemas_mod.DataVaultSpec(vault_id="v1", relative_path="a//b").to_dict()["relative_path"], "a/b")

        # 8. PalaceTunnelSpec
        with self.assertRaises(ValueError):
            schemas_mod.PalaceTunnelSpec(id="")
        with self.assertRaises(ValueError):
            schemas_mod.PalaceTunnelSpec(id="t1", weight=-0.5)
        self.assertEqual(schemas_mod.PalaceTunnelSpec(id="t1").to_dict()["id"], "t1")

        # 9. PalaceWingSpec
        with self.assertRaises(ValueError):
            schemas_mod.PalaceWingSpec(id="", title="T")
        with self.assertRaises(ValueError):
            schemas_mod.PalaceWingSpec(id="w1", title="")
        self.assertEqual(schemas_mod.PalaceWingSpec(id="w1", title="Wing 1").to_dict()["id"], "w1")

        # 10. FactoryLineSpec
        with self.assertRaises(ValueError):
            schemas_mod.FactoryLineSpec(line_id="")
        with self.assertRaises(ValueError):
            schemas_mod.FactoryLineSpec(line_id="l1", private_quarantined=True, allow_public_release=True)
        self.assertEqual(schemas_mod.FactoryLineSpec(line_id="l1").to_dict()["line_id"], "l1")

        # 11. WorkflowFormulaSpec
        with self.assertRaises(ValueError):
            schemas_mod.WorkflowFormulaSpec(id="")
        self.assertEqual(schemas_mod.WorkflowFormulaSpec(id="wf1").to_dict()["id"], "wf1")

        # 12. AgentPersonaSpec
        with self.assertRaises(ValueError):
            schemas_mod.AgentPersonaSpec(agent_id="")
        self.assertEqual(schemas_mod.AgentPersonaSpec(agent_id="ag1").to_dict()["agent_id"], "ag1")

        # 13. SkillChainSpec
        with self.assertRaises(ValueError):
            schemas_mod.SkillChainSpec(chain_id="")
        with self.assertRaises(ValueError):
            schemas_mod.SkillChainSpec(chain_id="c1", modality="impossible")
        self.assertEqual(schemas_mod.SkillChainSpec(chain_id="c1").to_dict()["chain_id"], "c1")

        # 14. PreToolMiddlewareSpec
        with self.assertRaises(ValueError):
            schemas_mod.PreToolMiddlewareSpec(middleware_id="")
        self.assertEqual(schemas_mod.PreToolMiddlewareSpec(middleware_id="m1").to_dict()["middleware_id"], "m1")

        # 15. PostToolVerifierSpec
        with self.assertRaises(ValueError):
            schemas_mod.PostToolVerifierSpec(verifier_id="")
        self.assertEqual(schemas_mod.PostToolVerifierSpec(verifier_id="v1").to_dict()["verifier_id"], "v1")

        # 16. SecurityProfileSpec
        with self.assertRaises(ValueError):
            schemas_mod.SecurityProfileSpec(profile_id="")
        with self.assertRaises(ValueError):
            schemas_mod.SecurityProfileSpec(profile_id="s1", invariant_count=-1)
        with self.assertRaises(ValueError):
            schemas_mod.SecurityProfileSpec(profile_id="s1", max_hook_chars=8001)
        self.assertEqual(schemas_mod.SecurityProfileSpec(profile_id="s1").to_dict()["profile_id"], "s1")

        # 17. CommandAdvisorEntry
        with self.assertRaises(ValueError):
            schemas_mod.CommandAdvisorEntry(command_id="", command="echo hi")
        with self.assertRaises(ValueError):
            schemas_mod.CommandAdvisorEntry(command_id="c1", command=" ")
        self.assertEqual(schemas_mod.CommandAdvisorEntry(command_id="c1", command="echo ok").to_dict()["command_id"], "c1")

        # 18. OrgTopologySpec
        with self.assertRaises(ValueError):
            schemas_mod.OrgTopologySpec(org_id="")
        with self.assertRaises(ValueError):
            schemas_mod.OrgTopologySpec(org_id="o1", max_span_of_control=0)
        self.assertEqual(schemas_mod.OrgTopologySpec(org_id="o1").to_dict()["org_id"], "o1")

        # 19. McpResourceSpec
        with self.assertRaises(ValueError):
            schemas_mod.McpResourceSpec(uri="", name="res")
        with self.assertRaises(ValueError):
            schemas_mod.McpResourceSpec(uri="tqr://x", name="")
        self.assertEqual(schemas_mod.McpResourceSpec(uri="tqr://x", name="x").to_dict()["uri"], "tqr://x")

        # 20. ContextCodecSpec
        with self.assertRaises(ValueError):
            schemas_mod.ContextCodecSpec(codec_id="")
        codec = schemas_mod.ContextCodecSpec(
            codec_id="demo-codec",
            encode=lambda x: x,
            decode=lambda x: x,
            verify=lambda x: True,
            normalize=lambda x: x,
        )
        self.assertEqual(codec.name, "demo-codec")
        self.assertEqual(codec.capabilities(), ["encode", "decode", "verify", "normalize"])
        self.assertEqual(codec.to_dict()["codec_id"], "demo-codec")

    def test_all_normalizers_and_passthroughs(self) -> None:
        # CliCommandSpec normalizer
        cli_s = schemas_mod.normalize_cli_command("ping", default_pack="demo")
        self.assertIs(schemas_mod.normalize_cli_command(cli_s), cli_s)
        self.assertEqual(schemas_mod.normalize_cli_command({"command": "pong"}).name, "pong")

        # McpToolSpec normalizer
        tool_s = schemas_mod.normalize_mcp_tool({"name": "t1", "handler": lambda _: None})
        self.assertIs(schemas_mod.normalize_mcp_tool(tool_s), tool_s)

        class _ObjTool:
            name = "obj_tool"
            description = "desc"
            source = "demo"

            def __init__(self) -> None:
                self.inputSchema = {"type": "object"}

            def __call__(self, args: Any) -> Any:
                return args

        self.assertTrue(schemas_mod.normalize_mcp_tool(_ObjTool()).has_handler)

        # FastApiRouterSpec normalizer
        class _FakeRouter:
            prefix = "/api/v1/packs/alpha"
            routes = (1, 2, 3)

        r_tuple = schemas_mod.normalize_fastapi_router(("alpha", _FakeRouter()))
        self.assertIs(schemas_mod.normalize_fastapi_router(r_tuple), r_tuple)
        self.assertEqual(r_tuple.routes_count, 3)
        r_dict = schemas_mod.normalize_fastapi_router({"pack": "beta", "router": _FakeRouter()})
        self.assertEqual(r_dict.pack, "beta")
        r_obj = schemas_mod.normalize_fastapi_router(_FakeRouter())
        self.assertEqual(r_obj.pack, "alpha")

        # WorkbenchViewSpec normalizer
        v_s = schemas_mod.normalize_workbench_view({"view_id": "v1", "title": "V1"})
        self.assertIs(schemas_mod.normalize_workbench_view(v_s), v_s)

        # Gate0RuleSpec normalizer
        def _sample_rule(text: str) -> list[Any]:
            """First line doc."""
            return []

        g_fn = schemas_mod.normalize_gate0_rule(_sample_rule)
        self.assertIs(schemas_mod.normalize_gate0_rule(g_fn), g_fn)
        self.assertTrue(g_fn.is_callable)
        g_re = schemas_mod.normalize_gate0_rule({"id": "R2", "pattern": re.compile(r"abc")})
        self.assertEqual(g_re.pattern, "abc")

        # HostAssetSpec normalizer
        ha = schemas_mod.normalize_host_asset({"battery": "battery-alpha", "skills": ["s1"]})
        self.assertIs(schemas_mod.normalize_host_asset(ha), ha)
        self.assertEqual(ha.tier, "battery")

        # DataVaultSpec normalizer across read-only key variants
        dv0 = schemas_mod.normalize_data_vault({"id": "v0", "path": "vault/0", "read_only": True})
        self.assertTrue(dv0.read_only)
        dv1 = schemas_mod.normalize_data_vault({"id": "v1", "storage_root": "vault/a", "read_only_default": False})
        self.assertIs(schemas_mod.normalize_data_vault(dv1), dv1)
        self.assertFalse(dv1.read_only)
        dv2 = schemas_mod.normalize_data_vault({"id": "v2", "path": "vault/b", "read_only_cold_archive": True})
        self.assertTrue(dv2.read_only)
        dv3 = schemas_mod.normalize_data_vault({"id": "v3", "path": "vault/c", "mode": "rw"})
        self.assertFalse(dv3.read_only)

        # PalaceTunnelSpec + PalaceWingSpec normalizers
        tun_str = schemas_mod.normalize_palace_tunnel("wing-b", default_domain_a="wing-a")
        self.assertIs(schemas_mod.normalize_palace_tunnel(tun_str), tun_str)
        wing = schemas_mod.normalize_palace_wing(
            {"id": "wing-a", "tunnels": ["wing-b", {"target": "wing-c", "weight": 0.5}]}
        )
        self.assertIs(schemas_mod.normalize_palace_wing(wing), wing)
        self.assertEqual(len(wing.tunnels), 2)

        # FactoryLineSpec, WorkflowFormulaSpec, AgentPersonaSpec
        fl = schemas_mod.normalize_factory_line({"id": "line-1", "api_version": "1.0"})
        self.assertIs(schemas_mod.normalize_factory_line(fl), fl)
        wf = schemas_mod.normalize_workflow_formula({"name": "wf-1", "waves": ["w1"]})
        self.assertIs(schemas_mod.normalize_workflow_formula(wf), wf)
        ag = schemas_mod.normalize_agent_persona({"id": "ag-1", "tier": "fast"})
        self.assertIs(schemas_mod.normalize_agent_persona(ag), ag)

        # SkillChainSpec (including invalid modality fallback to usual)
        sc = schemas_mod.normalize_skill_chain(
            {"id": "ch-1", "steps": ["s1", "s2"], "modality": "bogus"}
        )
        self.assertIs(schemas_mod.normalize_skill_chain(sc), sc)
        self.assertEqual(sc.modality, "usual")
        self.assertEqual(sc.terminal_skill, "s2")

        # PreToolMiddlewareSpec + PostToolVerifierSpec (callable & dict & passthrough)
        def _mw_fn(payload: dict[str, Any]) -> None:
            return None

        mw_c = schemas_mod.normalize_pretool_middleware(_mw_fn)
        self.assertIs(schemas_mod.normalize_pretool_middleware(mw_c), mw_c)
        ver_c = schemas_mod.normalize_posttool_verifier(_mw_fn)
        self.assertIs(schemas_mod.normalize_posttool_verifier(ver_c), ver_c)
        ver_d = schemas_mod.normalize_posttool_verifier({"id": "v2", "extensions": ["py", ".json"]})
        self.assertEqual(ver_d.extensions, (".py", ".json"))

        # SecurityProfileSpec, CommandAdvisorEntry, OrgTopologySpec, McpResourceSpec, ContextCodecSpec
        sp = schemas_mod.normalize_security_profile({"id": "sp1", "rules": ["r1"]})
        self.assertIs(schemas_mod.normalize_security_profile(sp), sp)
        ca = schemas_mod.normalize_command_advisor_entry({"id": "ca1", "template": "pytest -q"})
        self.assertIs(schemas_mod.normalize_command_advisor_entry(ca), ca)
        ot = schemas_mod.normalize_org_topology({"id": "org1", "guilds": ["g1"]})
        self.assertIs(schemas_mod.normalize_org_topology(ot), ot)
        mr = schemas_mod.normalize_mcp_resource({"uri": "tqr://demo"})
        self.assertIs(schemas_mod.normalize_mcp_resource(mr), mr)
        cc_spec = schemas_mod.normalize_context_codec(
            {
                "id": "demo-c",
                "file_extensions": ["txt", ".md"],
                "handlers": {"encode": lambda x: x, "validate": lambda x: True, "parse": lambda x: x},
            }
        )
        self.assertIs(schemas_mod.normalize_context_codec(cc_spec), cc_spec)
        self.assertEqual(cc_spec.extensions, (".txt", ".md"))
        self.assertEqual(cc_spec.capabilities(), ["encode", "verify", "normalize"])

    def test_draft_2020_12_config_schema_constraints(self) -> None:
        """Validate generated Draft 2020-12 config.schema.json across schema keywords."""
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")

        schema = json.loads(planner_mod.render_config_schema_json())
        validator = jsonschema.Draft202012Validator(schema)

        # Valid IdentityDocument
        valid_identity = {
            "schema_version": "1.0",
            "framework": {
                "slug": "acme",
                "display_name": "ACME",
                "cli_binary": "acme",
                "env_prefix": "ACME",
                "mode": "standard",
                "pack_protocol": "harness-pack/v1",
                "accepted_protocols": ["harness-pack/v1", "acme-pack/v1"],
            },
        }
        self.assertEqual(list(validator.iter_errors(valid_identity)), [])

        # Reject enum, const, pattern, minLength, additionalProperties, required, oneOf
        bad_cases = [
            {"schema_version": "2.0", "framework": valid_identity["framework"]},  # const
            {
                "schema_version": "1.0",
                "framework": {**valid_identity["framework"], "mode": "bogus"},  # enum
            },
            {
                "schema_version": "1.0",
                "framework": {**valid_identity["framework"], "slug": "BAD!"},  # pattern
            },
            {
                "schema_version": "1.0",
                "framework": {**valid_identity["framework"], "display_name": ""},  # minLength
            },
            {
                "schema_version": "1.0",
                "framework": {**valid_identity["framework"], "extra_key": 1},  # additionalProperties
            },
            {"schema_version": "1.0", "framework": {"slug": "acme"}},  # required
        ]
        for bad in bad_cases:
            self.assertGreater(len(list(validator.iter_errors(bad))), 0)


# ===========================================================================
# 6. src/tqr/sdk/bridges.py
# ===========================================================================


class TestSdkBridges(unittest.TestCase):
    """Cover all 22 collect_* helpers, PackBridgeHub, and PackGateway edge cases."""

    def test_internal_helpers_and_invalid_item_skipping(self) -> None:
        self.assertEqual(bridges_mod._flatten_list_results([None, [1, 2], 3]), [1, 2, 3])

        class _HasDict:
            def to_dict(self) -> dict[str, Any]:
                return {"ok": True}

        self.assertEqual(bridges_mod._to_dict_item(_HasDict()), {"ok": True})
        self.assertEqual(bridges_mod._to_dict_item(_TopLevelPlainDC(7)), {"x": 7})
        self.assertIsNone(bridges_mod._to_dict_item(999))

        with tempfile.TemporaryDirectory() as tmp:
            _, _, cfg = _make_workspace(Path(tmp))
            reg = PackRegistry(config=cfg)

            class MixedPlugin:
                """Emits valid + malformed entries across all 22 hookspecs."""

                @hookimpl
                def register_cli_commands(self, subparsers: Any) -> list[str]:
                    return ["alpha-cmd"]

                @hookimpl
                def register_mcp_tools(self) -> list[dict[str, Any]]:
                    return [{"name": "alpha_tool", "pack": "alpha"}]

                @hookimpl
                def register_fastapi_routers(self) -> list[Any]:
                    return [("alpha", object())]

                @hookimpl
                def register_workbench_views(self) -> list[dict[str, Any]]:
                    return [{"id": "alpha-view", "label": "Alpha", "route": "/alpha"}]

                @hookimpl
                def register_gate0_rules(self) -> list[Any]:
                    return [{"rule_id": "R_ALPHA", "pattern": "forbidden_token"}]

                @hookimpl
                def register_host_assets(self) -> dict[str, Any]:
                    return {"pack": "", "skills": []}  # triggers normalize_host_asset ValueError

                @hookimpl
                def register_palace_wings(self) -> list[dict[str, Any]]:
                    return [{"id": "w1", "title": "Wing 1"}, {"id": ""}]

                @hookimpl
                def register_factory_lines(self) -> list[dict[str, Any]]:
                    return [{"line_id": "l1"}, {"line_id": ""}]

                @hookimpl
                def register_workflows(self) -> list[dict[str, Any]]:
                    return [{"id": "wf1"}, {"id": ""}]

                @hookimpl
                def register_data_vaults(self) -> list[dict[str, Any]]:
                    return [{"vault_id": "v1", "relative_path": "v/1"}, {"vault_id": ""}]

                @hookimpl
                def register_agents(self) -> list[Any]:
                    return [{"agent_id": "ag1"}, {"agent_id": ""}]

                @hookimpl
                def register_skill_chains(self) -> list[Any]:
                    return [{"chain_id": "c1"}, {"chain_id": ""}]

                @hookimpl
                def register_pretool_middleware(self) -> list[Any]:
                    return [{"middleware_id": "m1"}, {"middleware_id": ""}]

                @hookimpl
                def register_posttool_verifiers(self) -> list[Any]:
                    return [{"verifier_id": "v1"}, {"verifier_id": ""}]

                @hookimpl
                def register_security_profiles(self) -> list[Any]:
                    return [{"profile_id": "p1"}, {"profile_id": ""}]

                @hookimpl
                def register_command_advisor(self) -> list[Any]:
                    return [{"command_id": "cmd1", "command": "echo hi"}, {"command_id": ""}]

                @hookimpl
                def register_org_topology(self) -> list[Any]:
                    return [{"org_id": "o1"}, {"org_id": ""}]

                @hookimpl
                def register_mcp_resources(self) -> list[Any]:
                    return [{"uri": "tqr://a", "name": "a"}, {"uri": ""}]

                @hookimpl
                def register_context_codecs(self) -> list[Any]:
                    return [
                        {
                            "codec_id": "codec-a",
                            "extensions": [".dca"],
                            "encode": lambda payload, **kw: f"enc:{payload}:{kw.get('tag', '')}",
                            "decode": lambda payload: f"dec:{payload}",
                            "verify": lambda payload: bool(payload),
                            "normalize": lambda payload: str(payload).strip(),
                        },
                        {"codec_id": "codec-partial"},  # no operations
                        {"codec_id": ""},  # invalid -> skipped
                    ]

                @hookimpl
                def register_workbench_assets(self) -> dict[str, Any]:
                    return {"styles": ["a.css"], "scripts": ["a.js"]}

                @hookimpl
                def register_audit_extensions(self) -> dict[str, Any]:
                    return {"extra_binary_extensions": [".bin"]}

                @hookimpl
                def register_plugin_lifecycle(self) -> dict[str, Any]:
                    return {"on_activate": "ready"}

            reg.register_plugin(MixedPlugin())
            hub = bridges_mod.PackBridgeHub(reg)
            self.assertEqual(hub.cli_commands(None), ["alpha-cmd"])
            self.assertEqual(hub.host_asset_specs(), [])
            self.assertEqual(len(hub.palace_wing_specs()), 1)
            self.assertEqual(len(hub.factory_line_specs()), 1)
            self.assertEqual(len(hub.workflow_formula_specs()), 1)
            self.assertEqual(len(hub.data_vault_specs()), 1)
            self.assertEqual(len(hub.agents()), 1)
            self.assertEqual(len(hub.skill_chains()), 1)
            self.assertEqual(len(hub.pretool_middleware()), 1)
            self.assertEqual(len(hub.posttool_verifiers()), 1)
            self.assertEqual(len(hub.security_profiles()), 1)
            self.assertEqual(len(hub.command_advisor()), 1)
            self.assertEqual(len(hub.org_topology()), 1)
            self.assertEqual(len(hub.mcp_resources()), 1)
            self.assertEqual(len(hub.workbench_assets()), 1)
            self.assertEqual(len(hub.audit_extensions()), 1)
            self.assertEqual(len(hub.plugin_lifecycle()), 1)
            summary = hub.summary()
            self.assertEqual(summary["context_codecs"], 2)

            gw = bridges_mod.PackGateway(reg)
            # Lookup by extension (without dot) and missing codec
            self.assertEqual(gw.get_codec("dca").codec_id, "codec-a")  # type: ignore[union-attr]
            self.assertIsNone(gw.get_codec("missing-codec"))

            self.assertEqual(gw.encode("codec-a", "hi", tag="v1"), "enc:hi:v1")
            self.assertEqual(gw.decode("codec-a", "hi"), "dec:hi")
            self.assertTrue(gw.verify("codec-a", "hi"))
            self.assertEqual(gw.normalize("codec-a", "  hi  "), "hi")

            with self.assertRaises(KeyError):
                gw.invoke_codec("no-such-codec", "encode", "x")
            with self.assertRaises(NotImplementedError):
                gw.invoke_codec("codec-partial", "encode", "x")
            with self.assertRaises(NotImplementedError):
                gw.invoke_codec("codec-a", "unknown_op", "x")

            snap = gw.snapshot()
            self.assertEqual(snap["codecs_count"], 2)
            self.assertEqual(snap["mcp_tools_count"], 1)
            self.assertEqual(snap["workbench_views_count"], 1)


# ===========================================================================
# 7. src/tqr/sdk/registry.py
# ===========================================================================


class TestSdkRegistry(unittest.TestCase):
    """Cover FallbackPluginManager, module loader, lock SHA-256, states, and entry_points."""

    def test_fallback_plugin_manager_and_hook_caller(self) -> None:
        pm = registry_mod._FallbackPluginManager("demo_ns")
        self.assertIsNone(pm.add_hookspecs(HarnessPackSpec))

        class _P1:
            def register_mcp_tools(self) -> list[dict[str, str]]:
                return [{"name": "t1"}]

        class _P2:
            def register_mcp_tools(self) -> None:
                return None

        p1, p2 = _P1(), _P2()
        n1 = pm.register(p1, name="p1")
        pm.register(p1, name="p1")  # idempotent
        n2 = pm.register(p2)
        self.assertEqual(n1, "p1")
        self.assertTrue(n2.startswith("_P2_"))
        self.assertEqual(pm.get_plugins(), {p1, p2})
        self.assertTrue(pm.is_registered(p1))
        self.assertIs(pm.get_plugin("p1"), p1)
        self.assertIsNone(pm.get_plugin("absent"))
        results = pm.hook.register_mcp_tools()
        self.assertEqual(results, [[{"name": "t1"}]])

    def test_extract_plugin_and_local_entry_module_loader(self) -> None:
        # explicit plugin_class, PLUGIN, create_plugin, auto-scan, missing
        mod_cls = types.ModuleType("fake_mod_cls")
        class _NamedPlug:
            pass
        mod_cls.MyPlug = _NamedPlug  # type: ignore[attr-defined]
        self.assertIsInstance(registry_mod._extract_plugin_from_module(mod_cls, "MyPlug"), _NamedPlug)
        self.assertIsNone(registry_mod._extract_plugin_from_module(mod_cls, "Missing"))

        mod_attr = types.ModuleType("fake_mod_attr")
        mod_attr.PLUGIN = _NamedPlug()  # type: ignore[attr-defined]
        self.assertIsInstance(registry_mod._extract_plugin_from_module(mod_attr), _NamedPlug)

        mod_factory = types.ModuleType("fake_mod_factory")
        mod_factory.create_plugin = lambda: _NamedPlug()  # type: ignore[attr-defined]
        self.assertIsInstance(registry_mod._extract_plugin_from_module(mod_factory), _NamedPlug)

        mod_auto = types.ModuleType("fake_mod_auto")
        class _AutoPlug:
            def register_mcp_tools(self) -> list[Any]:
                return []
        _AutoPlug.__module__ = "fake_mod_auto"
        mod_auto.AutoPlug = _AutoPlug  # type: ignore[attr-defined]
        self.assertIsInstance(registry_mod._extract_plugin_from_module(mod_auto), _AutoPlug)

        mod_empty = types.ModuleType("fake_mod_empty")
        self.assertIsNone(registry_mod._extract_plugin_from_module(mod_empty))

        # _load_local_entry_module edge cases
        info_none = PackInfo(name="p-none", version="1.0", protocol="harness-pack/v1", tier="public", path=None)
        self.assertIsNone(registry_mod._load_local_entry_module(info_none))

        info_nopath = PackInfo(
            name="p-nopath",
            version="1.0",
            protocol="harness-pack/v1",
            tier="public",
            path=None,
            entry_module="nonexistent_demo_pkg.mod:Cls",
        )
        self.assertIsNone(registry_mod._load_local_entry_module(info_nopath))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Empty rel_parts ("...")
            info_dots = PackInfo(
                name="p-dots",
                version="1.0",
                protocol="harness-pack/v1",
                tier="public",
                path=root,
                entry_module="...",
            )
            with mock.patch.object(registry_mod.importlib, "import_module", side_effect=ImportError("no")):
                self.assertIsNone(registry_mod._load_local_entry_module(info_dots))

            # Missing candidate file -> None
            info_miss = PackInfo(
                name="p-miss",
                version="1.0",
                protocol="harness-pack/v1",
                tier="public",
                path=root,
                entry_module="no_such_mod_xyz",
            )
            self.assertIsNone(registry_mod._load_local_entry_module(info_miss))

            # Package with __init__.py + relative import
            pkg_root = root / "pack_real"
            (pkg_root / "src" / "demo_relpkg").mkdir(parents=True)
            (pkg_root / "src" / "demo_relpkg" / "__init__.py").write_text("FLAG = 1\n", encoding="utf-8")
            (pkg_root / "src" / "demo_relpkg" / "helper.py").write_text("VALUE = 42\n", encoding="utf-8")
            (pkg_root / "src" / "demo_relpkg" / "plugin.py").write_text(
                "from .helper import VALUE\n"
                "class DemoPlug:\n"
                "    val = VALUE\n"
                "    def register_mcp_tools(self):\n"
                "        return [{'name': 'rel_tool'}]\n",
                encoding="utf-8",
            )
            info_rel = PackInfo(
                name="demo-rel",
                version="1.0",
                protocol="harness-pack/v1",
                tier="public",
                path=pkg_root,
                entry_module="demo_relpkg.plugin:DemoPlug",
            )
            try:
                loaded = registry_mod._load_local_entry_module(info_rel)
                self.assertIsNotNone(loaded)
                self.assertEqual(loaded.val, 42)

                # _ensure_parent_package appends extra path to existing sys.modules entry
                extra_dir = root / "extra_pkg_dir"
                extra_dir.mkdir()
                created: list[str] = []
                registry_mod._ensure_parent_package("demo_relpkg", extra_dir, created)
                self.assertIn(str(extra_dir), list(sys.modules["demo_relpkg"].__path__))

                # Colliding top_pkg in sys.modules triggers synth_root branch + namespace pkg (no __init__.py)
                pkg_collide = root / "pack_collide"
                (pkg_collide / "src" / "demo_relpkg").mkdir(parents=True)
                (pkg_collide / "src" / "demo_relpkg" / "mod2.py").write_text(
                    "class AltPlug:\n"
                    "    def register_mcp_tools(self):\n"
                    "        return []\n",
                    encoding="utf-8",
                )
                info_col = PackInfo(
                    name="demo-collide",
                    version="1.0",
                    protocol="harness-pack/v1",
                    tier="public",
                    path=pkg_collide,
                    entry_module="demo_relpkg.mod2:AltPlug",
                )
                loaded_alt = registry_mod._load_local_entry_module(info_col)
                self.assertIsNotNone(loaded_alt)
                self.assertEqual(type(loaded_alt).__name__, "AltPlug")

                # Broken syntax / runtime error rolls back sys.modules cleanly
                pkg_bad = root / "pack_bad"
                (pkg_bad / "src" / "broken_pkg_xyz").mkdir(parents=True)
                (pkg_bad / "src" / "broken_pkg_xyz" / "entry.py").write_text(
                    "raise RuntimeError('boom')\n", encoding="utf-8"
                )
                info_bad = PackInfo(
                    name="demo-bad",
                    version="1.0",
                    protocol="harness-pack/v1",
                    tier="public",
                    path=pkg_bad,
                    entry_module="broken_pkg_xyz.entry",
                )
                with self.assertRaises(RuntimeError):
                    registry_mod._load_local_entry_module(info_bad)
                self.assertNotIn("broken_pkg_xyz.entry", sys.modules)
                self.assertNotIn("broken_pkg_xyz", sys.modules)
            finally:
                for key in list(sys.modules):
                    if key.startswith(("demo_relpkg", "tqr_dynamic_pack_demo_")):
                        sys.modules.pop(key, None)

    def test_discovery_lock_sha_states_symlinks_and_entrypoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, cfg_dir, cfg = _make_workspace(Path(tmp), active_profile="minimal")

            # 1. Corrupt packs.lock -> parse error reported
            (cfg_dir / "packs.lock").write_text("[[packs\n broken = [", encoding="utf-8")
            reg_corrupt = PackRegistry.discover(cfg, verify_lock=True)
            self.assertTrue(any("packs.lock parse error" in e for e in reg_corrupt.load_errors))

            # 2. Valid packs in public, private, installed-packs, maintenance, and projected plugin symlink
            pub_dir = cfg.packs_dir / "public" / "alpha-pack"
            pub_mf = _write_pack_manifest(pub_dir, name="alpha-pack")
            sha_ok = hashlib.sha256(pub_mf.read_bytes()).hexdigest()

            bad_sha_dir = cfg.packs_dir / "public" / "tampered-pack"
            _write_pack_manifest(bad_sha_dir, name="tampered-pack")

            susp_dir = cfg.packs_dir / "public" / "susp-pack"
            _write_pack_manifest(susp_dir, name="susp-pack")

            priv_dir = cfg.packs_dir / "private" / "priv-pack"
            _write_pack_manifest(priv_dir, name="priv-pack", tier="private")

            maint_dir = cfg.umbrella_src_dir / "tqr-maintenance"
            _write_pack_manifest(maint_dir, name="tqr-maintenance")

            # Installed pack + duplicate symlink under plugins_dir pointing into packs_dir (excluded)
            inst_cur = cfg.data_dir / "installed-packs" / "alpha-pack" / "current"
            _write_pack_manifest(inst_cur, name="alpha-pack")
            (cfg.plugins_dir / "proj-alpha").symlink_to(pub_dir)
            (cfg.plugins_dir / "public").mkdir(parents=True, exist_ok=True)
            (cfg.plugins_dir / "public" / "proj-susp").symlink_to(susp_dir)

            (cfg_dir / "packs.lock").write_text(
                textwrap.dedent(
                    f"""\
                    lock_version = 1
                    [[packs]]
                    name = "alpha-pack"
                    path = "{pub_dir}"
                    manifest_sha256 = "{sha_ok}"
                    state = "active"

                    [[packs]]
                    name = "tampered-pack"
                    path = "{bad_sha_dir}"
                    manifest_sha256 = "{'0' * 64}"
                    state = "active"

                    [[packs]]
                    name = "susp-pack"
                    path = "{susp_dir}"
                    state = "suspended"

                    [[packs]]
                    name = "ep-susp"
                    state = "suspended"

                    [[packs]]
                    name = "ep-real-susp"
                    state = "ignored"
                    """
                ),
                encoding="utf-8",
            )

            class _FakeDist:
                version = "2.3.4"

            class _FakeEP:
                def __init__(self, name: str, loader: Any, value: str = "x:Y") -> None:
                    self.name = name
                    self._loader = loader
                    self.value = value
                    self.dist = _FakeDist()

                def load(self) -> Any:
                    return self._loader()

            class _EpOk:
                tier = "public"
                pack_protocol = "harness-pack/v1"

            class _EpBadProto:
                tier = "public"
                pack_protocol = "unknown/v9"

            class _EpPrivate:
                tier = "private"
                pack_protocol = "harness-pack/v1"

            class _EpRenamedSusp:
                PACK_INFO = PackInfo(
                    name="ep-real-susp",
                    version="1.0.0",
                    protocol="harness-pack/v1",
                    tier="public",
                    path=None,
                )

            fake_eps = [
                _FakeEP("ep-ok", lambda: _EpOk),
                _FakeEP("ep-ok", lambda: _EpOk),  # duplicate name skipped
                _FakeEP("ep-susp", lambda: _EpOk),  # suspended in lock
                _FakeEP("ep-boom", lambda: (_ for _ in ()).throw(RuntimeError("ep fail"))),
                _FakeEP("BAD NAME!", lambda: _EpOk),  # invalid PackInfo metadata
                _FakeEP("ep-badproto", lambda: _EpBadProto),
                _FakeEP("ep-priv", lambda: _EpPrivate),  # blocked by minimal profile
                _FakeEP("ep-alias", lambda: _EpRenamedSusp),  # info.name ignored in lock
            ]

            with mock.patch.object(
                importlib.metadata,
                "entry_points",
                side_effect=lambda group="": fake_eps if group == "harness.packs.v1" else [],
            ):
                reg = PackRegistry.discover(cfg, verify_lock=True, include_disabled=False)
                self.assertIsNotNone(reg.get_pack("alpha-pack"))
                self.assertIsNotNone(reg.get_pack("ep-ok"))
                self.assertIsNone(reg.get_pack("tampered-pack"))
                self.assertIsNone(reg.get_pack("susp-pack"))
                self.assertIsNone(reg.get_pack("priv-pack"))
                self.assertIsNone(reg.get_pack("ep-priv"))
                self.assertTrue(any("SHA-256 mismatch" in e for e in reg.load_errors))
                self.assertTrue(any("ep-boom" in e for e in reg.load_errors))
                self.assertTrue(any("invalid metadata" in e for e in reg.load_errors))
                self.assertTrue(any("rejected protocol" in e for e in reg.load_errors))

                # include_disabled=True includes suspended/ignored & private packs
                reg_all = PackRegistry.discover(cfg, verify_lock=False, include_disabled=True)
                self.assertIsNotNone(reg_all.get_pack("susp-pack"))
                self.assertIsNotNone(reg_all.get_pack("ep-susp"))
                self.assertIsNotNone(reg_all.get_pack("ep-real-susp"))
                self.assertIsNotNone(reg_all.get_pack("priv-pack"))

            # register_plugin with PACK_INFO attr, duplicate name registration, call_hook
            class _InlineP:
                PACK_INFO = PackInfo(
                    name="inline-pack",
                    version="1.0.0",
                    protocol="harness-pack/v1",
                    tier="public",
                    path=None,
                )

                @hookimpl
                def register_mcp_tools(self) -> list[dict[str, str]]:
                    return [{"name": "inline_tool"}]

            reg2 = PackRegistry(config=cfg)
            reg2.register_plugin(_InlineP())
            reg2.register_plugin(_InlineP())  # second distinct instance with same name
            self.assertEqual(len(reg2.call_hook("register_mcp_tools")), 2)
            self.assertEqual(len(reg2.list_by_tier("public")), 1)
            self.assertEqual(reg2.list_pack_states().get("inline-pack"), "active")

            bad_info = PackInfo(
                name="bad-proto-pack",
                version="1.0.0",
                protocol="alien-pack/v9",
                tier="public",
                path=None,
            )
            with self.assertRaises(ValueError):
                reg2.register_plugin(object(), pack_info=bad_info)


# ===========================================================================
# 8. src/tqr/sdk/client.py
# ===========================================================================


class _FakeHTTPResponse:
    def __init__(self, payload: Any) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class TestSdkClient(unittest.TestCase):
    """Cover local and remote HTTP modes across all TqrClient namespaces."""

    def test_local_mode_all_namespaces_and_pack_facades(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, _, cfg = _make_workspace(Path(tmp))
            reg = PackRegistry(config=cfg)

            async def _async_handler(args: dict[str, Any]) -> dict[str, Any]:
                return {"async_ok": True, "args": args}

            class ToolPack:
                @hookimpl
                def register_mcp_tools(self) -> list[Any]:
                    return [
                        "not-a-mapping",
                        {"name": "", "handler": lambda a: a},
                        {"name": "sdd_plan", "handler": lambda a: {"planned": a}},
                        {"name": "sdd-async", "handler": _async_handler},
                    ]

                @hookimpl
                def register_palace_wings(self) -> list[dict[str, Any]]:
                    return [{"id": "wing-demo", "title": "Demo Wing", "halls": ["hall-1"]}]

            class EmptyToolsPack:
                @hookimpl
                def register_mcp_tools(self) -> list[Any]:
                    return []

            reg.register_plugin(EmptyToolsPack())
            reg.register_plugin(ToolPack())
            client = client_mod.TqrClient(config=cfg, registry=reg)
            self.assertFalse(client.is_remote)

            # gate0
            scan = client.gate0.scan("hello clean text", allow_loopback=True)
            self.assertTrue(scan["passed"])
            self.assertEqual(client.gate0.enforce_budget("abc", max_chars=100), "abc")

            # quipu
            att = client.quipu.attest("subj", {"a": 1})
            self.assertEqual(att["subject"], "subj")
            att_obj = attest_payload("subj", {"a": 1})
            self.assertTrue(client.quipu.verify_attestation(att_obj, {"a": 1}))
            rec = client.quipu.record({"k": "v"})
            chain_res = client.quipu.verify_record_chain([rec])
            self.assertTrue(chain_res["valid"])
            v21 = client.quipu.verify_v21({"schema_version": "QUIPU/2.1", "records": [rec]})
            self.assertIn("valid", v21)

            # qloom (valid + conflicting weave + verify_packet)
            w_conflict = client.qloom.verify_weave(
                [
                    {"task_id": "t1", "write_set": ["a.py"]},
                    {"task_id": "t2", "write_set": ["a.py"]},
                ]
            )
            self.assertFalse(w_conflict["valid"])
            self.assertGreater(len(w_conflict["conflicts"]), 0)
            pkt = client.qloom.verify_packet({"packet_id": "p1", "tasks": []})
            self.assertIn("valid", pkt)

            # toon
            encoded = client.toon.encode([{"a": "1", "b": "2"}])
            self.assertEqual(len(client.toon.decode(encoded)), 1)

            # fsm & pdd
            fsm_ok = client.fsm.validate([TaskState.REASONING, "STATE_SYNTHESIS"])
            self.assertTrue(fsm_ok["valid"])
            fuzz_res = client.fsm.fuzz(trials=10, seed=7)
            self.assertGreaterEqual(len(fuzz_res), 1)
            pdd_res = client.pdd.validate_model(
                ProductModel(name="demo", version="1.0.0")
            )
            self.assertTrue(pdd_res["valid"])
            self.assertTrue(client.pdd.validate_model({"name": "demo2", "version": "1.0.0"})["valid"])

            # palace & vaults local
            wings = client.palace.wings()
            self.assertGreaterEqual(len(wings), 1)
            trav = client.palace.traverse(wings[0]["id"])
            self.assertIn("ranked_wings", trav)
            search_res = client.palace.search("Demo")
            self.assertIsInstance(search_res, dict)
            self.assertIsInstance(client.vaults.list_indexes(), list)
            self.assertIsInstance(client.vaults.search("demo"), dict)
            self.assertIsInstance(client.vaults.search("demo", index_id="missing-idx"), dict)

            # pack facade namespace (sync, async, __getattr__, private attr, missing tool)
            self.assertEqual(client.sdd.list_tools(), ["sdd-async", "sdd_plan"])
            self.assertEqual(client.sdd.plan(step=1), {"planned": {"step": 1}})
            self.assertEqual(client.sdd.call("sdd-async", v=9), {"async_ok": True, "args": {"v": 9}})
            with self.assertRaises(AttributeError):
                _ = client.sdd._hidden
            with self.assertRaises(KeyError):
                client.call_pack_tool("nonexistent_tool")

            # health & doctor local, plus _build_request in local mode raises RuntimeError
            self.assertEqual(client.health()["status"], "ok")
            self.assertIn("kernel", client.doctor())
            with self.assertRaises(RuntimeError):
                client._build_request("/health")

    def test_remote_mode_http_and_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, _, cfg = _make_workspace(Path(tmp))
            reg = PackRegistry(config=cfg)
            base = f"http://{planner_mod.DEFAULT_LOOPBACK_HOST}:8010/"
            client = client_mod.TqrClient(
                config=cfg,
                registry=reg,
                base_url=base,
                capability_token="cap-secret-123",
                timeout=5.0,
            )
            self.assertTrue(client.is_remote)

            captured_reqs: list[Any] = []

            def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
                captured_reqs.append((req.full_url, req.headers, req.data, timeout))
                if req.full_url.endswith("/api/v1/palace/wings"):
                    return _FakeHTTPResponse({"wings": [{"id": "w1"}]})
                if req.full_url.endswith("/list-endpoint"):
                    return _FakeHTTPResponse([1, 2, 3])
                return _FakeHTTPResponse({"status": "ok", "remote": True})

            with mock.patch.object(client_mod.urllib.request, "urlopen", side_effect=_fake_urlopen):
                self.assertEqual(client.health()["status"], "ok")
                self.assertTrue(client.doctor()["remote"])
                self.assertTrue(client.gate0.scan("hi")["remote"])
                self.assertEqual(client.palace.wings(), [{"id": "w1"}])
                self.assertTrue(client.palace.traverse("w1")["remote"])
                self.assertTrue(client.palace.search("q")["remote"])
                self.assertTrue(client.call_pack_tool("demo_tool", k="v")["remote"])
                # Non-dict JSON responses wrapped in {"data": ...}
                self.assertEqual(client._get("/list-endpoint"), {"data": [1, 2, 3]})
                self.assertEqual(client._post("/list-endpoint", {"a": 1}), {"data": [1, 2, 3]})

            # Verify capability token header sent
            self.assertEqual(captured_reqs[0][1].get("X-tqr-capability-token"), "cap-secret-123")

            # Unsupported scheme rejected
            bad_client = client_mod.TqrClient(config=cfg, registry=reg, base_url="ftp://127.0.0.1:8010")
            with self.assertRaises(ValueError):
                bad_client.health()

            # HTTP / URL / timeout / JSON decode errors propagate cleanly
            http_err = urllib.error.HTTPError(base, 500, "err", {}, io.BytesIO(b"fail"))  # type: ignore[arg-type]
            try:
                with mock.patch.object(
                    client_mod.urllib.request,
                    "urlopen",
                    side_effect=http_err,
                ), self.assertRaises(urllib.error.HTTPError):
                    client.health()
            finally:
                http_err.close()

            with mock.patch.object(
                client_mod.urllib.request,
                "urlopen",
                side_effect=urllib.error.URLError("refused"),
            ), self.assertRaises(urllib.error.URLError):
                client.health()

            class _BadJsonResp:
                def read(self) -> bytes:
                    return b"{not-json"

                def __enter__(self) -> _BadJsonResp:
                    return self

                def __exit__(self, *args: Any) -> None:
                    return None

            with (
                mock.patch.object(client_mod.urllib.request, "urlopen", return_value=_BadJsonResp()),
                self.assertRaises(json.JSONDecodeError),
            ):
                client.health()


# ===========================================================================
# 9. src/tqr/installer/presets.py
# ===========================================================================


class TestInstallerPresets(unittest.TestCase):
    """Cover battery catalog discovery, validators, resolve_preset, and selection mapping."""

    def test_catalog_toml_manifest_fallback_and_config_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing / corrupt catalog.toml
            self.assertEqual(presets_mod._load_catalog_toml(root / "missing.toml")[0], [])
            bad_cat = root / "bad.toml"
            bad_cat.write_text("[[plugins\nbroken", encoding="utf-8")
            self.assertEqual(presets_mod._load_catalog_toml(bad_cat)[0], [])

            # Rich catalog.toml with non-battery, quarantined, bad name, and underscore preset alias
            cat_dir = root / "cat-dir"
            cat_dir.mkdir()
            cat_file = cat_dir / "catalog.toml"
            cat_file.write_text(
                textwrap.dedent(
                    """\
                    plugins = [
                      "not-a-dict",
                      { name = "battery-alpha", tier = "battery", description = "Alpha bat", presets = ["minimal", "recommended"] },
                      { name = "battery-priv", tier = "battery", private_quarantined = true },
                      { name = "invalid_bat", tier = "battery" },
                      { name = "pub-pack", tier = "public" },
                    ]

                    [presets]
                    full_generic = ["battery-alpha", "battery-beta"]
                    """
                ),
                encoding="utf-8",
            )
            ids, descs, pmap = presets_mod.discover_battery_catalog(catalog_path=cat_dir)
            self.assertEqual(ids, ("battery-alpha", "battery-beta"))
            self.assertEqual(descs["battery-alpha"], "Alpha bat")
            self.assertEqual(pmap["full-generic"], ("battery-alpha", "battery-beta"))

            # Empty search dir
            empty_dir = root / "empty"
            empty_dir.mkdir()
            e_ids, _, _ = presets_mod.discover_battery_catalog(search_paths=[empty_dir])
            self.assertEqual(e_ids, ())

            # pack.toml fallback without catalog.toml (direct, nested, batteries/, corrupt, private, invalid)
            scan_root = root / "scan"
            _write_pack_manifest(scan_root, name="battery-direct", tier="battery")
            _write_pack_manifest(scan_root / "battery-nested", name="battery-nested", tier="battery", nested_table=True)
            _write_pack_manifest(scan_root / "batteries" / "battery-deep", name="battery-deep", tier="battery")
            _write_pack_manifest(scan_root / "pub-ignored", name="pub-ignored", tier="public")
            bad_bat = scan_root / "bad-name"
            bad_bat.mkdir()
            (bad_bat / "pack.toml").write_text('name = "notbat"\ntier = "battery"\n', encoding="utf-8")
            corrupt_bat = scan_root / "corrupt-bat"
            corrupt_bat.mkdir()
            (corrupt_bat / "pack.toml").write_text("broken = [", encoding="utf-8")

            m_ids, _, _ = presets_mod.discover_battery_catalog(
                search_paths=[root / "nonexistent", scan_root, scan_root]
            )
            self.assertEqual(set(m_ids), {"battery-direct", "battery-nested", "battery-deep"})

            # Auto-discover catalog.toml directly via search_paths (without catalog_path)
            sc_ids, _, _ = presets_mod.discover_battery_catalog(search_paths=[cat_dir])
            self.assertEqual(sc_ids, ("battery-alpha", "battery-beta"))

            # Sibling catalog discovery
            self.assertEqual(presets_mod._sibling_catalog_files(root / "no-dir"), [])
            sib_base = root / "sib-base"
            (sib_base / "tqr-packs").mkdir(parents=True)
            (sib_base / "tqr-packs" / "catalog.toml").write_text(cat_file.read_text(), encoding="utf-8")
            (sib_base / "demo-packs").mkdir(parents=True)
            (sib_base / "demo-packs" / "catalog.toml").write_text(cat_file.read_text(), encoding="utf-8")
            sibs = presets_mod._sibling_catalog_files(sib_base)
            self.assertEqual(len(sibs), 2)

            # Config-driven discovery with [plugins].catalogs (relative path + dir + empty)
            cfg_base = root / "cfg-base"
            (cfg_base / "rel-cats").mkdir(parents=True)
            (cfg_base / "rel-cats" / "catalog.toml").write_text(cat_file.read_text(), encoding="utf-8")
            fake_cfg = types.SimpleNamespace(
                packs_dir=sib_base / "tqr-packs",
                config_dir=cfg_base,
                core_dir=sib_base / "tqr-core",
                packs_search_paths=[scan_root],
                raw={"plugins": {"catalogs": ["rel-cats", "", str(cat_file)]}},
            )
            c_ids, _, _ = presets_mod.discover_battery_catalog(config=fake_cfg)
            self.assertIn("battery-alpha", c_ids)
            self.assertIn("battery-direct", c_ids)

            # Config with core_dir sibling discovery when no explicit catalogs
            fake_cfg2 = types.SimpleNamespace(
                packs_dir=root / "absent",
                config_dir=cfg_base,
                core_dir=sib_base / "tqr-core",
                packs_search_paths=[],
                raw={},
            )
            c_ids2, _, _ = presets_mod.discover_battery_catalog(config=fake_cfg2)
            self.assertIn("battery-alpha", c_ids2)

    def test_getattr_validators_resolve_preset_and_selection(self) -> None:
        # __getattr__ lazy attributes + AttributeError
        _ = presets_mod.PUBLIC_SAFE_BATTERIES
        _ = presets_mod.BATTERY_DESCRIPTIONS
        _ = presets_mod.BATTERY_PRESETS
        with self.assertRaises(AttributeError):
            _ = presets_mod.DOES_NOT_EXIST_ATTR

        # validate_slug fallback branch (when tqr.identity import mocked out)
        with mock.patch.dict(sys.modules, {"tqr.identity": None}):
            self.assertEqual(presets_mod.validate_slug("acme-os"), "acme-os")
            with self.assertRaises(ValueError):
                presets_mod.validate_slug("BAD_SLUG")

        # validate_batteries: duplicates, blanks, allow_unlisted, invalid pattern, unlisted rejection
        self.assertEqual(
            presets_mod.validate_batteries(
                ["battery-alpha", " ", "battery-alpha", "battery-beta"],
                allow_unlisted=True,
            ),
            ("battery-alpha", "battery-beta"),
        )
        with self.assertRaises(ValueError):
            presets_mod.validate_batteries(["not-a-battery"], allow_unlisted=True)
        with self.assertRaises(ValueError):
            presets_mod.validate_batteries(["battery-missing"], catalog=["battery-alpha"])

        # resolve_preset edge cases
        with tempfile.TemporaryDirectory() as tmp:
            cat = Path(tmp) / "catalog.toml"
            cat.write_text(
                'plugins = [{ name = "battery-alpha", tier = "battery", presets = ["minimal"] }]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                presets_mod.resolve_preset("custom", None, catalog_path=cat)
            with self.assertRaises(ValueError):
                presets_mod.resolve_preset("unknown-preset", catalog_path=cat)
            self.assertEqual(
                presets_mod.resolve_preset("minimal", ["battery-alpha"], catalog_path=cat),
                ("battery-alpha",),
            )
            self.assertEqual(
                presets_mod.resolve_preset("custom", ["battery-alpha"], catalog_path=cat),
                ("battery-alpha",),
            )

        # validate_host_adapters
        self.assertEqual(
            presets_mod.validate_host_adapters(["antigravity", " ", "kilo", "kilo"]),
            ("antigravity", "kilo"),
        )
        with self.assertRaises(ValueError):
            presets_mod.validate_host_adapters(["unknown-ide"])

        # load_preset_file missing
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                presets_mod.load_preset_file(Path(tmp) / "nope.toml")

            home = Path(tmp) / "home"
            home.mkdir()
            # selection_from_mapping errors & branches
            with self.assertRaises(ValueError):
                presets_mod.selection_from_mapping({"mode": "bad-mode"}, home=home)
            with self.assertRaises(ValueError):
                presets_mod.selection_from_mapping(
                    {"framework": {"pack_protocol": "wrong/v2"}}, home=home
                )
            with self.assertRaises(ValueError):
                presets_mod.selection_from_mapping({"active_profile": "bad-prof"}, home=home)

            sel = presets_mod.selection_from_mapping(
                {
                    "framework": {
                        "slug": "acme-lab",
                        "accepted_protocols": ["acme-lab-pack/v1"],
                    },
                    "batteries": {"preset": "minimal", "enabled": []},
                    "hosts": ["antigravity", "kilo"],
                    "external_packs": ["/tmp/ext-one", {"name": "ext-two", "source": "/tmp/ext-two"}],
                },
                home=home,
            )
            self.assertIn("harness-pack/v1", sel.accepted_protocols)
            self.assertEqual(sel.env_prefix, "ACME_LAB")
            self.assertEqual(sel.cli_binary, "acme-lab")
            self.assertEqual(sel.mcp_server_name, "acme-lab-mcp")
            self.assertEqual(sel.hook_binary_name, "acme-lab-hook")
            self.assertEqual(sel.maintenance_binary_name, "acme-lab-maintenance")
            self.assertEqual(len(sel.external_packs), 2)
            self.assertEqual(sel.to_dict()["env_prefix"], "ACME_LAB")


# ===========================================================================
# 10. src/tqr/hooks/middleware.py
# ===========================================================================


class TestHooksMiddleware(unittest.TestCase):
    """Cover all 18 Hook v2 capabilities, scoping, YAML fallback, and pack extensions."""

    def test_pure_helpers_scoping_and_yaml_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.json"
            with (
                mock.patch.object(mw_mod.os, "replace", side_effect=OSError("io fail")),
                self.assertRaises(OSError),
            ):
                mw_mod._atomic_write_json(target, {"x": 1})

        self.assertEqual(mw_mod.normalize_lock_path(""), "")
        self.assertEqual(mw_mod.normalize_lock_path("."), "")
        self.assertEqual(mw_mod.normalize_lock_path("./src/a/"), "src/a")
        self.assertFalse(mw_mod.paths_overlap("", "src/a"))
        self.assertTrue(mw_mod.paths_overlap("src", "src/sub/file.py"))

        self.assertEqual(mw_mod._tool_input({"toolInput": {"k": 1}}), {"k": 1})
        self.assertEqual(
            mw_mod._extract_target_paths({"write_paths": ["a.py", "b.py"], "path": "a.py"}),
            ["a.py", "b.py"],
        )
        self.assertEqual(mw_mod._extract_mcp_tool_name({"toolName": "mcp__srv__demo_op"}), "demo_op")
        self.assertEqual(
            mw_mod._extract_mcp_tool_name({"tool_name": "call_mcp_tool", "tool_input": {"ToolName": "calc"}}),
            "calc",
        )

        # Deep nesting depth > 6 cutoff
        deep: dict[str, Any] = {"leaf": "hidden"}
        for _ in range(8):
            deep = {"nested": deep}
        self.assertNotIn("hidden", mw_mod._extract_inspectable_text(deep))

        # _matches_any_glob & _is_doc_or_test_target & _targets_public_publish_asset
        self.assertFalse(mw_mod._matches_any_glob(["a.py"], [""]))
        self.assertTrue(mw_mod._matches_any_glob(["", "src/app.py"], ["*.py"]))
        self.assertFalse(mw_mod._is_doc_or_test_target([]))
        self.assertTrue(mw_mod._is_doc_or_test_target(["docs/a.md", "tests/x.py", "src/gate0_util.py"]))
        self.assertFalse(mw_mod._is_doc_or_test_target(["src/app.py"]))
        self.assertTrue(mw_mod._targets_public_publish_asset({"allow_loopback": False}))
        self.assertFalse(mw_mod._targets_public_publish_asset({"path": "docs/README.md"}))
        self.assertTrue(mw_mod._targets_public_publish_asset({"publish_target": "/public/app.js"}))
        self.assertTrue(mw_mod._targets_public_publish_asset({"asset": "page.wp.html"}))
        self.assertFalse(mw_mod._targets_public_publish_asset({"path": "/brain/report.html"}))
        self.assertFalse(mw_mod._targets_public_publish_asset({"path": "  "}))

        # _rule_applies_to_hook_context across all scoping branches
        self.assertTrue(
            mw_mod._rule_applies_to_hook_context(
                "non-mapping-rule",
                event_name="PreToolUse",
                tool_name="write_file",
                target_paths=[],
                command_text="",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"applies_to_tools": ["bash"]},
                event_name="UserPromptSubmit",
                tool_name="",
                target_paths=[],
                command_text="",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"applies_to_tools": ["bash"]},
                event_name="PreToolUse",
                tool_name="write_file",
                target_paths=["a.py"],
                command_text="",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"exclude_path_globs": ["*.md"]},
                event_name="PreToolUse",
                tool_name="write_file",
                target_paths=["README.md"],
                command_text="",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"command_patterns": ["deploy"]},
                event_name="PreToolUse",
                tool_name="call_mcp_tool",
                target_paths=[],
                command_text="",
                mcp_tool_name="alpha",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"command_patterns": ["[unclosed-regex"]},
                event_name="PreToolUse",
                tool_name="run_command",
                target_paths=[],
                command_text="echo hi",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"mcp_tool_prefixes": ["pub_"]},
                event_name="PreToolUse",
                tool_name="run_command",
                target_paths=[],
                command_text="echo hi",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"target_path_globs": ["*.html"]},
                event_name="PreToolUse",
                tool_name="write_file",
                target_paths=["src/app.py"],
                command_text="",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"command_patterns": ["curl"]},
                event_name="PreToolUse",
                tool_name="write_file",
                target_paths=["src/app.py"],
                command_text="",
                mcp_tool_name="",
            )
        )
        self.assertFalse(
            mw_mod._rule_applies_to_hook_context(
                {"target_path_globs": ["*.py"]},
                event_name="PreToolUse",
                tool_name="search_web",
                target_paths=["a.py"],
                command_text="",
                mcp_tool_name="",
            )
        )

        # _normalize_violation with custom object
        custom_v = types.SimpleNamespace(rule_id="CUSTOM_OBJ", message="bad", line=9)
        self.assertEqual(mw_mod._normalize_violation(custom_v)["rule_id"], "CUSTOM_OBJ")

        # _check_yaml_syntax: PyYAML valid & error path AND pure-stdlib fallback paths
        self.assertIsNone(mw_mod._check_yaml_syntax("key: value\n"))
        self.assertIsNotNone(mw_mod._check_yaml_syntax("a: [1, 2\n"))
        with mock.patch.dict(sys.modules, {"yaml": None}):
            self.assertIsNone(
                mw_mod._check_yaml_syntax(
                    '---\n# comment\nkey: "val\\"x"\nlist: [1, \'two\'] # inline\n'
                )
            )
            self.assertIn("Tab", mw_mod._check_yaml_syntax("\tkey: 1") or "")
            self.assertIn("Unmatched", mw_mod._check_yaml_syntax("a: ]") or "")
            self.assertIn("Unclosed quote", mw_mod._check_yaml_syntax('a: "oops') or "")
            self.assertIn("Invalid top-level", mw_mod._check_yaml_syntax("bareword") or "")
            self.assertIn("Unclosed YAML", mw_mod._check_yaml_syntax("a: [1, 2") or "")

    def test_all_capabilities_pack_extensions_and_exception_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, _, cfg = _make_workspace(root)
            reg = PackRegistry(config=cfg)

            def _rule_3arg(text: str, event: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
                if "TRIGGER_3ARG" in text:
                    return [{"rule_id": "PACK_3ARG", "message": "3-arg triggered"}]
                return []

            def _rule_1arg(text: str) -> dict[str, Any] | None:
                if "TRIGGER_1ARG" in text:
                    return {"rule_id": "PACK_1ARG", "message": "1-arg triggered"}
                return None

            def _rule_1arg_boom(text: str) -> Any:
                raise RuntimeError("1arg boom")

            def _rule_3arg_boom(text: str, event: str, payload: dict[str, Any]) -> Any:
                raise RuntimeError("3arg boom")

            def _ver_3arg(path: str, text: str, payload: dict[str, Any]) -> dict[str, Any]:
                if "BAD_CUSTOM" in text:
                    return {
                        "decision": "deny",
                        "rule_id": "PACK_VER_3",
                        "message": "bad custom marker",
                        "advisories": [{"message": "adv dict"}, "adv str"],
                        "advisory": "single adv",
                    }
                return {}

            def _ver_2arg(path: str, text: str) -> list[Any]:
                if "BAD_LIST" in text:
                    return [Gate0Violation(rule_id="PACK_VER_2", message="list violation", line=1)]
                return []

            def _ver_2arg_boom(path: str, text: str) -> Any:
                raise RuntimeError("ver 2arg boom")

            def _ver_3arg_boom(path: str, text: str, payload: dict[str, Any]) -> Any:
                raise RuntimeError("ver 3arg boom")

            def _mw_3arg(event: str, payload: dict[str, Any], ctx: Any) -> dict[str, Any]:
                if payload.get("trigger_mw"):
                    return {
                        "violations": [{"rule_id": "PACK_MW_3", "message": "mw3 deny"}],
                        "advisory": "mw3 note",
                    }
                return {}

            def _mw_1arg(payload: dict[str, Any]) -> list[dict[str, Any]]:
                if payload.get("trigger_mw"):
                    return [{"rule_id": "PACK_MW_1", "message": "mw1 deny"}]
                return []

            def _mw_1arg_boom(payload: dict[str, Any]) -> Any:
                raise RuntimeError("mw 1arg boom")

            def _mw_3arg_boom(event: str, payload: dict[str, Any], ctx: Any) -> Any:
                raise RuntimeError("mw 3arg boom")

            class ExtPack:
                @hookimpl
                def register_palace_wings(self) -> list[dict[str, Any]]:
                    return [{"id": "wing-beta", "title": "Wing Beta"}]

                @hookimpl
                def register_skill_chains(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "chain_id": "deploy-chain",
                            "skills": ["lint", "test", "ship"],
                            "trigger_keywords": ["ship-release"],
                        }
                    ]

                @hookimpl
                def register_command_advisor(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "command_id": "no-legacy-tool",
                            "command": "old_tool_cmd",
                            "quarantined": True,
                            "replacement": "new_tool_cmd",
                        }
                    ]

                @hookimpl
                def register_gate0_rules(self) -> list[Any]:
                    return [_rule_3arg, _rule_1arg, _rule_1arg_boom, _rule_3arg_boom]

                @hookimpl
                def register_posttool_verifiers(self) -> list[Any]:
                    return [
                        {"verifier_id": "v-nohandler", "extensions": [".py"]},
                        {"verifier_id": "v-skip-ext", "extensions": [".rs"], "handler": _ver_3arg},
                        {"verifier_id": "v-3arg", "extensions": [".txt"], "handler": _ver_3arg},
                        {"verifier_id": "v-2arg", "extensions": [".txt"], "handler": _ver_2arg},
                        {"verifier_id": "v-2boom", "extensions": [".txt"], "handler": _ver_2arg_boom},
                        {"verifier_id": "v-3boom", "extensions": [".txt"], "handler": _ver_3arg_boom},
                    ]

                @hookimpl
                def register_pretool_middleware(self) -> list[Any]:
                    return [
                        {"middleware_id": "m-none", "events": ["PreToolUse"]},
                        {"middleware_id": "m-other-ev", "events": ["Stop"], "handler": _mw_3arg},
                        {"middleware_id": "m-other-tool", "events": ["PreToolUse"], "tools": ["bash"], "handler": _mw_3arg},
                        {"middleware_id": "m-3arg", "events": ["PreToolUse"], "handler": _mw_3arg},
                        {"middleware_id": "m-1arg", "events": ["PreToolUse"], "handler": _mw_1arg},
                        {"middleware_id": "m-1boom", "events": ["PreToolUse"], "handler": _mw_1arg_boom},
                        {"middleware_id": "m-3boom", "events": ["PreToolUse"], "handler": _mw_3arg_boom},
                    ]

            reg.register_plugin(ExtPack())

            # (1) JIT siglum router (registered pack + wing + unknown siglum) + (2) skill chain + (3) quota/VRAM
            res_prompt = mw_mod.run_middleware_pipeline(
                "UserPromptSubmit",
                {
                    "prompt": "Route @extpack #wing-beta and @mystery-siglum for ship-release",
                    "remaining_quota_pct": 10.0,
                    "context_usage_pct": 85.0,
                    "token_budget_remaining": 1500,
                    "local_vram_gb": 1.5,
                    "compute_workload": "train",
                },
                config=cfg,
                registry=reg,
            )
            self.assertIn("jit_siglum_router", res_prompt.capabilities_triggered)
            self.assertIn("skill_chain_planner", res_prompt.capabilities_triggered)
            self.assertIn("quota_compute_advisor", res_prompt.capabilities_triggered)

            # (4) exec_compact_hint: non-command tool ignored, quarantined command flagged
            res_noncmd = mw_mod.run_middleware_pipeline(
                "PreToolUse",
                {"tool_name": "write_file", "command": "old_tool_cmd"},
                config=cfg,
                registry=reg,
            )
            self.assertNotIn("exec_compact_hint", res_noncmd.capabilities_triggered)

            res_cmd = mw_mod.run_middleware_pipeline(
                "PreToolUse",
                {"tool_name": "run_command", "command": "old_tool_cmd --all"},
                config=cfg,
                registry=reg,
            )
            self.assertIn("exec_compact_hint", res_cmd.capabilities_triggered)

            # (6) read_file_window_guard (>48KB disk file without window)
            big_file = root / "big.log"
            big_file.write_text("x" * 60000, encoding="utf-8")
            res_read = mw_mod.run_middleware_pipeline(
                "PreToolUse",
                {"tool_name": "read_file", "tool_input": {"Path": str(big_file)}},
                config=cfg,
                registry=reg,
            )
            self.assertIn("read_file_window_guard", res_read.capabilities_triggered)

            # (8) bernstein_write_lock: corrupt lock file, non-dict entry, empty norm paths
            lock_path = mw_mod._bernstein_locks_path(cfg)
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            lock_path.write_text("{corrupt", encoding="utf-8")
            self.assertEqual(mw_mod._load_bernstein_locks(lock_path, 100.0), [])
            lock_path.write_text('{"locks": ["not-a-dict"]}', encoding="utf-8")
            self.assertEqual(mw_mod._load_bernstein_locks(lock_path, 100.0), [])
            mw_mod.run_middleware_pipeline(
                "PreToolUse",
                {"tool_name": "write_file", "path": "."},
                config=cfg,
                registry=reg,
            )

            # (10) gate0_and_pack_rules: orchestration tool hard leak (BiDi char via chr),
            # callable rules + exception isolation, fail_closed scan exception, non-python shell cmd filter
            res_orch = mw_mod.run_middleware_pipeline(
                "PreToolUse",
                {"tool_name": "swarm", "tool_input": {"brief": "bad " + chr(0x202E) + "text"}},
                config=cfg,
                registry=reg,
            )
            self.assertTrue(any(v["rule_id"] == "CWE_1333_TROJAN_BIDI" for v in res_orch.violations))

            res_callables = mw_mod.run_middleware_pipeline(
                "PreToolUse",
                {
                    "tool_name": "run_command",
                    "command": "echo TRIGGER_3ARG TRIGGER_1ARG subprocess.run(x, shell=True)",
                    "trigger_mw": True,
                },
                config=cfg,
                registry=reg,
            )
            rule_ids = {v["rule_id"] for v in res_callables.violations}
            self.assertIn("PACK_3ARG", rule_ids)
            self.assertIn("PACK_1ARG", rule_ids)
            self.assertIn("PACK_MW_3", rule_ids)
            self.assertIn("PACK_MW_1", rule_ids)
            self.assertNotIn("CWE_78_SHELL_INJECTION", rule_ids)  # filtered on non-python cmd
            self.assertGreaterEqual(len(res_callables.warnings), 4)

            with mock.patch.object(mw_mod, "scan_text", side_effect=RuntimeError("scan crash")):
                res_fc = mw_mod.run_middleware_pipeline(
                    "PreToolUse",
                    {"tool_name": "run_command", "command": "echo hi"},
                    config=cfg,
                    registry=reg,
                    fail_closed=True,
                )
                self.assertTrue(any(v["rule_id"] == "HOOK_FAIL_CLOSED_ERROR" for v in res_fc.violations))

            # (11) polyglot_posttool_verifiers: empty paths, disk read, py/json/toml/yaml/md errors, pack verifiers
            mw_mod.run_middleware_pipeline(
                "PostToolUse", {"tool_name": "write_file"}, config=cfg, registry=reg
            )
            bad_py = root / "bad.py"
            bad_py.write_text("def broken(:\n", encoding="utf-8")
            res_py = mw_mod.run_middleware_pipeline(
                "PostToolUse",
                {"tool_name": "write_file", "path": str(bad_py)},
                config=cfg,
                registry=reg,
            )
            self.assertTrue(any(v["rule_id"] == "POLYGLOT_PY_SYNTAX" for v in res_py.violations))

            for fname, body, expected_rule in (
                ("bad.json", '{"a": ', "POLYGLOT_JSON_SYNTAX"),
                ("bad.toml", 'a = [1, 2', "POLYGLOT_TOML_SYNTAX"),
                ("bad.yaml", "a: [1, 2\n", "POLYGLOT_YAML_SYNTAX"),
                ("skills/demo/SKILL.md", "---\nname: x\n", "POLYGLOT_MD_FRONTMATTER"),
                ("skills/demo/SKILL.md", "a" * 25000, "POLYGLOT_MD_SIZE_CAP"),
            ):
                res_f = mw_mod.run_middleware_pipeline(
                    "PostToolUse",
                    {"tool_name": "write_file", "path": str(root / fname), "content": body},
                    config=cfg,
                    registry=reg,
                )
                self.assertTrue(
                    any(v["rule_id"] == expected_rule for v in res_f.violations),
                    f"Expected {expected_rule} for {fname}",
                )

            # Normal doc > 24KB is NOT capped (only skills/rules/agents plugin assets are capped)
            res_doc_ok = mw_mod.run_middleware_pipeline(
                "PostToolUse",
                {"tool_name": "write_file", "path": str(root / "docs" / "guide.md"), "content": "a" * 25000},
                config=cfg,
                registry=reg,
            )
            self.assertFalse(any(v["rule_id"] == "POLYGLOT_MD_SIZE_CAP" for v in res_doc_ok.violations))
            self.assertFalse(mw_mod._is_host_plugin_md_asset("foo.py"))
            self.assertTrue(mw_mod._is_host_plugin_md_asset("SKILL.md"))

            # Pack posttool verifiers + exception isolation
            res_ver = mw_mod.run_middleware_pipeline(
                "PostToolUse",
                {"tool_name": "write_file", "path": str(root / "note.txt"), "content": "BAD_CUSTOM BAD_LIST"},
                config=cfg,
                registry=reg,
            )
            ver_ids = {v["rule_id"] for v in res_ver.violations}
            self.assertIn("PACK_VER_3", ver_ids)
            self.assertIn("PACK_VER_2", ver_ids)
            self.assertTrue(any("v-2boom" in w for w in res_ver.warnings))
            self.assertTrue(any("v-3boom" in w for w in res_ver.warnings))

            # (12) failure_streak_5whys: corrupt file on reset + empty failure + 3-strike breaker
            streak_file = cfg.state_dir / "hooks_failure_streak.json"
            streak_file.write_text("{corrupt", encoding="utf-8")
            mw_mod.run_middleware_pipeline(
                "PostToolUse", {"success": True, "session_id": "s1"}, config=cfg, registry=reg
            )
            mw_mod.run_middleware_pipeline(
                "PostToolUseFailure", {"command": "echo x"}, config=cfg, registry=reg
            )
            for _ in range(3):
                res_st = mw_mod.run_middleware_pipeline(
                    "PostToolUseFailure",
                    {"session_id": "s2", "error": "ModuleNotFoundError: x", "exit_code": 1},
                    config=cfg,
                    registry=reg,
                )
            self.assertIn("failure_streak_5whys", res_st.capabilities_triggered)
            self.assertIn("kaizen_recovery_hint", res_st.capabilities_triggered)

            # (15) teammate_idle_gate: clean idle, advisory & blocking violation
            res_idle_ok = mw_mod.run_middleware_pipeline(
                "TeammateIdle", {}, config=cfg, registry=reg
            )
            self.assertNotIn("teammate_idle_gate", res_idle_ok.capabilities_triggered)
            res_idle_adv = mw_mod.run_middleware_pipeline(
                "TeammateIdle",
                {"pending_tasks": 1, "uncommitted_changes": True, "verification_pending": True},
                config=cfg,
                registry=reg,
            )
            self.assertIn("teammate_idle_gate", res_idle_adv.capabilities_triggered)
            self.assertEqual(res_idle_adv.violations, [])

            res_idle_blk = mw_mod.run_middleware_pipeline(
                "TeammateIdle",
                {"uncommitted_changes": True, "block_on_pending": True},
                config=cfg,
                registry=reg,
            )
            self.assertTrue(any(v["rule_id"] == "TEAMMATE_IDLE_PENDING_WORK" for v in res_idle_blk.violations))

            # (17) precompact_checkpoint SessionStart/SessionEnd with emit_telemetry_advisory=True
            res_tel = mw_mod.run_middleware_pipeline(
                "SessionEnd",
                {"session_id": "sess-9", "tokens_in": 100, "emit_telemetry_advisory": True},
                config=cfg,
                registry=reg,
            )
            self.assertIn("precompact_checkpoint", res_tel.capabilities_triggered)


# ===========================================================================
# 11. src/tqr/hooks/runner.py
# ===========================================================================


class TestHooksRunner(unittest.TestCase):
    """Cover all 15 lifecycle events, agy protojson vs legacy modes, CLI main, and caps."""

    def test_helpers_state_fallback_kaizen_and_recovery_card(self) -> None:
        self.assertEqual(runner_mod._flatten_hook_items([None, [1, None, 2], 3]), [1, 2, 3])
        self.assertEqual(runner_mod._trim_text("abcdef", 3), "abc")
        self.assertEqual(runner_mod._trim_text("abcdef", 5), "ab...")
        self.assertEqual(runner_mod._extract_command({}, {}), "")

        # _is_complex_initial_prompt scoring branches
        self.assertTrue(runner_mod._is_complex_initial_prompt("hi", {"requested_skills": ["a"]}))
        self.assertTrue(runner_mod._is_complex_initial_prompt("use @demo", {}))
        self.assertTrue(runner_mod._is_complex_initial_prompt("a" * 260, {}))
        self.assertTrue(runner_mod._is_complex_initial_prompt("line1\n" + "a" * 130, {}))
        self.assertTrue(
            runner_mod._is_complex_initial_prompt("please refactor this service cleanly; " + "x" * 40, {})
        )
        self.assertFalse(runner_mod._is_complex_initial_prompt("hello world", {}))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, _, cfg = _make_workspace(root)
            reg = PackRegistry(config=cfg)

            class AdvPack:
                @hookimpl
                def register_gate0_rules(self) -> list[dict[str, str]]:
                    return [{"rule_id": "R1", "pattern": "never_match_xyz"}]

                @hookimpl
                def register_skill_chains(self) -> list[dict[str, Any]]:
                    return [
                        {"chain_id": "audit-flow", "skills": ["s1", "s2"], "trigger_keywords": ["check"]},
                        {"chain_id": "second-flow", "skills": ["s3"], "trigger_keywords": ["second"]},
                        {"chain_id": "third-flow", "skills": ["s4"], "trigger_keywords": ["third"]},
                        {"chain_id": "fourth-flow", "skills": ["s5"], "trigger_keywords": ["fourth"]},
                    ]

                @hookimpl
                def register_command_advisor(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "command_id": "q-cmd",
                            "command": "bad_cmd",
                            "quarantined": True,
                            "replacement": "good_cmd",
                        },
                        {
                            "command_id": "ok-cmd-1",
                            "command": "pytest -q",
                            "category": "testing",
                            "tags": ["audit", "pytest"],
                            "description": "Run tests compactly",
                        },
                        {
                            "command_id": "ok-cmd-2",
                            "command": "ruff check .",
                            "category": "testing",
                            "tags": ["audit"],
                            "description": "Lint fast",
                        },
                        {
                            "command_id": "ok-cmd-3",
                            "command": "mypy src",
                            "category": "testing",
                            "tags": ["audit"],
                            "description": "Type check",
                        },
                        {
                            "command_id": "ok-cmd-4",
                            "command": "echo extra",
                            "category": "testing",
                            "tags": ["audit"],
                            "description": "Fourth command hits cap",
                        },
                    ]

            reg.register_plugin(AdvPack())
            self.assertEqual(len(runner_mod.collect_dynamic_gate0_rules(reg)), 1)

            # _hook_state_dir fallback when state_dir is blocked by a regular file
            blocker = root / "state_blocker"
            blocker.write_text("file", encoding="utf-8")
            fake_cfg = types.SimpleNamespace(state_dir=blocker, identity=cfg.identity)
            fb_dir = runner_mod._hook_state_dir(fake_cfg)  # type: ignore[arg-type]
            self.assertTrue(fb_dir.is_dir())

            # _atomic_write_json_0600 cleanup on error & _read_json_dict on corrupt file
            corrupt = root / "corrupt.json"
            corrupt.write_text("{bad", encoding="utf-8")
            self.assertEqual(runner_mod._read_json_dict(corrupt), {})
            with (
                mock.patch.object(runner_mod.os, "replace", side_effect=OSError("fail")),
                self.assertRaises(OSError),
            ):
                runner_mod._atomic_write_json_0600(root / "w.json", {"a": 1})

            # _build_preinvocation_advisory (matching chains by id/kw, advisor, extra notes, empty)
            adv = runner_mod._build_preinvocation_advisory(
                "audit-flow second third fourth testing",
                cfg,
                reg,
                [{"message": "extra advisory"}],
            )
            self.assertIn("Skill chains", adv)
            self.assertIn("Recommended commands", adv)
            self.assertEqual(runner_mod._build_preinvocation_advisory("nothing matches", cfg, reg, []), "")

            # _lookup_kaizen_experiences: corrupt, list format, dict["experiences"] format
            k_idx = cfg.vaults_dir / "kaizen" / "experiences" / "index.json"
            k_idx.parent.mkdir(parents=True, exist_ok=True)
            k_idx.write_text("{corrupt", encoding="utf-8")
            self.assertEqual(runner_mod._lookup_kaizen_experiences(cfg, {"timeout"}), [])

            k_idx.write_text(
                json.dumps(
                    [
                        {"title": "timeout fix", "resolution": "raise timeout"},
                        {"title": "timeout two", "fix": "retry once"},
                        {"title": "timeout three", "fix": "third ignored"},
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(len(runner_mod._lookup_kaizen_experiences(cfg, {"timeout"})), 2)

            k_idx.write_text(
                json.dumps({"experiences": [{"symptom": "import failure", "remediation": "fix path"}]}),
                encoding="utf-8",
            )
            self.assertEqual(len(runner_mod._lookup_kaizen_experiences(cfg, {"import"})), 1)

            # _build_deduplicated_recovery_card with Advisor + mocked git_cortex + Kaizen + fallback
            with mock.patch(
                "tqr.bridges.siblings.bridge_cortex_status",
                return_value={"backend": "sibling:git_cortex", "is_git_repo": True, "root_path": str(root)},
            ):
                card1 = runner_mod._build_deduplicated_recovery_card(
                    "bad_cmd audit", "ImportError: missing", str(root), cfg, reg
                )
                self.assertIn("Advisor:", card1)
                self.assertIn("Cortex:", card1)

            with mock.patch(
                "tqr.bridges.siblings.bridge_cortex_status",
                return_value={"backend": "stdlib", "is_git_repo": False, "root_path": str(root)},
            ):
                card_fallback = runner_mod._build_deduplicated_recovery_card(
                    "unknown_tool", "mysterious glitch", str(root), cfg, PackRegistry(config=cfg)
                )
            self.assertIn("Inspect stderr", card_fallback)

            # Strike helpers
            self.assertEqual(runner_mod._read_command_strike(cfg, "conv1"), 0)
            self.assertEqual(runner_mod._increment_command_strike(cfg, "conv1"), 1)
            self.assertEqual(runner_mod._read_command_strike(cfg, "conv1"), 1)
            runner_mod._reset_command_strike(cfg, "conv1")
            self.assertEqual(runner_mod._read_command_strike(cfg, "conv1"), 0)

    def test_agy_events_session_cap_stop_latch_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, _, cfg = _make_workspace(root)
            reg = PackRegistry(config=cfg)

            # SessionStart tracking cap (MAX_TRACKED_SESSIONS = 128)
            for idx in range(runner_mod.MAX_TRACKED_SESSIONS + 6):
                proto, blocked = runner_mod.evaluate_agy_hook_event(
                    "SessionStart",
                    {"conversationId": f"conv-{idx}"},
                    config=cfg,
                    registry=reg,
                )
                self.assertFalse(blocked)
                self.assertIn("injectSteps", proto)

            seen_path = runner_mod._hook_state_dir(cfg) / "session_start_seen.json"
            seen_ids = json.loads(seen_path.read_text(encoding="utf-8"))["conversations"]
            self.assertEqual(len(seen_ids), runner_mod.MAX_TRACKED_SESSIONS)
            self.assertNotIn("conv-0", seen_ids)

            # PreToolUse read_file hitting >48KB file on disk
            big = root / "large.txt"
            big.write_text("z" * 60000, encoding="utf-8")
            proto_rf, blocked_rf = runner_mod.evaluate_agy_hook_event(
                "PreToolUse",
                {"toolCall": {"name": "read_file", "args": {"Path": str(big)}}},
                config=cfg,
                registry=reg,
            )
            self.assertFalse(blocked_rf)
            self.assertEqual(proto_rf.get("overwrite"), {"StartLine": 1, "EndLine": 120})

            # PostToolUse write -> tracked unverified -> Stop latches once -> verify clears
            conv = "conv-latch"
            src_py = root / "ok.py"
            src_py.write_text("x = 1\n", encoding="utf-8")
            runner_mod.evaluate_agy_hook_event(
                "PostToolUse",
                {"conversationId": conv, "toolCall": {"name": "write_file", "args": {"Path": str(src_py)}}},
                config=cfg,
                registry=reg,
            )
            # Stop bypass flags
            self.assertEqual(
                runner_mod.evaluate_agy_hook_event("Stop", {"conversationId": conv, "continuationActive": True}, config=cfg, registry=reg),
                ({}, False),
            )
            self.assertEqual(
                runner_mod.evaluate_agy_hook_event("Stop", {"conversationId": conv, "terminationReason": "USER_STOP"}, config=cfg, registry=reg),
                ({}, False),
            )
            self.assertEqual(
                runner_mod.evaluate_agy_hook_event("Stop", {"conversationId": conv, "fullyIdle": False}, config=cfg, registry=reg),
                ({}, False),
            )
            # Explicit unverified_edits / modified_files
            stop_exp, stop_exp_blk = runner_mod.evaluate_agy_hook_event(
                "Stop",
                {"conversationId": "other", "modified_files": ["a.py", "b.py"]},
                config=cfg,
                registry=reg,
            )
            self.assertTrue(stop_exp_blk)
            self.assertEqual(stop_exp["decision"], "continue")

            # Tracked writes single-shot latch
            stop1, blk1 = runner_mod.evaluate_agy_hook_event(
                "Stop", {"conversationId": conv}, config=cfg, registry=reg
            )
            self.assertTrue(blk1)
            self.assertEqual(stop1["decision"], "continue")
            stop2, blk2 = runner_mod.evaluate_agy_hook_event(
                "Stop", {"conversationId": conv}, config=cfg, registry=reg
            )
            self.assertFalse(blk2)
            self.assertEqual(stop2, {})

            # PostToolUse command failure (failed=True + error string) -> PostInvocation -> verify command clears
            for _ in range(3):
                runner_mod.evaluate_agy_hook_event(
                    "PostToolUse",
                    {
                        "conversationId": conv,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "false"}},
                        "failed": True,
                        "error": "TimeoutError: slow",
                    },
                    config=cfg,
                    registry=reg,
                )
            pi_proto, pi_blk = runner_mod.evaluate_agy_hook_event(
                "PostInvocation", {"conversationId": conv}, config=cfg, registry=reg
            )
            self.assertFalse(pi_blk)
            self.assertIn("HARD STOP", pi_proto["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Empty recovery record returns {}
            rec_path = runner_mod._hook_state_dir(cfg) / f"recovery_{conv}.json"
            rec_path.write_text('{"card": "", "strikes": 0}', encoding="utf-8")
            self.assertEqual(
                runner_mod.evaluate_agy_hook_event("PostInvocation", {"conversationId": conv}, config=cfg, registry=reg),
                ({}, False),
            )

            # PostToolUse error with ONLY error string (agy 1.6.4 shape) -> creates recovery file -> verify clears it
            runner_mod.evaluate_agy_hook_event(
                "PostToolUse",
                {
                    "conversationId": conv,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "false"}},
                    "error": "PermissionError: denied",
                },
                config=cfg,
                registry=reg,
            )
            self.assertTrue((runner_mod._hook_state_dir(cfg) / f"recovery_{conv}.json").is_file())

            # Successful verify command clears strikes, deletes recovery file, & marks writes verified
            runner_mod.evaluate_agy_hook_event(
                "PostToolUse",
                {
                    "conversationId": conv,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    "exit_code": 0,
                },
                config=cfg,
                registry=reg,
            )
            self.assertFalse((runner_mod._hook_state_dir(cfg) / f"recovery_{conv}.json").is_file())
            writes_doc = json.loads(
                (runner_mod._hook_state_dir(cfg) / f"writes_{conv}.json").read_text(encoding="utf-8")
            )
            self.assertTrue(writes_doc["verified"])

            # Unknown event in agy evaluator returns ({}, False)
            self.assertEqual(
                runner_mod.evaluate_agy_hook_event("UnknownAgyEv", {}, config=cfg, registry=reg),
                ({}, False),
            )

            # _serialize_strict_agy_json truncation across all field shapes + {} fallback
            s_reason = runner_mod._serialize_strict_agy_json(
                {"decision": "deny", "reason": "R" * 500}, max_chars=256
            )
            self.assertLessEqual(len(s_reason), 256)
            s_sys = runner_mod._serialize_strict_agy_json(
                {"injectSteps": ["skip-non-dict", {"systemMessage": {"systemMessage": "S" * 500}}]}, max_chars=256
            )
            self.assertLessEqual(len(s_sys), 256)
            s_err = runner_mod._serialize_strict_agy_json(
                {"injectSteps": [{"errorMessage": {"userMessage": "E" * 500}}]}, max_chars=256
            )
            self.assertLessEqual(len(s_err), 256)
            s_huge = runner_mod._serialize_strict_agy_json(
                {"injectSteps": [{"x": "Y" * 500} for _ in range(10)]}, max_chars=256
            )
            self.assertEqual(s_huge, "{}")

    def test_all_15_lifecycle_events_format_truncation_and_cli_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, _, cfg = _make_workspace(root)
            reg = PackRegistry(config=cfg)

            # Evaluate all 15 LIFECYCLE_EVENTS + unknown event
            for ev in runner_mod.LIFECYCLE_EVENTS:
                res = runner_mod.evaluate_hook_event(ev, {}, config=cfg, registry=reg)
                self.assertTrue(res["known_event"], f"{ev} should be known")
            unk = runner_mod.evaluate_hook_event("NotARealEvent", {}, config=cfg, registry=reg)
            self.assertFalse(unk["known_event"])

            # format_hook_output progressive truncation stages (advisories, violations, minimal)
            huge_result = {
                "hookEventName": "PreToolUse",
                "continue": False,
                "decision": "deny",
                "blocked": True,
                "fail_mode": "fail-closed",
                "advisories": [{"capability": "c", "message": "A" * 300} for _ in range(6)],
                "violations": [{"rule_id": f"R{i}", "message": "V" * 300} for i in range(8)],
                "hookSpecificOutput": {"additionalContext": "C" * 500},
            }
            out_adv_trim = runner_mod.format_hook_output(
                {
                    "hookEventName": "PreToolUse",
                    "continue": True,
                    "decision": "allow",
                    "blocked": False,
                    "fail_mode": "fail-open",
                    "advisories": [{"capability": "c", "message": "A" * 200} for _ in range(6)],
                    "violations": [],
                    "hookSpecificOutput": {"additionalContext": "ok"},
                },
                max_chars=900,
            )
            self.assertLessEqual(len(out_adv_trim), 900)
            out_viol_trim = runner_mod.format_hook_output(
                {
                    "hookEventName": "PreToolUse",
                    "continue": False,
                    "decision": "deny",
                    "blocked": True,
                    "fail_mode": "fail-closed",
                    "advisories": [],
                    "violations": [{"rule_id": f"R{i}", "message": "V" * 200} for i in range(8)],
                    "hookSpecificOutput": {"additionalContext": "ok"},
                },
                max_chars=1400,
            )
            self.assertLessEqual(len(out_viol_trim), 1400)
            out_mid = runner_mod.format_hook_output(huge_result, max_chars=900)
            self.assertLessEqual(len(out_mid), 900)
            out_min = runner_mod.format_hook_output(huge_result, max_chars=256)
            self.assertLessEqual(len(out_min), 256)
            self.assertTrue(json.loads(out_min)["truncated"])

            # _read_stdin_payload edge cases
            self.assertEqual(runner_mod._read_stdin_payload(None), ({}, ""))
            self.assertEqual(runner_mod._read_stdin_payload(io.StringIO("   ")), ({}, ""))
            self.assertEqual(runner_mod._read_stdin_payload(io.StringIO("[1, 2]")), ({"value": [1, 2]}, ""))
            _, warn = runner_mod._read_stdin_payload(io.StringIO("{bad"))
            self.assertIn("Malformed stdin JSON", warn)

            # _should_use_agy_protojson branches
            self.assertTrue(runner_mod._should_use_agy_protojson("Stop", {}, fmt="agy", verbose=True))
            self.assertFalse(runner_mod._should_use_agy_protojson("Stop", {}, fmt="legacy", verbose=False))
            self.assertFalse(runner_mod._should_use_agy_protojson("Notification", {}, fmt="auto", verbose=False))
            self.assertFalse(
                runner_mod._should_use_agy_protojson(
                    "PreToolUse", {"additionalContext": "legacy"}, fmt="auto", verbose=False
                )
            )

            # CLI main(): --list-events
            out_list = io.StringIO()
            rc_list = runner_mod.main(["--list-events"], stdin=io.StringIO(""), stdout=out_list, config=cfg, registry=reg)
            self.assertEqual(rc_list, 0)
            self.assertEqual(len(json.loads(out_list.getvalue())["events"]), 15)

            # CLI main(): malformed JSON fail-open -> {}, rc=0
            out_mo = io.StringIO()
            rc_mo = runner_mod.main(["--event", "PreToolUse"], stdin=io.StringIO("{bad"), stdout=out_mo, config=cfg, registry=reg)
            self.assertEqual(rc_mo, 0)
            self.assertEqual(out_mo.getvalue().strip(), "{}")

            # CLI main(): malformed JSON --fail-closed across PreToolUse, PreInvocation, Stop, and legacy
            for extra_args in (
                ["--event", "PreToolUse", "--fail-closed"],
                ["--event", "PreInvocation", "--fail-closed"],
                ["--event", "Stop", "--fail-closed"],
                ["--event", "PreToolUse", "--format", "legacy", "--fail-closed"],
            ):
                buf = io.StringIO()
                rc = runner_mod.main(extra_args, stdin=io.StringIO("{bad"), stdout=buf, config=cfg, registry=reg)
                self.assertEqual(rc, 1)

            # CLI main(): agy blocked with --fail-closed -> rc=2
            buf_blk = io.StringIO()
            rc_blk = runner_mod.main(
                ["--event", "PreToolUse", "--fail-closed"],
                stdin=io.StringIO(
                    json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -c 'import re\nprint(1)'"}}})
                ),
                stdout=buf_blk,
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc_blk, 2)

            # CLI main(): legacy blocked with --fail-closed -> rc=2; legacy clean allow -> {}
            buf_lblk = io.StringIO()
            rc_lblk = runner_mod.main(
                ["--event", "TaskCompleted", "--format", "legacy", "--fail-closed"],
                stdin=io.StringIO(json.dumps({"tests_passed": False})),
                stdout=buf_lblk,
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc_lblk, 2)

            buf_lclean = io.StringIO()
            rc_lclean = runner_mod.main(
                ["--event", "Notification", "--format", "legacy"],
                stdin=io.StringIO("{}"),
                stdout=buf_lclean,
                config=cfg,
                registry=reg,
            )
            self.assertEqual(rc_lclean, 0)
            self.assertEqual(buf_lclean.getvalue().strip(), "{}")


# ===========================================================================
# 12. src/tqr/installer/planner.py
# ===========================================================================


class TestInstallerPlanner(unittest.TestCase):
    """Cover all 6 host adapters, overflow catalog, budgets, profiles, dropins, and live adapt."""

    def test_limits_profiles_dropins_merges_frontmatter_and_rc(self) -> None:
        # enforce_hook_limit fallback when tqr.protocols.gate0 unavailable
        with mock.patch.dict(sys.modules, {"tqr.protocols.gate0": None}):
            self.assertEqual(planner_mod.enforce_hook_limit("ok", max_chars=10), "ok")
            with self.assertRaises(ValueError):
                planner_mod.enforce_hook_limit("x" * 20, max_chars=10)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext_dir = root / "ext-pack"
            _write_pack_manifest(ext_dir, name="ext-pack")
            sel = presets_mod.InstallerSelection(
                slug="acme",
                display_name="ACME",
                batteries=("battery-alpha",),
                external_packs=({"name": "ext-pack", "source": str(ext_dir), "tier": "local"},),
                host_adapters=presets_mod.SUPPORTED_HOST_ADAPTERS,
                modify_shell_path=True,
                paths=presets_mod.default_paths_for_slug("acme", home=root / "home"),
            )
            # render_packs_lock computes manifest_sha256 for existing pack
            lock_txt = planner_mod.render_packs_lock(sel)
            self.assertIn("manifest_sha256", lock_txt)

            # render_profile_toml for all 5 profiles
            for prof in presets_mod.SUPPORTED_PROFILES:
                ptxt = planner_mod.render_profile_toml(prof, sel)
                self.assertIn(f'name = "{prof}"', ptxt)

            # render_platform_dropin_toml for linux, macos, wsl2
            for sys_ov, is_wsl in (("Linux", False), ("Linux", True), ("Darwin", False)):
                pv = root / f"pv_{sys_ov}_{is_wsl}"
                pv.write_text("microsoft" if is_wsl else "linux-gnu", encoding="utf-8")
                plat = preflight_mod.detect_platform(
                    system_override=sys_ov,
                    proc_version_path=pv,
                    which_fn=lambda _c: None,
                    rust_available_override=False,
                )
                dropin = planner_mod.render_platform_dropin_toml(plat)
                self.assertIn("[platform]", dropin)

            # merge_mcp_json errors & fixture cleanup
            with self.assertRaises(ValueError):
                planner_mod.merge_mcp_json("[1, 2]", "srv", {"command": "x"})
            cleaned_mcp = json.loads(
                planner_mod.merge_mcp_json(
                    json.dumps({"mcpServers": {"existing-local-tool": {"args": ["ok"], "command": "echo"}}}),
                    "acme-mcp",
                    {"command": "acme-mcp"},
                )
            )
            self.assertNotIn("existing-local-tool", cleaned_mcp["mcpServers"])
            self.assertIn("acme-mcp", cleaned_mcp["mcpServers"])

            # merge_agy_entries_json & _prune_agy_entries_json
            with self.assertRaises(ValueError):
                planner_mod.merge_agy_entries_json("[1]", "/tmp/a")
            ent1 = planner_mod.merge_agy_entries_json(
                None, "/tmp/p1", include_only=["a"], exclude=["b"]
            )
            ent2 = planner_mod.merge_agy_entries_json(ent1, "/tmp/p1", include_only=["c"])
            self.assertEqual(json.loads(ent2)["entries"][0]["include_only"], ["c"])

            self.assertIsNone(planner_mod._prune_agy_entries_json(None, "/tmp/p1"))
            self.assertIsNone(planner_mod._prune_agy_entries_json("[1]", "/tmp/p1"))
            self.assertIsNone(planner_mod._prune_agy_entries_json('{"entries": "bad"}', "/tmp/p1"))
            self.assertIsNone(planner_mod._prune_agy_entries_json(ent2, "/tmp/other"))
            pruned = planner_mod._prune_agy_entries_json(ent2, "/tmp/p1")
            self.assertEqual(json.loads(pruned or "{}")["entries"], [])

            # Frontmatter parsing edge cases (unclosed, folded block, inline list, dash list, summary)
            self.assertEqual(planner_mod._split_yaml_frontmatter("---\nname: unclosed")[0], {})
            fm, body = planner_mod._split_yaml_frontmatter(
                textwrap.dedent(
                    """\
                    ---
                    # comment
                      indented_ignored
                    description: >
                      folded line one
                      folded line two
                    tags: ["a", 'b']
                    tools:
                      - read_file
                      - ask_question
                    ---
                    ```code```
                    # Heading One
                    - First bullet summary
                    """
                )
            )
            self.assertIn("folded line one", fm["description"])
            self.assertEqual(fm["tags"], ["a", "b"])
            self.assertEqual(fm["tools"], ["read_file", "ask_question"])
            self.assertEqual(planner_mod._extract_first_summary(body, "fb"), "First bullet summary")

            # Truncation, long core router, agent slug/tools/markdown, flatten helpers
            big_md = ("line " + "x" * 100 + "\n") * 300
            self.assertLessEqual(len(planner_mod._truncate_markdown_bytes(big_md, 500).encode("utf-8")), 500)
            self.assertLess(
                len(planner_mod._render_agy_core_router_rule("acme", "X" * 3000).encode("utf-8")),
                planner_mod.AGY_CORE_ROUTER_MAX_BYTES,
            )
            self.assertEqual(planner_mod._normalize_agent_slug("research", slug="acme"), "acme-research")
            self.assertEqual(planner_mod._normalize_agent_slug("!!!", slug="acme"), "acme-agent")
            self.assertEqual(planner_mod._filter_agy_agent_tools("read_file, ask_question, bogus"), ["read_file"])
            self.assertEqual(planner_mod._filter_agy_agent_tools(123), [])

            ag_slug, ag_md = planner_mod._normalize_agy_agent_markdown(
                "---\nrole: Auditor\nread_only: true\ntools: [write_file]\nmodel_tier: fast\n---\nCheck code.\n",
                "auditor",
                slug="acme",
                display_name="ACME",
            )
            self.assertEqual(ag_slug, "auditor")
            self.assertIn("model: flash", ag_md)
            self.assertIn("tools: [read_file]", ag_md)

            agents_summary = planner_mod._render_consolidated_agents_md(
                "acme", "ACME", [("r1.md", "# Rule One\nBody"), ("r2.md", "No heading")]
            )
            self.assertIn("Rule One", agents_summary)

            used_sk: set[str] = set()
            self.assertEqual(planner_mod._flatten_skill_slug("a/s/SKILL.md", used_sk, "acme"), "s")
            self.assertEqual(planner_mod._flatten_skill_slug("b/s/SKILL.md", used_sk, "acme"), "b-s")
            self.assertEqual(planner_mod._flatten_skill_slug("b/s/SKILL.md", used_sk, "acme"), "s-2")
            self.assertEqual(planner_mod._flatten_skill_slug("!!!/SKILL.md", used_sk, "acme"), "acme-skill")

            used_rl: set[str] = set()
            self.assertEqual(planner_mod._flatten_rule_filename("a.md", used_rl), "a.md")
            self.assertEqual(planner_mod._flatten_rule_filename("a.md", used_rl), "a-2.md")

            # render_kilocodemodes_json with existing modes + read-only agent + empty fallback
            existing_km = json.dumps({"customModes": [{"slug": "keep-me", "name": "Keep"}]})
            km = json.loads(
                planner_mod.render_kilocodemodes_json(
                    [schemas_mod.AgentPersonaSpec(agent_id="sec-ro", role="Sec", pack="p", read_only=True, skills=("s1",))],
                    existing_raw=existing_km,
                )
            )
            self.assertEqual({m["slug"] for m in km["customModes"]}, {"keep-me", "sec-ro"})
            km_empty = json.loads(planner_mod.render_kilocodemodes_json([], slug="acme", display_name="ACME"))
            self.assertEqual(km_empty["customModes"][0]["slug"], "acme-architect")

            # Shell RC merge & remove (POSIX + fish, no trailing newline, replacement)
            rc1 = planner_mod.merge_shell_rc("export FOO=1", "acme", Path("/opt/bin"))
            rc2 = planner_mod.merge_shell_rc(rc1, "acme", Path("/opt/bin2"))
            self.assertIn("/opt/bin2", rc2)
            self.assertNotIn("/opt/bin:", rc2)
            self.assertEqual(planner_mod.remove_shell_rc_block(rc2, "acme").strip(), "export FOO=1")
            self.assertEqual(planner_mod.remove_shell_rc_block("plain\n", "acme"), "plain\n")
            fish_rc = planner_mod.merge_shell_rc("", "acme", Path("/opt/bin"), is_fish=True)
            self.assertIn("fish_add_path", fish_rc)

            # write_preset_toml
            preset_out = root / "preset.toml"
            planner_mod.write_preset_toml(sel, preset_out)
            self.assertEqual(tomllib.loads(preset_out.read_text(encoding="utf-8"))["framework"]["slug"], "acme")

    def test_adapt_workspace_live_hosts_overflow_budgets_and_adapt_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, cfg_dir, cfg = _make_workspace(
                root, host_adapters=list(presets_mod.SUPPORTED_HOST_ADAPTERS)
            )
            # Create two packs with colliding skills/rules/agents/workflows + >190 skills for overflow
            p1 = cfg.packs_dir / "public" / "pack-one"
            _write_pack_manifest(p1, name="pack-one")
            (p1 / "skills").mkdir(parents=True)
            (p1 / "skills" / "SKILL.md").write_text("# Root Skill\nSummary.\n", encoding="utf-8")
            for idx in range(360):
                sname = f"skill-overflow-budget-verification-entry-{idx:03d}"
                sdir = p1 / "skills" / sname
                sdir.mkdir(parents=True)
                (sdir / "SKILL.md").write_text(
                    f"---\nname: {sname}\ndescription: Detailed workflow skill number {idx} for budget overflow verification test.\n---\n# Skill {idx}\n",
                    encoding="utf-8",
                )
            (p1 / "rules").mkdir()
            (p1 / "rules" / "shared.md").write_text("# Shared Rule One\n", encoding="utf-8")
            (p1 / "agents").mkdir()
            (p1 / "agents" / "dup-agent.md").write_text("---\nname: dup-agent\n---\nAgent one.\n", encoding="utf-8")
            (p1 / "workflows").mkdir()
            (p1 / "workflows" / "flow.md").write_text("# Flow 1\n", encoding="utf-8")
            # Symlink inside skills skipped by _collect_pack_subdir_files
            (p1 / "skills" / "sym-skip.md").symlink_to(p1 / "rules" / "shared.md")

            p2 = cfg.packs_dir / "public" / "pack-two"
            _write_pack_manifest(p2, name="pack-two")
            (p2 / "rules").mkdir()
            (p2 / "rules" / "shared.md").write_text("# Shared Rule Two\n", encoding="utf-8")
            (p2 / "agents").mkdir()
            (p2 / "agents" / "dup-agent.md").write_text("---\nname: dup-agent\n---\nAgent two.\n", encoding="utf-8")
            (p2 / "workflows").mkdir()
            (p2 / "workflows" / "flow.md").write_text("# Flow 2\n", encoding="utf-8")

            reg = PackRegistry.discover(cfg)

            class MemPack:
                @hookimpl
                def register_agents(self) -> list[dict[str, Any]]:
                    return [{"agent_id": "synth-ro", "role": "Synth", "read_only": True, "tools": ["read_file", "write_file"]}]

                @hookimpl
                def register_host_assets(self) -> dict[str, Any]:
                    return {"pack": "pack-one", "rules": ["../escape.md", "missing.md", "rules/shared.md"]}

            reg.register_plugin(MemPack())  # path=None -> skipped in disk loop, synthesized agent emitted

            # Pre-seed live .gemini/config/skills.json with cfg.skills_dir + stale rules/AGENTS.md
            agy_cfg = home / ".gemini" / "config"
            agy_cfg.mkdir(parents=True, exist_ok=True)
            (agy_cfg / "skills.json").write_text(
                json.dumps({"entries": [{"path": str(cfg.skills_dir)}, {"path": "/opt/keep"}]}),
                encoding="utf-8",
            )
            stale_agents = agy_cfg / "plugins" / "tqr" / "rules" / "AGENTS.md"
            stale_agents.parent.mkdir(parents=True, exist_ok=True)
            stale_agents.write_text("# stale\n", encoding="utf-8")

            ws_root = root / "workspace"
            ws_root.mkdir()

            res = planner_mod.adapt_workspace(
                cfg,
                reg,
                hosts=presets_mod.SUPPORTED_HOST_ADAPTERS,
                apply_live_hosts=True,
                workspace_root=ws_root,
                dry_run=False,
            )
            self.assertTrue(res["committed"])
            self.assertEqual(len(res["hosts"]), 6)
            self.assertTrue((cfg.data_dir / "skills_overflow_catalog.json").is_file())
            self.assertFalse(stale_agents.exists())
            # Redundant skills_dir pruned from live skills.json while /opt/keep retained
            live_skills = json.loads((agy_cfg / "skills.json").read_text(encoding="utf-8"))
            self.assertEqual(live_skills["entries"], [{"path": "/opt/keep"}])
            self.assertTrue((ws_root / ".agents" / "plugins.json").is_file())
            self.assertTrue((home / ".kilocodemodes").is_file())

            # estimate_agy_budgets (including oversized assets & long MCP tool name)
            plugin_dir = Path(res["agy_plugin_dir"])
            (plugin_dir / "rules" / "99-huge.md").write_text("x" * 25000, encoding="utf-8")
            (plugin_dir / "skills" / "huge-sk").mkdir(parents=True)
            (plugin_dir / "skills" / "huge-sk" / "SKILL.md").write_text("y" * 25000, encoding="utf-8")
            (plugin_dir / "agents" / "huge-ag.md").write_text("z" * 25000, encoding="utf-8")
            budget = planner_mod.estimate_agy_budgets(
                plugin_dir, mcp_tool_names=["short_tool", "x" * 55]
            )
            self.assertEqual(len(budget["oversized_assets"]), 3)
            self.assertEqual(len(budget["mcp_tool_name_violations"]), 1)
            self.assertFalse(budget["within_budget"])

            # build_install_plan with apply_live_hosts=True + shell_rc_paths (bash + fish)
            plat = preflight_mod.detect_platform(
                system_override="Linux", proc_version_path=root / "none", which_fn=lambda _c: None, rust_available_override=False
            )
            sel_live = presets_mod.InstallerSelection(
                slug="tqr",
                display_name="TQR",
                batteries=(),
                host_adapters=presets_mod.SUPPORTED_HOST_ADAPTERS,
                modify_shell_path=True,
                paths=presets_mod.default_paths_for_slug("tqr", home=home),
            )
            plan_live = planner_mod.build_install_plan(
                sel_live,
                plat,
                apply_live_hosts=True,
                shell_rc_paths=[home / ".bashrc", home / ".config" / "fish" / "config.fish"],
            )
            self.assertTrue(any(a.kind == "merge_block" for a in plan_live.actions))

            # adapt_hosts: missing dir, dry_run=True, apply_live_hosts=True, tx failure
            with self.assertRaises(FileNotFoundError):
                planner_mod.adapt_hosts(root / "no-cfg")
            ah_dry = planner_mod.adapt_hosts(cfg_dir, hosts=["cursor"], apply_live_hosts=True, dry_run=True)
            self.assertTrue(ah_dry["dry_run"])
            ah_run = planner_mod.adapt_hosts(cfg_dir, hosts=["cursor"], apply_live_hosts=True, dry_run=False)
            self.assertTrue(ah_run["committed"])
            with mock.patch.object(
                planner_mod.TransactionEngine,
                "execute",
                return_value=types.SimpleNamespace(committed=False, error="injected fail"),
            ), self.assertRaises(RuntimeError):
                planner_mod.adapt_hosts(cfg_dir, hosts=["cursor"], dry_run=False)


# ===========================================================================
# 13. src/tqr/installer/wizard.py
# ===========================================================================


class TestInstallerWizard(unittest.TestCase):
    """Cover 7-step interactive wizard, headless flags, fleet discovery, rollback, and configure."""

    def test_fleet_discovery_and_config_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(wizard_mod._parse_fleet_repos_stdlib(root / "missing.yaml"), [])
            umb = root / "src" / "tqr"
            (umb / "tqr-core").mkdir(parents=True)
            (umb / "WORKSPACE.toml").write_text("broken = [", encoding="utf-8")
            packs_dir = umb / "tqr-packs"
            packs_dir.mkdir(parents=True)
            (packs_dir / "packs-public-fleet.factory.yaml").write_text(
                textwrap.dedent(
                    """\
                    metadata:
                      # comment
                      repos:
                        - battery-alpha
                        - demo-public
                      other: value
                    """
                ),
                encoding="utf-8",
            )
            (packs_dir / "packs-private-fleet.factory.yaml").write_text(
                "metadata:\n  repos:\n    - demo-priv\n", encoding="utf-8"
            )
            fleet = wizard_mod.discover_ecosystem_fleet(umb, slug="tqr")
            self.assertEqual(fleet["core_engines"], ["tqr-core"])
            self.assertEqual(fleet["batteries"], ["battery-alpha"])
            self.assertEqual(fleet["public_packs"], ["demo-public"])
            self.assertEqual(fleet["private_packs"], ["demo-priv"])

            # migrate_config_schema moves [os_server] -> [server] & clamps max_hook_chars
            migrated = wizard_mod.migrate_config_schema(
                {
                    "os_server": {"port": 8010},
                    "framework": {"slug": "acme", "accepted_protocols": ["harness-pack/v1"]},
                    "profile": {"active": "default"},
                    "paths": {"data_dir": "/tmp/d", "umbrella_src_dir": "/tmp/u"},
                    "host_adapters": {"max_hook_chars": 99999},
                }
            )
            self.assertIn("server", migrated)
            self.assertNotIn("os_server", migrated)
            self.assertEqual(migrated["host_adapters"]["max_hook_chars"], 8000)

    def test_interactive_headless_preflight_rollback_and_configure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            plat_linux = preflight_mod.detect_platform(
                system_override="Linux",
                proc_version_path=root / "none",
                which_fn=lambda _c: None,
                rust_available_override=False,
            )

            # 1. Interactive 7-step run (custom batteries, external pack, modify_path=yes, confirm=yes)
            cat_dir = home / "src" / "acme" / "acme-packs"
            cat_dir.mkdir(parents=True)
            (cat_dir / "catalog.toml").write_text(
                'plugins = [{ name = "battery-alpha", tier = "battery", presets = ["minimal", "recommended"] }]\n',
                encoding="utf-8",
            )
            answers = iter(
                [
                    "acme",  # slug
                    "ACME Lab",  # display name
                    "standard",  # mode
                    "",  # umbrella
                    "",  # config
                    "",  # data
                    "",  # state
                    "",  # cache
                    "",  # workflows
                    "",  # vaults
                    "custom",  # preset
                    "battery-alpha",  # custom batteries
                    str(root / "ext-local"),  # external pack
                    "antigravity,kilo",  # hosts
                    "yes",  # modify shell path
                    "yes",  # confirm commit
                ]
            )
            out_lines: list[str] = []
            with mock.patch.object(
                presets_mod,
                "discover_battery_catalog",
                return_value=(("battery-alpha",), {"battery-alpha": "Alpha"}, {"minimal": ("battery-alpha",), "recommended": ("battery-alpha",), "full-generic": ("battery-alpha",)}),
            ):
                rc = wizard_mod.run_installer(
                    ["--profile", "minimal"],
                    input_fn=lambda _p: next(answers),
                    output_fn=out_lines.append,
                    home_override=home,
                    platform_override=plat_linux,
                    shell_rc_paths=[home / ".bashrc"],
                )
            self.assertEqual(rc, 0)
            self.assertTrue((home / ".config" / "acme" / "config.toml").is_file())

            # 2. Interactive with --no-modify-path and declined confirmation
            answers_decline = iter(
                ["acme", "", "standard", "", "", "", "", "", "", "", "minimal", "", "cursor", "no"]
            )
            dec_out: list[str] = []
            rc_dec = wizard_mod.run_installer(
                ["--no-modify-path"],
                input_fn=lambda _p: next(answers_decline),
                output_fn=dec_out.append,
                home_override=home,
                platform_override=plat_linux,
            )
            self.assertEqual(rc_dec, 0)
            self.assertTrue(any("[CANCELLED]" in ln for ln in dec_out))

            # 3. Interactive invalid mode -> rc=2 (text & json)
            for extra in ([], ["--json"]):
                bad_ans = iter(["acme", "ACME", "invalid-mode"])
                rc_bad = wizard_mod.run_installer(
                    extra,
                    input_fn=lambda _p, _it=bad_ans: next(_it),
                    output_fn=lambda _s: None,
                    home_override=home,
                    platform_override=plat_linux,
                )
                self.assertEqual(rc_bad, 2)

            # 4. Headless --preset-file, --configure, --display-name, --battery-preset, --batteries, --modify-path, --dry-run
            preset_file = root / "headless.toml"
            preset_file.write_text(
                '[framework]\nslug = "acme"\n[batteries]\npreset = "minimal"\nenabled = []\n',
                encoding="utf-8",
            )
            out_dry: list[str] = []
            rc_dry = wizard_mod.run_installer(
                [
                    "--non-interactive",
                    "--preset-file",
                    str(preset_file),
                    "--display-name",
                    "ACME Headless",
                    "--battery-preset",
                    "minimal",
                    "--batteries",
                    "",
                    "--modify-path",
                    "--external-pack",
                    str(root / "ext2"),
                    "--dry-run",
                ],
                output_fn=out_dry.append,
                home_override=home,
                platform_override=plat_linux,
            )
            self.assertEqual(rc_dry, 0)
            self.assertTrue(any("[DRY-RUN]" in ln for ln in out_dry))

            # 5. Invalid config (missing preset file) -> rc=2 (text & json)
            for extra in ([], ["--json"]):
                rc_err = wizard_mod.run_installer(
                    ["--non-interactive", "--preset-file", str(root / "nope.toml"), *extra],
                    output_fn=lambda _s: None,
                    home_override=home,
                    platform_override=plat_linux,
                )
                self.assertEqual(rc_err, 2)

            # 6. Preflight failure (WSL2 + /mnt/c hot state) -> rc=1 (text & json)
            pv_wsl = root / "pv_wsl"
            pv_wsl.write_text("microsoft WSL2", encoding="utf-8")
            plat_wsl = preflight_mod.detect_platform(
                system_override="Linux", proc_version_path=pv_wsl, which_fn=lambda _c: None, rust_available_override=False
            )
            for extra in ([], ["--json"]):
                rc_pf = wizard_mod.run_installer(
                    ["--non-interactive", "--config-dir", "/mnt/c/bad-hot", "--batteries", "", *extra],
                    output_fn=lambda _s: None,
                    home_override=home,
                    platform_override=plat_wsl,
                )
                self.assertEqual(rc_pf, 1)

            # 7. Transaction failure rollback output (text & json) + _post_stage_doctor missing file
            def _fake_exec_fail(self_eng: Any, plan: Any, **kwargs: Any) -> Any:
                doc = kwargs.get("doctor_check")
                if callable(doc):
                    _ = doc()
                return types.SimpleNamespace(
                    committed=False,
                    error="simulated tx fail",
                    to_dict=lambda: {"committed": False, "error": "simulated tx fail"},
                )

            with mock.patch.object(wizard_mod.TransactionEngine, "execute", _fake_exec_fail):
                for extra in ([], ["--json"]):
                    rc_tx = wizard_mod.run_installer(
                        ["--non-interactive", "--slug", "demo-fail", "--batteries", "", *extra],
                        output_fn=lambda _s: None,
                        home_override=home,
                        platform_override=plat_linux,
                    )
                    self.assertEqual(rc_tx, 1)

            # 8. --rollback (text & json)
            for extra in ([], ["--json"]):
                rc_rb = wizard_mod.run_installer(
                    ["--rollback", "--slug", "acme", "--dry-run", *extra],
                    output_fn=lambda _s: None,
                    home_override=home,
                    platform_override=plat_linux,
                )
                self.assertEqual(rc_rb, 0)

            # 9. --configure & run_configure & main()
            with mock.patch.object(wizard_mod, "run_installer", return_value=0) as m_run:
                self.assertEqual(
                    wizard_mod.run_configure(
                        config_dir=home / ".config" / "acme",
                        dry_run=True,
                        argv=["--non-interactive"],
                    ),
                    0,
                )
                self.assertEqual(wizard_mod.main(["--non-interactive", "--dry-run"]), 0)
                self.assertEqual(m_run.call_count, 2)

            with mock.patch.object(
                presets_mod,
                "discover_battery_catalog",
                return_value=(("battery-alpha",), {"battery-alpha": "Alpha"}, {"minimal": ("battery-alpha",), "recommended": ("battery-alpha",), "full-generic": ("battery-alpha",)}),
            ):
                rc_cfg = wizard_mod.run_installer(
                    [
                        "--non-interactive",
                        "--configure",
                        "--slug",
                        "acme",
                        "--config-dir",
                        str(home / ".config" / "acme"),
                        "--dry-run",
                        "--json",
                    ],
                    output_fn=lambda _s: None,
                    home_override=home,
                    platform_override=plat_linux,
                )
            self.assertEqual(rc_cfg, 0)


# ===========================================================================
# 14. src/tqr/installer/updater.py
# ===========================================================================


class TestInstallerUpdater(unittest.TestCase):
    """Cover run_update --check, --dry-run, --apply, lock/shim refresh, and rollback paths."""

    def test_helpers_scalars_lock_iter_and_agy_validation(self) -> None:
        self.assertEqual(updater_mod._toml_scalar(3.5), "3.5")
        self.assertEqual(updater_mod._toml_scalar(True), "true")
        dumped = updater_mod._dump_toml({"a": 1, "skip": None, "tbl": {"x": "y", "z": None}})
        self.assertNotIn("skip", dumped)
        self.assertIn("[tbl]", dumped)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_lock = root / "packs.lock"
            bad_lock.write_text("[[packs\nbroken", encoding="utf-8")
            self.assertEqual(updater_mod._read_existing_lock_entries(bad_lock), ({}, {}))

            # _find_agy_binary branches
            fake_bin = root / "agy"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            self.assertEqual(updater_mod._find_agy_binary(explicit=str(fake_bin)), str(fake_bin))
            with mock.patch.object(updater_mod.shutil, "which", return_value=None):
                self.assertIsNone(updater_mod._find_agy_binary(explicit="nonexistent-agy-bin"))
                local_home = root / "h"
                local_agy = local_home / ".local" / "bin" / "agy"
                local_agy.parent.mkdir(parents=True)
                local_agy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                self.assertEqual(updater_mod._find_agy_binary(home=local_home), str(local_agy))
                self.assertIsNone(updater_mod._find_agy_binary(home=root / "empty-home"))

            # _run_agy_strict_validate: missing dir & subprocess OSError
            miss_res = updater_mod._run_agy_strict_validate(root / "no-plugin", agy_exe=str(fake_bin))
            self.assertFalse(miss_res["ok"])
            ok_dir = root / "plug"
            ok_dir.mkdir()
            with mock.patch.object(updater_mod.subprocess, "run", side_effect=OSError("exec fail")):
                err_res = updater_mod._run_agy_strict_validate(ok_dir, agy_exe=str(fake_bin))
                self.assertFalse(err_res["ok"])

    def test_run_update_check_apply_refresh_and_rollback_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, cfg_dir, cfg = _make_workspace(root)

            # Set up packs: direct pack in search path, invalid pack, maintenance pack,
            # projected symlink in plugins_dir, and external locked pack whose SHA changed.
            pub_p = cfg.packs_dir / "public" / "alpha-pack"
            _write_pack_manifest(pub_p, name="alpha-pack")
            _write_pack_manifest(cfg.packs_dir / "public", name="root-pack")
            bad_p = cfg.packs_dir / "public" / "broken-pack"
            bad_p.mkdir()
            (bad_p / "pack.toml").write_text("broken = [", encoding="utf-8")
            _write_pack_manifest(cfg.maintenance_dir, name="tqr-maintenance")
            (cfg.plugins_dir / "sym-alpha").symlink_to(pub_p)
            (cfg.plugins_dir / "sym-broken").symlink_to(root / "no-such-target")

            ext_p = root / "ext-pack"
            _write_pack_manifest(ext_p, name="ext-pack")
            (cfg_dir / "packs.lock").write_text(
                textwrap.dedent(
                    f"""\
                    lock_version = 1
                    [[packs]]
                    name = "alpha-pack"
                    source = "local-src"
                    state = "suspended"
                    manifest_sha256 = "{'0' * 64}"

                    [[packs]]
                    name = "ext-pack"
                    path = "{ext_p}"
                    state = "active"
                    manifest_sha256 = "{'1' * 64}"
                    """
                ),
                encoding="utf-8",
            )
            # Strip harness-pack/v1.1 from identity.toml to trigger identity migration
            id_text = (cfg_dir / "identity.toml").read_text(encoding="utf-8").replace(
                ', "harness-pack/v1.1"', ""
            )
            (cfg_dir / "identity.toml").write_text(id_text, encoding="utf-8")
            cfg = load_config(config_dir=cfg_dir)

            # 1. --check with profile switch (including appending unlisted profile to available)
            res_chk = updater_mod.run_update(
                config=cfg, profile="work-clean", dry_run=True, check_only=True
            )
            self.assertIn("switch_profile:work-clean", res_chk.planned_actions)
            res_chk = updater_mod.run_update(
                config=cfg, profile="minimal", dry_run=True, check_only=True
            )
            self.assertTrue(res_chk.ok)
            self.assertTrue(res_chk.check_only)
            self.assertFalse(res_chk.up_to_date)
            self.assertTrue(res_chk.schema_migrated)
            self.assertEqual(res_chk.packs_states_preserved.get("alpha-pack"), "suspended")
            self.assertIn("ext-pack", res_chk.packs_refreshed)
            self.assertIn("switch_profile:minimal", res_chk.planned_actions)
            self.assertIn("ok", res_chk.to_dict())

            # 2a. Broken pack triggers fresh_reg.load_errors rollback
            bin_dir = home / ".local" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            agy_pass = root / "agy_pass"
            agy_pass.write_text("#!/bin/sh\necho ok\nexit 0\n", encoding="utf-8")
            agy_pass.chmod(0o755)

            res_bad_pack = updater_mod.run_update(
                config_dir=cfg_dir,
                dry_run=False,
                bin_dir=bin_dir,
                agy_binary=str(agy_pass),
                validate_agy=True,
            )
            self.assertFalse(res_bad_pack.ok)
            self.assertTrue(res_bad_pack.rolled_back)
            self.assertIn("pack_load:", res_bad_pack.error or "")

            # 2b. Remove broken pack and apply update cleanly with passing fake agy binary
            (bad_p / "pack.toml").unlink()
            res_apply = updater_mod.run_update(
                config_dir=cfg_dir,
                dry_run=False,
                bin_dir=bin_dir,
                agy_binary=str(agy_pass),
                validate_agy=True,
            )
            self.assertTrue(res_apply.ok, res_apply.error)
            self.assertTrue(res_apply.mutated)
            self.assertTrue(res_apply.agy_validation["ok"])
            self.assertTrue((bin_dir / "tqr").is_file())

            # 3. Second --check is now up-to-date
            res_utd = updater_mod.run_update(
                config_dir=cfg_dir, dry_run=True, check_only=True, bin_dir=bin_dir
            )
            self.assertTrue(res_utd.up_to_date)

            # 4. agy plugin validate failure triggers automatic generation rollback
            agy_fail = root / "agy_fail"
            agy_fail.write_text("#!/bin/sh\necho bad >&2\nexit 1\n", encoding="utf-8")
            agy_fail.chmod(0o755)
            res_agy_fail = updater_mod.run_update(
                config_dir=cfg_dir,
                dry_run=False,
                bin_dir=bin_dir,
                agy_binary=str(agy_fail),
                validate_agy=True,
            )
            self.assertFalse(res_agy_fail.ok)
            self.assertTrue(res_agy_fail.rolled_back)
            self.assertIn("agy_plugin_validate", res_agy_fail.error or "")

            # 5. Transaction failure before commit
            with mock.patch.object(
                updater_mod.TransactionEngine,
                "execute",
                return_value=types.SimpleNamespace(
                    committed=False,
                    rolled_back=True,
                    generation=None,
                    merkle_root=None,
                    error="precommit fail",
                ),
            ):
                res_txfail = updater_mod.run_update(config_dir=cfg_dir, dry_run=False, bin_dir=bin_dir)
                self.assertFalse(res_txfail.ok)
                self.assertEqual(res_txfail.error, "precommit fail")

            # 6. Merkle failure + pack load error + adapt exception + rollback failure
            with mock.patch.object(
                updater_mod, "verify_generation_merkle", return_value=(False, "bad merkle")
            ):
                res_mk = updater_mod.run_update(
                    config_dir=cfg_dir, dry_run=False, bin_dir=bin_dir, validate_agy=False
                )
                self.assertFalse(res_mk.ok)
                self.assertIn("merkle: bad merkle", res_mk.error or "")

            with mock.patch.object(
                updater_mod, "adapt_workspace", side_effect=RuntimeError("adapt boom")
            ), mock.patch.object(
                updater_mod, "rollback_generation", side_effect=RuntimeError("rb boom")
            ):
                res_ex = updater_mod.run_update(
                    config_dir=cfg_dir, dry_run=False, bin_dir=bin_dir, validate_agy=False
                )
                self.assertFalse(res_ex.ok)
                self.assertIn("post_update_exception", res_ex.error or "")
                self.assertIn("rollback_failed", res_ex.error or "")

            # 7. Missing config_dir fails gracefully when validate_config_dir / load_config runs
            empty_cfg = root / "missing_cfg_dir"
            res_miss = updater_mod.run_update(
                config_dir=empty_cfg, dry_run=True, check_only=True
            )
            self.assertTrue(res_miss.ok)


if __name__ == "__main__":
    unittest.main()
