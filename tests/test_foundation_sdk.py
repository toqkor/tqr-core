"""Comprehensive unit tests for TQR Core Wave 2 Slice 1 (Foundation, Flat-XDG, SDK, Protocols, Dual-Kernel)."""

from __future__ import annotations

import argparse
import importlib.metadata
import ipaddress
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import tqr
from tqr.config import (
    DEFAULT_LOOPBACK_HOST,
    TqrConfig,
    load_config,
    validate_config_dir,
)
from tqr.identity import BrandProfile, load_brand_profile, validate_slug
from tqr.kernel import (
    FallbackPythonKernel,
    KernelBackend,
    RustKernelAdapter,
    get_kernel,
)
from tqr.protocols import (
    Gate0Violation,
    WeaveTask,
    attest_payload,
    check_bernstein_disjoint,
    compute_merkle_root,
    decode_toon,
    encode_toon,
    enforce_hook_budget,
    format_quipu_record,
    scan_text,
    topological_sort,
    validate_okf_document,
    verify_attestation,
    verify_quipu_chain,
    verify_weave,
)
from tqr.sdk import (
    HOOKSPEC_NAMESPACE,
    HarnessPackSpec,
    PackBridgeHub,
    PackInfo,
    PackRegistry,
    hookimpl,
    load_pack_manifest,
    validate_pack_manifest,
)


def _write_minimal_valid_config_dir(base_dir: Path, slug: str = "tqr") -> Path:
    """Create a schema-valid Flat-XDG config directory inside tmp_path."""
    cfg_dir = base_dir / ".config" / slug
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "conf.d").mkdir(exist_ok=True)
    (cfg_dir / "profiles").mkdir(exist_ok=True)
    (cfg_dir / "secrets").mkdir(exist_ok=True)

    env_prefix = slug.upper().replace("-", "_")
    display_name = slug.upper()
    src_root = base_dir / "src" / slug
    data_dir = base_dir / ".local" / "share" / slug
    state_dir = base_dir / ".local" / "state" / slug
    cache_dir = base_dir / ".cache" / slug
    legacy_dir = base_dir / ".ai"

    (cfg_dir / "identity.toml").write_text(
        "\n".join(
            [
                'schema_version = "1.0"',
                "",
                "[framework]",
                f'slug = "{slug}"',
                f'display_name = "{display_name}"',
                f'cli_binary = "{slug}"',
                f'env_prefix = "{env_prefix}"',
                'mode = "standard"',
                'pack_protocol = "harness-pack/v1"',
                f'accepted_protocols = ["harness-pack/v1", "{slug}-pack/v1"]',
                f'mcp_server_name = "{slug}-mcp"',
                f'hook_binary_name = "{slug}-hook"',
                f'plugin_namespace = "{slug}"',
                'upstream_origin = "none"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    loopback = str(ipaddress.IPv4Address(0x7F000001))
    (cfg_dir / "config.toml").write_text(
        "\n".join(
            [
                'schema_version = "1.0"',
                "",
                "[profile]",
                'active = "default"',
                'available = ["default", "minimal", "legacy-ai"]',
                'mode = "modular"',
                f'legacy_ai_path = "{legacy_dir}"',
                "preserve_legacy_ai = true",
                "legacy_ai_read_only_guard = true",
                "",
                "[paths]",
                f'umbrella_src_dir = "{src_root}"',
                f'core_dir = "{src_root / f"{slug}-core"}"',
                f'genesis_dir = "{src_root / f"{slug}-genesis"}"',
                f'packs_dir = "{src_root / f"{slug}-packs"}"',
                f'config_dir = "{cfg_dir}"',
                f'data_dir = "{data_dir}"',
                f'state_dir = "{state_dir}"',
                f'cache_dir = "{cache_dir}"',
                f'plugins_dir = "{data_dir / "plugins"}"',
                f'skills_dir = "{data_dir / "skills"}"',
                f'rules_dir = "{data_dir / "rules"}"',
                f'workflows_dir = "{data_dir / "workflows"}"',
                f'indexes_dir = "{data_dir / "indexes"}"',
                f'vaults_dir = "{data_dir / "vaults"}"',
                "packs_search_paths = [",
                f'  "{src_root / f"{slug}-packs" / "batteries"}",',
                f'  "{src_root / f"{slug}-packs" / "public"}",',
                f'  "{src_root / f"{slug}-packs" / "private"}",',
                "]",
                f'default_pack_install_dir = "{src_root / f"{slug}-packs" / "public"}"',
                "",
                "[batteries]",
                'preset = "recommended"',
                'enabled = ["battery-sdd", "battery-gate0-security"]',
                'catalog = ["battery-sdd", "battery-gate0-security", "battery-mcp-server"]',
                "",
                "[server]",
                f'bind_host = "{loopback}"',
                "port = 8010",
                f'base_url = "http://{loopback}:8010"',
                "legacy_coexistence_port = 8001",
                "auto_start_server = false",
                "",
                "[host_adapters]",
                'enabled = ["antigravity", "claude-code"]',
                "modify_shell_path = false",
                "max_hook_chars = 8000",
                "",
                "[secrets]",
                'backend = "env_file_0600"',
                'dir = "secrets"',
                'secrets_refs = ["secrets/credentials.env"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (cfg_dir / "conf.d" / "10-custom.toml").write_text(
        "\n".join(
            [
                "[batteries]",
                'enabled = ["battery-sdd", "battery-gate0-security", "battery-mcp-server"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (cfg_dir / "profiles" / "minimal.toml").write_text(
        "\n".join(
            [
                'schema_version = "1.0"',
                "",
                "[profile]",
                'name = "minimal"',
                'mode = "modular"',
                "preserve_legacy_ai = true",
                "",
                "[batteries]",
                'preset = "minimal"',
                'enabled = ["battery-sdd"]',
                "",
                "[server]",
                f'bind_host = "{loopback}"',
                "port = 8015",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    return cfg_dir


# ---------------------------------------------------------------------------
# Identity & Flat-XDG Config
# ---------------------------------------------------------------------------


def test_package_lazy_exports_and_version() -> None:
    assert tqr.__version__ == "2.6.0"
    assert tqr.BrandProfile is BrandProfile
    assert tqr.TqrConfig is TqrConfig
    assert tqr.PackInfo is PackInfo
    assert tqr.PackRegistry is PackRegistry
    with pytest.raises(AttributeError):
        _ = tqr.nonexistent_symbol_xyz


def test_validate_slug_accepts_valid_and_rejects_invalid() -> None:
    assert validate_slug("tqr") == "tqr"
    assert validate_slug("aegis-2") == "aegis-2"
    assert validate_slug("a" * 24) == "a" * 24

    for bad in ("", "a", "Aegis", "1abc", "-abc", "a_b", "a" * 25, "tqr/core"):
        with pytest.raises(ValueError):
            validate_slug(bad)


def test_brand_profile_defaults_and_custom_slug(tmp_path: Path) -> None:
    default_profile = load_brand_profile(tmp_path / "missing-dir")
    assert default_profile == BrandProfile()
    assert default_profile.slug == "tqr"
    assert default_profile.display_name == "TQR"
    assert default_profile.cli_binary == "tqr"
    assert default_profile.env_prefix == "TQR"
    assert default_profile.mode == "standard"
    assert default_profile.pack_protocol == "harness-pack/v1"
    assert default_profile.accepted_protocols == (
        "harness-pack/v1",
        "harness-pack/v1.1",
        "tqr-pack/v1",
        "tqr-pack/v1.1",
    )

    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="aegis")
    loaded = load_brand_profile(cfg_dir)
    assert loaded.slug == "aegis"
    assert loaded.display_name == "AEGIS"
    assert loaded.env_prefix == "AEGIS"
    assert loaded.accepted_protocols == ("harness-pack/v1", "aegis-pack/v1")

    fork_profile = BrandProfile.for_slug("atlas", mode="independent-fork")
    assert fork_profile.env_var("profile") == "ATLAS_PROFILE"
    assert fork_profile.mcp_server_name == "atlas-mcp"
    assert fork_profile.hook_binary_name == "atlas-hook"
    assert fork_profile.accepted_protocols == (
        "harness-pack/v1",
        "harness-pack/v1.1",
        "atlas-pack/v1",
        "atlas-pack/v1.1",
    )


def test_load_config_clean_room_and_overlays(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TQR_PROFILE", raising=False)
    monkeypatch.delenv("HARNESS_PROFILE", raising=False)

    clean = load_config(config_dir=tmp_path / "does-not-exist")
    assert clean.identity.slug == "tqr"
    assert clean.server_host == DEFAULT_LOOPBACK_HOST
    assert clean.server_port == 8010
    assert clean.active_profile == "default"
    assert clean.preserve_legacy_ai is True
    assert clean.legacy_ai_path == Path.home() / ".ai"

    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="tqr")
    cfg_default = load_config(config_dir=cfg_dir)
    assert cfg_default.enabled_batteries == [
        "battery-sdd",
        "battery-gate0-security",
        "battery-mcp-server",
    ]
    assert cfg_default.server_port == 8010

    cfg_minimal = load_config(config_dir=cfg_dir, profile="minimal")
    assert cfg_minimal.active_profile == "minimal"
    assert cfg_minimal.enabled_batteries == ["battery-sdd"]
    assert cfg_minimal.server_port == 8015


def test_validate_config_dir_valid_and_invalid(tmp_path: Path) -> None:
    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="tqr")
    assert validate_config_dir(cfg_dir) == []

    # Copy real Draft 2020-12 schema if present on the machine to exercise jsonschema path too.
    live_cfg_dir = Path.home() / ".config" / "tqr"
    live_schema = live_cfg_dir / "config.schema.json"
    if live_schema.is_file():
        (cfg_dir / "config.schema.json").write_text(
            live_schema.read_text(encoding="utf-8"), encoding="utf-8"
        )
        assert validate_config_dir(cfg_dir) == []
        assert validate_config_dir(live_cfg_dir) == []

    # Corrupt preserve_legacy_ai -> must fail validation.
    bad_dir = _write_minimal_valid_config_dir(tmp_path / "bad", slug="tqr")
    cfg_text = (bad_dir / "config.toml").read_text(encoding="utf-8").replace(
        "preserve_legacy_ai = true", "preserve_legacy_ai = false"
    )
    (bad_dir / "config.toml").write_text(cfg_text, encoding="utf-8")
    issues = validate_config_dir(bad_dir)
    assert issues
    assert any("preserve_legacy_ai" in msg for msg in issues)

    # Missing config directory returns an error.
    assert validate_config_dir(tmp_path / "missing-cfg")


# ---------------------------------------------------------------------------
# harness-pack/v1 pluggy SDK
# ---------------------------------------------------------------------------


def test_hookspecs_namespace_and_nineteen_methods() -> None:
    assert HOOKSPEC_NAMESPACE == "harness_pack_v1"
    expected_hooks = {
        "register_cli_commands",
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
        "register_monitored_services",
        "register_evolution_policies",
    }
    present = {name for name in dir(HarnessPackSpec) if name.startswith("register_")}
    assert len(present) == 24
    assert present == expected_hooks


def test_pack_manifest_validation_and_private_quarantine(tmp_path: Path) -> None:
    pub_dir = tmp_path / "demo-public"
    pub_dir.mkdir()
    pub_manifest = pub_dir / "pack.toml"
    pub_manifest.write_text(
        "\n".join(
            [
                'pack_protocol = "harness-pack/v1"',
                'name = "demo-public"',
                'version = "1.2.3"',
                'tier = "public"',
                "max_hook_chars = 8000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    info = load_pack_manifest(pub_manifest)
    assert isinstance(info, PackInfo)
    assert info.name == "demo-public"
    assert info.version == "1.2.3"
    assert info.tier == "public"
    assert info.private_quarantined is False
    assert info.allow_public_release is True
    assert validate_pack_manifest(pub_manifest) == []

    # Private pack must quarantine and reject allow_public_release = true.
    priv_dir = tmp_path / "demo-private"
    priv_dir.mkdir()
    priv_manifest = priv_dir / "pack.toml"
    priv_manifest.write_text(
        "\n".join(
            [
                'pack_protocol = "harness-pack/v1"',
                'name = "demo-private"',
                'version = "0.1.0"',
                'tier = "private"',
                "allow_public_release = true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    errors = validate_pack_manifest(priv_manifest)
    assert errors
    assert "allow_public_release" in errors[0]

    # Unsupported protocol must be rejected.
    bad_proto = tmp_path / "bad_proto.toml"
    bad_proto.write_text(
        'pack_protocol = "unknown-pack/v9"\nname = "bad-proto"\nversion = "1.0.0"\ntier = "public"\n',
        encoding="utf-8",
    )
    assert validate_pack_manifest(bad_proto)


def test_pack_registry_discovers_directory_and_entrypoints_and_calls_all_10_hooks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="tqr")
    config = load_config(config_dir=cfg_dir)

    # 1. Create a synthetic directory pack with pack.toml + plugin.py implementing all 10 hooks.
    pub_pack_dir = config.packs_search_paths[1] / "synthetic-alpha"
    pub_pack_dir.mkdir(parents=True, exist_ok=True)
    (pub_pack_dir / "pack.toml").write_text(
        "\n".join(
            [
                'pack_protocol = "harness-pack/v1"',
                'name = "synthetic-alpha"',
                'version = "1.0.0"',
                'tier = "public"',
                'entry_module = "plugin:AlphaPlugin"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (pub_pack_dir / "plugin.py").write_text(
        "\n".join(
            [
                "from tqr.sdk import hookimpl",
                "",
                "class AlphaPlugin:",
                "    @hookimpl",
                "    def register_cli_commands(self, subparsers):",
                "        subparsers.add_parser('alpha-ping')",
                "        return ['alpha-ping']",
                "    @hookimpl",
                "    def register_mcp_tools(self):",
                "        return [{'name': 'alpha_echo', 'description': 'Echo tool'}]",
                "    @hookimpl",
                "    def register_fastapi_routers(self):",
                "        return [{'pack': 'synthetic-alpha', 'prefix': '/ping'}]",
                "    @hookimpl",
                "    def register_workbench_views(self):",
                "        return [{'id': 'alpha-view', 'label': 'Alpha'}]",
                "    @hookimpl",
                "    def register_gate0_rules(self):",
                "        return [{'rule_id': 'ALPHA_FORBIDDEN', 'pattern': 'FORBIDDEN_TOKEN_XYZ', 'message': 'Blocked'}]",
                "    @hookimpl",
                "    def register_host_assets(self):",
                "        return {'pack': 'synthetic-alpha', 'skills': ['alpha-skill']}",
                "    @hookimpl",
                "    def register_palace_wings(self):",
                "        return [{'id': 'alpha-wing', 'title': 'Alpha Wing'}]",
                "    @hookimpl",
                "    def register_factory_lines(self):",
                "        return [{'name': 'alpha-line', 'allow_public_release': True}]",
                "    @hookimpl",
                "    def register_workflows(self):",
                "        return [{'id': 'alpha_flow'}]",
                "    @hookimpl",
                "    def register_data_vaults(self):",
                "        return [{'id': 'alpha-vault', 'mode': 'read-only'}]",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 2. Simulate a PEP 621 entry point under tqr.packs.v1 (evolvable brand alias).
    class BetaEntryPointPlugin:
        pack_protocol = "tqr-pack/v1"
        tier = "battery"

        @hookimpl
        def register_mcp_tools(self) -> list[dict[str, Any]]:
            return [{"name": "beta_check", "description": "Battery check"}]

    class FakeEntryPoint:
        def __init__(self, name: str, value: str, obj: Any) -> None:
            self.name = name
            self.value = value
            self._obj = obj
            self.dist = types.SimpleNamespace(version="2.0.0")

        def load(self) -> Any:
            return self._obj

    def fake_entry_points(*, group: str = "") -> list[Any]:
        if group == "tqr.packs.v1":
            return [FakeEntryPoint("battery-beta", "beta.mod:BetaEntryPointPlugin", BetaEntryPointPlugin)]
        return []

    monkeypatch.setattr(importlib.metadata, "entry_points", fake_entry_points)
    config.enabled_batteries.append("battery-beta")

    registry = PackRegistry.discover(config)
    names = [p.name for p in registry.list_packs()]
    assert names == ["battery-beta", "synthetic-alpha"]
    assert registry.load_errors == []

    hub = PackBridgeHub(registry)
    parser = argparse.ArgumentParser(prog="tqr")
    subparsers = parser.add_subparsers(dest="command")

    assert hub.cli_commands(subparsers) == ["alpha-ping"]
    tool_names = {t["name"] for t in hub.mcp_tools()}
    assert tool_names == {"alpha_echo", "beta_check"}
    assert len(hub.fastapi_routers()) == 1
    assert hub.workbench_views()[0]["id"] == "alpha-view"
    assert len(hub.gate0_rules()) == 1
    assert hub.host_assets()[0]["pack"] == "synthetic-alpha"
    assert hub.palace_wings()[0]["id"] == "alpha-wing"
    assert hub.factory_lines()[0]["name"] == "alpha-line"
    assert hub.workflows()[0]["id"] == "alpha_flow"
    assert hub.data_vaults()[0]["id"] == "alpha-vault"

    # Verify custom Gate-0 rule collected from the pack executes via scan_text.
    custom_hits = scan_text("payload has FORBIDDEN_TOKEN_XYZ", extra_rules=hub.gate0_rules())
    assert any(v.rule_id == "ALPHA_FORBIDDEN" for v in custom_hits)


# ---------------------------------------------------------------------------
# Protocols: Gate-0, OKF, QUIPU, QLOOM, TOON
# ---------------------------------------------------------------------------


def test_gate0_scan_and_hook_budget() -> None:
    clean_hits = scan_text("All systems nominal with [REDACTED_TOKEN] placeholder.")
    assert clean_hits == []

    # Build synthetic trigger inputs dynamically so test source stays zero-finding.
    loopback_url = "http://" + str(ipaddress.IPv4Address(0x7F000001)) + ":9000"
    assert any(v.rule_id == "RULE_13_NO_LOCALHOST" for v in scan_text(loopback_url))
    assert scan_text(loopback_url, allow_loopback=True) == []

    shell_line = "subprocess.run(cmd, " + "shell" + "=" + "True)"
    assert any(v.rule_id == "CWE_78_SHELL_INJECTION" for v in scan_text(shell_line))

    secret_line = "token = " + "gh" + "p_" + ("A" * 24)
    assert any(v.rule_id == "RULE_07_SECRET_LEAK" for v in scan_text(secret_line))

    bidi_line = "safe \u202e hidden"
    assert any(v.rule_id == "CWE_1333_TROJAN_BIDI" for v in scan_text(bidi_line))

    # Callable extra rule
    def check_banner(body: str) -> list[Gate0Violation]:
        if "DENY_ME" in body:
            return [Gate0Violation(rule_id="CALLABLE_RULE", message="Denied token", line=1)]
        return []

    assert any(v.rule_id == "CALLABLE_RULE" for v in scan_text("DENY_ME", extra_rules=[check_banner]))

    # Hook budget enforcement (plain text and JSON).
    short = "ok"
    assert enforce_hook_budget(short, max_chars=8000) == short

    oversized_text = "x" * 12000
    trimmed = enforce_hook_budget(oversized_text, max_chars=8000)
    assert len(trimmed) <= 8000
    assert "TRUNCATED" in trimmed

    oversized_json = json.dumps({"output": "z" * 12000})
    trimmed_json = enforce_hook_budget(oversized_json, max_chars=400)
    assert len(trimmed_json) <= 400
    parsed = json.loads(trimmed_json)
    assert parsed["truncated"] is True


def test_okf_author_not_equal_verifier() -> None:
    valid_doc = "\n".join(
        [
            "---",
            "type: Reference",
            "title: Harness Core Spec",
            "status: stable",
            'generated: { by: "agent:builder", at: "2026-12-24T12:00:00Z" }',
            'verified: [{ by: "agent:verifier", at: "2026-12-24T12:05:00Z" }]',
            'stale_after: "2027-06-24"',
            "tags: [core, harness]",
            "---",
            "# Body",
        ]
    )
    res_ok = validate_okf_document(valid_doc)
    assert res_ok.valid is True
    assert res_ok.errors == ()

    self_verified_doc = valid_doc.replace("agent:verifier", "agent:builder")
    res_bad = validate_okf_document(self_verified_doc)
    assert res_bad.valid is False
    assert any("author != verifier" in err for err in res_bad.errors)


def test_quipu_attestation_and_columnar_chain() -> None:
    payload = {"stage": "wave2", "items": [1, 2, 3]}
    att = attest_payload("wave2-core", payload, metadata={"version": "2.0.0"})
    assert att.attestation_id.startswith("quipu-")
    assert verify_attestation(att, payload) is True
    assert verify_attestation(att, {"stage": "wave2", "items": [1, 2, 4]}) is False

    r0 = format_quipu_record({"step": 1, "status": "ok"})
    r1 = format_quipu_record({"step": 2, "status": "ok"}, prev_hash=r0["record_hash"])
    valid, errors = verify_quipu_chain([r0, r1])
    assert valid is True
    assert errors == []

    # Tamper with column value -> verification must fail.
    tampered = dict(r1, columns={"step": 2, "status": "forged"})
    valid_bad, errors_bad = verify_quipu_chain([r0, tampered])
    assert valid_bad is False
    assert errors_bad


def test_qloom_kahn_dag_and_bernstein_disjointness() -> None:
    order = topological_sort(
        ["verify", "docs", "sdk", "config"],
        [("config", "sdk"), ("sdk", "verify"), ("docs", "verify")],
    )
    assert order == ["config", "docs", "sdk", "verify"]

    with pytest.raises(ValueError, match="Cycle"):
        topological_sort(["a", "b"], [("a", "b"), ("b", "a")])

    clean_tasks = [
        WeaveTask("t1", write_set=frozenset({"src/a.py"})),
        WeaveTask("t2", write_set=frozenset({"src/b.py"}), read_set=frozenset({"README.md"})),
        WeaveTask("t3", depends_on=("t1", "t2"), read_set=frozenset({"src/a.py", "src/b.py"})),
    ]
    plan_ok = verify_weave(clean_tasks)
    assert plan_ok.valid is True
    assert plan_ok.waves == (("t1", "t2"), ("t3",))
    assert plan_ok.conflicts == ()

    # Overlapping parent directory vs child file in the same wave -> conflict!
    conflicts = check_bernstein_disjoint(
        [
            WeaveTask("w1", write_set=frozenset({"src/tqr"})),
            WeaveTask("w2", write_set=frozenset({"src/tqr/config.py"})),
        ]
    )
    assert len(conflicts) == 1
    assert conflicts[0].conflict_type == "write_write"


def test_toon_encoder_and_decoder_roundtrip() -> None:
    sample = [
        {"id": "a", "release": "2.2.0", "score": 95, "verified": True},
        {"id": "b", "release": "2.2.0", "score": 88, "verified": False},
    ]
    encoded = encode_toon(sample)
    assert "2.2.0" in encoded
    decoded = decode_toon(encoded)
    assert len(decoded) == 2
    assert decoded[0]["id"] == "a"
    assert decoded[0]["score"] == 95
    assert decoded[0]["verified"] is True
    assert decoded[1]["verified"] is False


# ---------------------------------------------------------------------------
# Dual-Kernel (Rust bridge + Pure-Python fallback)
# ---------------------------------------------------------------------------


def test_dual_kernel_fallback_and_rust_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = get_kernel(prefer_rust=False)
    assert isinstance(kernel, FallbackPythonKernel)
    assert isinstance(kernel, KernelBackend)
    assert kernel.backend_name == "python"

    # Byte scanner
    hits = kernel.scan_bytes(b"line1 alpha\nline2 beta alpha\nline3", [b"alpha", b"beta"])
    assert hits == [(0, 6, 1), (1, 18, 2), (0, 23, 2)]

    # Merkle parity with NIST empty SHA-256
    assert (
        compute_merkle_root([])
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert kernel.sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )

    # RRF scoring
    fused = kernel.rrf_score([["doc_a", "doc_b", "doc_a"], ["doc_b", "doc_c"]], k=60)
    assert fused[0][0] == "doc_b"
    assert fused[1][0] == "doc_a"
    assert fused[2][0] == "doc_c"

    # Simulate an available compiled Rust extension and verify transparent selection.
    py_kernel = FallbackPythonKernel()
    fake_rust = types.SimpleNamespace(
        scan_bytes=py_kernel.scan_bytes,
        sha256_hex=py_kernel.sha256_hex,
        merkle_root=py_kernel.merkle_root,
        kahn_toposort=py_kernel.kahn_toposort,
        rrf_score=lambda rankings, k: py_kernel.rrf_score(rankings, k=k),
        fast_search_bytes=lambda d, n, ci, mh: py_kernel.fast_search_bytes(
            d, n, case_insensitive=ci, max_hits=mh
        ),
        palace_ppr=lambda n, e, s, d, mi, t: py_kernel.palace_ppr(
            n, e, s, damping=d, max_iter=mi, tol=t
        ),
        pulse_rollup=lambda lats, ef, w: py_kernel.pulse_rollup(lats, ef, window_secs=w),
        palace_subset=lambda items, mi, mc: py_kernel.palace_subset(
            items, max_items=mi, max_cost=mc
        ),
        palace_fsrs=lambda s, d, r, ed, dr: py_kernel.palace_fsrs(
            s, d, r, elapsed_days=ed, desired_retention=dr
        ),
        redact_pii=py_kernel.redact_pii,
        symbol_extract=py_kernel.symbol_extract,
    )
    monkeypatch.setitem(sys.modules, "tqr_core_rs", fake_rust)
    monkeypatch.delenv("TQR_FORCE_PY_KERNEL", raising=False)
    selected = get_kernel(prefer_rust=True)
    assert isinstance(selected, RustKernelAdapter)
    assert selected.backend_name == "rust"
    assert selected.merkle_root(["alpha", "beta"]) == py_kernel.merkle_root(["alpha", "beta"])
    assert selected.kahn_toposort(["b", "a"], [("a", "b")]) == ["a", "b"]
    assert selected.rrf_score([["x", "y"]], k=60) == py_kernel.rrf_score([["x", "y"]], k=60)


def test_real_rust_stdio_parity_and_linear_scan_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    from tqr.kernel import (
        find_rust_binary_path,
        find_rust_library_path,
        get_kernel_backend_name,
        is_rust_available,
    )

    monkeypatch.delenv("TQR_FORCE_PY_KERNEL", raising=False)
    monkeypatch.delitem(sys.modules, "tqr_core_rs", raising=False)

    py_kernel = FallbackPythonKernel()
    assert get_kernel_backend_name(py_kernel) == "python"

    # Linear scan_bytes benchmark on Python fallback (20x input must stay well under quadratic).
    small_blob = (b"line_payload_marker_abc\n") * 100
    large_blob = (b"line_payload_marker_abc\n") * 2000
    # Warmup + min-of-3 trials eliminates single-shot scheduling spikes while keeping the exact < 60x bound.
    small_hits = py_kernel.scan_bytes(small_blob, [b"marker"])
    large_hits = py_kernel.scan_bytes(large_blob, [b"marker"])
    small_times: list[float] = []
    large_times: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        small_hits = py_kernel.scan_bytes(small_blob, [b"marker"])
        small_times.append(time.perf_counter() - t0)
        t1 = time.perf_counter()
        large_hits = py_kernel.scan_bytes(large_blob, [b"marker"])
        large_times.append(time.perf_counter() - t1)
    t_small = max(min(small_times), 1e-6)
    t_large = min(large_times)
    assert len(small_hits) == 100
    assert len(large_hits) == 2000
    assert large_hits[0] == (0, 13, 1)
    assert large_hits[-1][2] == 2000
    assert (t_large / t_small) < 60.0

    # Real non-mocked compiled Rust `--serve-stdio` parity verification when binary is present.
    bin_path = find_rust_binary_path()
    assert find_rust_library_path() == bin_path
    if bin_path is None:
        pytest.skip("Compiled tqr-core-rs binary not yet built in target/ or cache")

    assert is_rust_available() is True
    rs_kernel = get_kernel(prefer_rust=True)
    assert isinstance(rs_kernel, RustKernelAdapter)
    assert rs_kernel.backend_name == "rust"
    assert get_kernel_backend_name(rs_kernel) == "rust"

    for sample in (b"", b"abc", b"a\x00b\n\x00c", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"):
        assert rs_kernel.sha256_hex(sample) == py_kernel.sha256_hex(sample)

    for leaves in ([], ["alpha"], ["alpha", "beta"], ["alpha", "beta", "gamma"], ["A" * 64, "beta"]):
        assert rs_kernel.merkle_root(leaves) == py_kernel.merkle_root(leaves)

    binary_haystack = b"line1 alpha\nline2 \x00beta alpha\naaa\n"
    patterns = [b"alpha", b"\x00beta", b"aa", b"\n", b""]
    assert rs_kernel.scan_bytes(binary_haystack, patterns) == py_kernel.scan_bytes(
        binary_haystack, patterns
    )
    assert rs_kernel.scan_bytes(large_blob, [b"marker"]) == large_hits

    nodes = ["deploy", "build", "lint", "test"]
    edges = [("lint", "build"), ("build", "test"), ("test", "deploy")]
    assert rs_kernel.kahn_toposort(nodes, edges) == py_kernel.kahn_toposort(nodes, edges)
    with pytest.raises(ValueError, match="Cycle"):
        rs_kernel.kahn_toposort(["a", "b"], [("a", "b"), ("b", "a")])
    with pytest.raises(ValueError, match="Unknown"):
        rs_kernel.kahn_toposort(["a"], [("a", "missing")])

    rankings = [["doc_a", "doc_b", "doc_a"], ["doc_b", "doc_c"]]
    rs_rrf = rs_kernel.rrf_score(rankings, k=60)
    py_rrf = py_kernel.rrf_score(rankings, k=60)
    assert [doc for doc, _ in rs_rrf] == [doc for doc, _ in py_rrf]
    for (_, s_rs), (_, s_py) in zip(rs_rrf, py_rrf, strict=True):
        assert abs(s_rs - s_py) < 1e-12
    with pytest.raises(ValueError, match="positive"):
        rs_kernel.rrf_score(rankings, k=0)


def test_pack_registry_lock_verification_profile_filtering_and_relative_imports(
    tmp_path: Path,
) -> None:
    import hashlib

    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="tqr")
    cfg_default = load_config(config_dir=cfg_dir)

    bat_root, pub_root, priv_root = cfg_default.packs_search_paths
    for root in (bat_root, pub_root, priv_root):
        root.mkdir(parents=True, exist_ok=True)

    # 1. Enabled battery & disabled battery
    for bat_name in ("battery-sdd", "battery-enterprise-hub"):
        bdir = bat_root / bat_name
        bdir.mkdir()
        (bdir / "pack.toml").write_text(
            f'pack_protocol = "harness-pack/v1"\nname = "{bat_name}"\nversion = "1.0.0"\ntier = "battery"\n',
            encoding="utf-8",
        )

    # 2. Multi-file public pack using relative imports (from .helper import VALUE)
    multi_dir = pub_root / "multi-pkg"
    pkg_dir = multi_dir / "src" / "demo_multi_pkg"
    pkg_dir.mkdir(parents=True)
    (multi_dir / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1"\n'
        'name = "multi-pkg"\n'
        'version = "1.0.0"\n'
        'tier = "public"\n'
        'entry_module = "demo_multi_pkg.plugin:MultiPlugin"\n',
        encoding="utf-8",
    )
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "helper.py").write_text('HELPER_TAG = "relative-ok"\n', encoding="utf-8")
    (pkg_dir / "plugin.py").write_text(
        "from tqr.sdk import hookimpl\n"
        "from .helper import HELPER_TAG\n"
        "class MultiPlugin:\n"
        "    @hookimpl\n"
        "    def register_workflows(self):\n"
        "        return [{'id': HELPER_TAG}]\n",
        encoding="utf-8",
    )

    # 3. Private pack (must load in default, skipped in minimal)
    priv_dir = priv_root / "priv-demo"
    priv_dir.mkdir()
    (priv_dir / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1"\n'
        'name = "priv-demo"\n'
        'version = "1.0.0"\n'
        'tier = "private"\n'
        "private_quarantined = true\n"
        "allow_public_release = false\n",
        encoding="utf-8",
    )

    # 4. Failing plugin (must be evicted from _packs and recorded in load_errors)
    broken_dir = pub_root / "broken-pack"
    broken_dir.mkdir()
    (broken_dir / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1"\n'
        'name = "broken-pack"\n'
        'version = "1.0.0"\n'
        'tier = "public"\n'
        'entry_module = "broken_mod:BrokenPlugin"\n',
        encoding="utf-8",
    )
    (broken_dir / "broken_mod.py").write_text('raise RuntimeError("boom-plugin")\n', encoding="utf-8")

    # Write packs.lock pinning multi-pkg with valid SHA-256
    valid_sha = hashlib.sha256((multi_dir / "pack.toml").read_bytes()).hexdigest()
    (cfg_dir / "packs.lock").write_text(
        "lock_version = 1\n\n"
        "[[packs]]\n"
        'name = "multi-pkg"\n'
        f'manifest_sha256 = "{valid_sha}"\n',
        encoding="utf-8",
    )

    reg_default = PackRegistry.discover(cfg_default)
    default_names = [p.name for p in reg_default.list_packs()]
    assert "battery-sdd" in default_names
    assert "battery-enterprise-hub" not in default_names
    assert "multi-pkg" in default_names
    assert "priv-demo" in default_names
    assert "broken-pack" not in default_names
    assert any("broken-pack" in err for err in reg_default.load_errors)
    assert PackBridgeHub(reg_default).workflows() == [{"id": "relative-ok"}]

    # include_disabled=True includes disabled batteries too
    reg_all = PackRegistry.discover(cfg_default, include_disabled=True)
    assert "battery-enterprise-hub" in [p.name for p in reg_all.list_packs()]

    # Minimal profile skips disabled batteries AND skips tier=="private" packs
    cfg_min = load_config(config_dir=cfg_dir, profile="minimal")
    reg_min = PackRegistry.discover(cfg_min)
    min_names = [p.name for p in reg_min.list_packs()]
    assert "battery-sdd" in min_names
    assert "battery-enterprise-hub" not in min_names
    assert "priv-demo" not in min_names
    assert "multi-pkg" in min_names

    # Tampering multi-pkg pack.toml triggers packs.lock SHA-256 refusal
    (multi_dir / "pack.toml").write_text(
        (multi_dir / "pack.toml").read_text(encoding="utf-8") + 'description = "tampered"\n',
        encoding="utf-8",
    )
    reg_tampered = PackRegistry.discover(cfg_min, verify_lock=True)
    assert "multi-pkg" not in [p.name for p in reg_tampered.list_packs()]
    assert any("SHA-256 mismatch" in err for err in reg_tampered.load_errors)

    reg_unverified = PackRegistry.discover(cfg_min, verify_lock=False)
    assert "multi-pkg" in [p.name for p in reg_unverified.list_packs()]


def test_ofs_v1_validator_and_stdlib_yaml_parser() -> None:
    from tqr.protocols import parse_yaml_subset, validate_ofs_document

    repo_root = Path(__file__).resolve().parent.parent
    factory_yaml = repo_root / "factory.yaml"
    assert factory_yaml.is_file()

    # Pure-stdlib YAML subset parser handles real factory.yaml including folded descriptions & lists
    parsed_stdlib = parse_yaml_subset(factory_yaml.read_text(encoding="utf-8"))
    assert parsed_stdlib["apiVersion"] == "ofs/v1"
    assert parsed_stdlib["kind"] == "SoftwareFactory"
    assert parsed_stdlib["metadata"]["name"] == "tqr-core"
    assert parsed_stdlib["metadata"]["private_quarantined"] is False
    assert parsed_stdlib["metadata"]["allow_public_release"] is True
    assert len(parsed_stdlib["workers"]) >= 3
    assert len(parsed_stdlib["stages"]) >= 5
    assert len(parsed_stdlib["scorers"]) >= 5

    res_file = validate_ofs_document(factory_yaml)
    assert res_file["valid"] is True
    assert res_file["schema_format"] == "ofs/v1"
    assert res_file["private_quarantined"] is False
    assert res_file["allow_public_release"] is True

    res_stdlib = validate_ofs_document(parsed_stdlib)
    assert res_stdlib["valid"] is True

    # Conflicting private quarantine + allow_public_release MUST fail
    conflict_doc = {
        "apiVersion": "ofs/v1",
        "kind": "SoftwareFactory",
        "metadata": {
            "name": "bad-private",
            "private_quarantined": True,
            "allow_public_release": True,
        },
        "workers": [{"id": "w1"}],
        "stages": [{"id": "s1"}],
        "scorers": [{"id": "det-1", "type": "deterministic"}],
    }
    res_bad = validate_ofs_document(conflict_doc)
    assert res_bad["valid"] is False
    assert res_bad["private_quarantined"] is True
    assert any("Conflict" in err for err in res_bad["errors"])


def test_private_quarantined_battery_lifecycle_and_profile_suppression(tmp_path: Path) -> None:
    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="tqr")
    loopback = str(ipaddress.IPv4Address(0x7F000001))

    # Enable battery-internal-ops in default, minimal, and work-clean profiles.
    (cfg_dir / "conf.d" / "10-custom.toml").write_text(
        "\n".join(
            [
                "[batteries]",
                'enabled = ["battery-sdd", "battery-internal-ops"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    for prof_name, port in (("minimal", 8015), ("work-clean", 8016)):
        (cfg_dir / "profiles" / f"{prof_name}.toml").write_text(
            "\n".join(
                [
                    'schema_version = "1.0"',
                    "",
                    "[profile]",
                    f'name = "{prof_name}"',
                    'mode = "modular"',
                    "preserve_legacy_ai = true",
                    "",
                    "[batteries]",
                    f'preset = "{prof_name}"',
                    'enabled = ["battery-sdd", "battery-internal-ops"]',
                    "",
                    "[server]",
                    f'bind_host = "{loopback}"',
                    f"port = {port}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

    cfg_default = load_config(config_dir=cfg_dir)
    bat_root, _pub_root, priv_root = cfg_default.packs_search_paths
    bat_root.mkdir(parents=True, exist_ok=True)
    priv_root.mkdir(parents=True, exist_ok=True)

    (bat_root / "battery-sdd").mkdir()
    (bat_root / "battery-sdd" / "pack.toml").write_text(
        'pack_protocol = "harness-pack/v1"\nname = "battery-sdd"\nversion = "1.0.0"\ntier = "battery"\n',
        encoding="utf-8",
    )

    priv_bat_dir = priv_root / "battery-internal-ops"
    priv_bat_dir.mkdir()
    priv_bat_manifest = priv_bat_dir / "pack.toml"

    # Setting private_quarantined = true with allow_public_release = true MUST fail for tier="battery".
    priv_bat_manifest.write_text(
        "\n".join(
            [
                'pack_protocol = "harness-pack/v1.1"',
                'name = "battery-internal-ops"',
                'version = "1.0.0"',
                'tier = "battery"',
                "private_quarantined = true",
                "allow_public_release = true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="allow_public_release"):
        load_pack_manifest(priv_bat_manifest)

    # Valid quarantined private battery loads cleanly when enabled under default.
    priv_bat_manifest.write_text(
        "\n".join(
            [
                'pack_protocol = "harness-pack/v1.1"',
                'name = "battery-internal-ops"',
                'version = "1.0.0"',
                'tier = "battery"',
                "private_quarantined = true",
                "allow_public_release = false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    loaded_info = load_pack_manifest(priv_bat_manifest)
    assert loaded_info.tier == "battery"
    assert loaded_info.private_quarantined is True
    assert loaded_info.allow_public_release is False

    reg_default = PackRegistry.discover(cfg_default)
    assert reg_default.load_errors == []
    assert "battery-internal-ops" in [p.name for p in reg_default.list_packs()]

    # Quarantined battery MUST be suppressed in both minimal and work-clean even if enabled.
    for prof_name in ("minimal", "work-clean"):
        cfg_prof = load_config(config_dir=cfg_dir, profile=prof_name)
        reg_prof = PackRegistry.discover(cfg_prof)
        assert reg_prof.load_errors == []
        prof_names = [p.name for p in reg_prof.list_packs()]
        assert "battery-sdd" in prof_names
        assert "battery-internal-ops" not in prof_names


def test_sibling_bridge_private_path_inference_and_sidecar_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from tqr.bridges.siblings import (
        _load_sibling_module,
        probe_sibling_bridges,
        register_sibling_bridge,
    )

    cfg_dir = _write_minimal_valid_config_dir(tmp_path, slug="tqr")
    cfg = load_config(config_dir=cfg_dir)

    priv_pack_dir = tmp_path / "packs" / "private" / "custom-domain"
    priv_pack_dir.mkdir(parents=True)
    (priv_pack_dir / "pack.toml").write_text(
        '\n'.join(
            [
                'pack_protocol = "harness-pack/v1.1"',
                'name = "custom-domain"',
                'version = "1.0.0"',
                'tier = "private"',
                'private_quarantined = true',
                'allow_public_release = false',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    reg = PackRegistry(cfg)
    priv_info = load_pack_manifest(priv_pack_dir / "pack.toml")
    reg._packs["custom-domain"] = priv_info

    spec_dict = register_sibling_bridge(
        "custom_bridge",
        "custom_mod",
        pack="custom-domain",
        registry=reg,
    )
    assert spec_dict["alias"] == "custom_bridge"
    assert reg._dynamic_bridges["custom_bridge"].tier == "private"

    sidecar_src = tmp_path / "sidecar_src"
    (sidecar_src / "custom_mod").mkdir(parents=True)
    (sidecar_src / "custom_mod" / "__init__.py").write_text(
        '__version__ = "9.9.9"\n', encoding="utf-8"
    )
    custom_meta_dir = cfg.plugins_dir / "custom-mod"
    custom_meta_dir.mkdir(parents=True, exist_ok=True)
    (custom_meta_dir / "plugin_metadata.json").write_text(
        json.dumps(
            {
                "plugin_id": "custom-mod",
                "version": "9.9.9",
                "import_root": str(sidecar_src),
            }
        ),
        encoding="utf-8",
    )
    probed_custom = probe_sibling_bridges(config=cfg, registry=reg)
    assert probed_custom["custom_bridge"]["installed"] is True
    assert probed_custom["custom_bridge"]["mode"] == "sibling"
    assert probed_custom["custom_bridge"]["version"] == "9.9.9"
    loaded_mode, loaded_mod = _load_sibling_module(
        "custom_bridge", config=cfg, registry=reg
    )
    assert loaded_mode == "sibling"
    assert getattr(loaded_mod, "__version__", None) == "9.9.9"

    (sidecar_src / "rostra").mkdir(parents=True)
    (sidecar_src / "rostra" / "__init__.py").write_text('__version__ = "9.9.9"\n', encoding="utf-8")
    meta_dir = cfg.plugins_dir / "rostra"
    meta_dir.mkdir(parents=True, exist_ok=True)
    (meta_dir / "plugin_metadata.json").write_text(
        json.dumps({"plugin_id": "rostra", "version": "9.9.9", "import_root": str(sidecar_src)}),
        encoding="utf-8",
    )
    monkeypatch.setattr("tqr.bridges.siblings._safe_find_spec", lambda _name: None)
    probed = probe_sibling_bridges(config=cfg)
    assert probed["rostra"]["installed"] is True
    assert probed["rostra"]["mode"] == "sibling"
    assert probed["rostra"]["version"] == "9.9.9"
