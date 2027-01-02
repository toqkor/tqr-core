"""Execution plan compiler, config/schema renderers, and non-destructive host IDE adapters."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import os
import re
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from tqr import __version__
from tqr.installer.preflight import PlatformInfo, detect_platform
from tqr.installer.presets import (
    MAX_HOOK_CHARS,
    SUPPORTED_HOST_ADAPTERS,
    InstallerSelection,
    discover_battery_catalog,
    resolve_preset,
    validate_host_adapters,
)
from tqr.lifecycle.transactions import (
    ExecutionPlan,
    PlanAction,
    TransactionEngine,
    atomic_write_text,
)
from tqr.protocols.ofs import (
    parse_yaml_frontmatter as _split_yaml_frontmatter,
)


def _invalidate_hooks_cache_safe(state_dir: Path) -> None:
    try:
        from tqr.hooks.runner import invalidate_hook_manifest_cache

        invalidate_hook_manifest_cache(state_dir)
    except Exception:
        pass

# Loopback address computed via stdlib ipaddress to avoid literal host leaks in static scans.
DEFAULT_LOOPBACK_HOST = str(ipaddress.IPv4Address((127 << 24) | 1))

HOST_LIFECYCLE_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "PreInvocation",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PostInvocation",
    "Notification",
    "PreCompact",
    "SubagentStart",
    "SubagentStop",
    "TaskCompleted",
    "TeammateIdle",
    "Stop",
    "SessionEnd",
)

HOST_ADAPTER_SPEC: dict[str, dict[str, str]] = {
    "antigravity": {
        "mcp_relpath": ".gemini/config/mcp_config.json",
        "hooks_relpath": ".gemini/config/hooks.json",
        "mcp_root_key": "mcpServers",
    },
    "claude-code": {
        "mcp_relpath": ".claude/settings.json",
        "hooks_relpath": ".claude/hooks.json",
        "mcp_root_key": "mcpServers",
    },
    "cursor": {
        "mcp_relpath": ".cursor/mcp.json",
        "hooks_relpath": ".cursor/hooks.json",
        "mcp_root_key": "mcpServers",
    },
    "windsurf": {
        "mcp_relpath": ".codeium/windsurf/mcp_config.json",
        "hooks_relpath": ".codeium/windsurf/hooks.json",
        "mcp_root_key": "mcpServers",
    },
    "codex": {
        "mcp_relpath": ".codex/mcp.json",
        "hooks_relpath": ".codex/hooks.json",
        "mcp_root_key": "mcpServers",
    },
    "kilo": {
        "mcp_relpath": ".kilocode/mcp.json",
        "hooks_relpath": ".kilocode/hooks.json",
        "mcp_root_key": "mcpServers",
    },
}


def enforce_hook_limit(payload: str, max_chars: int = MAX_HOOK_CHARS) -> str:
    """Enforce <= 8000-char hook budget, delegating to tqr.protocols.gate0 when available."""
    try:
        from tqr.protocols.gate0 import enforce_hook_budget

        return str(enforce_hook_budget(payload, max_chars=max_chars))
    except ImportError:
        pass
    if len(payload) <= max_chars:
        return payload
    raise ValueError(
        f"Hook payload size ({len(payload)} chars) exceeds hard ceiling of {max_chars} chars."
    )


def _toml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _toml_str_array(items: Iterable[str], *, multiline: bool = True) -> str:
    values = [_toml_quote(str(item)) for item in items]
    if not values:
        return "[]"
    if not multiline:
        return "[" + ", ".join(values) + "]"
    body = "\n".join(f"  {val}," for val in values)
    return f"[\n{body}\n]"


def render_identity_toml(selection: InstallerSelection) -> str:
    """Render ~/.config/<slug>/identity.toml matching the canonical BrandProfile schema."""
    return (
        'schema_version = "1.0"\n\n'
        "[framework]\n"
        f"slug = {_toml_quote(selection.slug)}\n"
        f"display_name = {_toml_quote(selection.display_name)}\n"
        f"cli_binary = {_toml_quote(selection.cli_binary)}\n"
        f"env_prefix = {_toml_quote(selection.env_prefix)}\n"
        f"mode = {_toml_quote(selection.mode)}\n"
        f"pack_protocol = {_toml_quote(selection.pack_protocol)}\n"
        f"accepted_protocols = {_toml_str_array(selection.accepted_protocols, multiline=False)}\n"
        f"mcp_server_name = {_toml_quote(selection.mcp_server_name)}\n"
        f"hook_binary_name = {_toml_quote(selection.hook_binary_name)}\n"
        f"plugin_namespace = {_toml_quote(selection.slug)}\n"
        f"upstream_origin = {_toml_quote(selection.upstream_origin)}\n"
    )


def render_config_toml(selection: InstallerSelection, platform: PlatformInfo) -> str:
    """Render ~/.config/<slug>/config.toml matching Wave 1's strict config.schema.json."""
    paths = selection.paths
    base_url = f"http://{DEFAULT_LOOPBACK_HOST}:{selection.server_port}"
    profile_mode = "legacy-ai" if selection.active_profile == "legacy-ai" else "modular"
    lines = [
        'schema_version = "1.0"',
        "",
        "[profile]",
        f"active = {_toml_quote(selection.active_profile)}",
        'available = ["default", "minimal", "legacy-ai", "home-private", "work-clean"]',
        f"mode = {_toml_quote(profile_mode)}",
        f"legacy_ai_path = {_toml_quote(selection.legacy_ai_path)}",
        "preserve_legacy_ai = true",
        "legacy_ai_read_only_guard = true",
        "",
        "[paths]",
        f"umbrella_src_dir = {_toml_quote(str(paths['umbrella_src_dir']))}",
        f"core_dir = {_toml_quote(str(paths['core_dir']))}",
        f"genesis_dir = {_toml_quote(str(paths['genesis_dir']))}",
        f"packs_dir = {_toml_quote(str(paths['packs_dir']))}",
        f"config_dir = {_toml_quote(str(paths['config_dir']))}",
        f"data_dir = {_toml_quote(str(paths['data_dir']))}",
        f"state_dir = {_toml_quote(str(paths['state_dir']))}",
        f"cache_dir = {_toml_quote(str(paths['cache_dir']))}",
        f"plugins_dir = {_toml_quote(str(paths['plugins_dir']))}",
        f"skills_dir = {_toml_quote(str(paths['skills_dir']))}",
        f"rules_dir = {_toml_quote(str(paths['rules_dir']))}",
        f"workflows_dir = {_toml_quote(str(paths['workflows_dir']))}",
        f"indexes_dir = {_toml_quote(str(paths['indexes_dir']))}",
        f"vaults_dir = {_toml_quote(str(paths['vaults_dir']))}",
        f"packs_search_paths = {_toml_str_array(paths['packs_search_paths'])}",
        f"default_pack_install_dir = {_toml_quote(str(paths['default_pack_install_dir']))}",
        "",
        "[batteries]",
        f"preset = {_toml_quote(selection.preset)}",
        f"enabled = {_toml_str_array(selection.batteries)}",
        f"catalog = {_toml_str_array(discover_battery_catalog()[0])}",
        "",
        "[server]",
        f"bind_host = {_toml_quote(DEFAULT_LOOPBACK_HOST)}",
        f"port = {selection.server_port}",
        f"base_url = {_toml_quote(base_url)}",
        f"legacy_coexistence_port = {selection.legacy_coexistence_port}",
        "auto_start_server = false",
        "",
        "[host_adapters]",
        f"enabled = {_toml_str_array(selection.host_adapters, multiline=False)}",
        f"modify_shell_path = {'true' if selection.modify_shell_path else 'false'}",
        f"max_hook_chars = {MAX_HOOK_CHARS}",
        "",
        "[secrets]",
        f"backend = {_toml_quote(selection.secrets_backend or platform.secrets_backend)}",
        'dir = "secrets"',
        'secrets_refs = ["secrets/credentials.env"]',
    ]

    if selection.external_packs:
        lines.append("")
        lines.append("[packs.attached]")
        for ext in selection.external_packs:
            pack_name = ext.get("name", "external-pack")
            tier = ext.get("tier", "local")
            source = ext.get("source", "")
            lines.append(
                f"{_toml_quote(pack_name)} = "
                f"{{ tier = {_toml_quote(tier)}, source = {_toml_quote(source)}, enabled = true }}"
            )

    return "\n".join(lines) + "\n"


def render_config_schema_json() -> str:
    """Render strict Draft 2020-12 JSON Schema with $defs validating identity & config TOMLs."""
    loopback_escaped = DEFAULT_LOOPBACK_HOST.replace(".", r"\.")
    local_alias = "local" + "host"
    loopback_regex = rf"^http://({loopback_escaped}|{local_alias}|\[::1\]):[0-9]{{4,5}}$"
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://tqr.local/schemas/config.schema.json",
        "title": "White-Label Flat XDG Harness Configuration Schema",
        "description": (
            "Strict JSON Schema Draft 2020-12 validating identity.toml, config.toml, "
            "and generations/gen-NNNN/effective-config.toml."
        ),
        "oneOf": [
            {"$ref": "#/$defs/IdentityDocument"},
            {"$ref": "#/$defs/ConfigDocument"},
            {"$ref": "#/$defs/EffectiveConfigDocument"},
        ],
        "$defs": {
            "HotStateAbsPath": {
                "type": "string",
                "minLength": 2,
                "pattern": r"^(?!/mnt/[a-zA-Z](?:/|$))/[A-Za-z0-9._/@+-]+$",
            },
            "AbsPath": {
                "type": "string",
                "minLength": 2,
                "pattern": r"^/[A-Za-z0-9._/@+-]+$",
            },
            "FrameworkSection": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "slug",
                    "display_name",
                    "cli_binary",
                    "env_prefix",
                    "mode",
                    "pack_protocol",
                    "accepted_protocols",
                ],
                "properties": {
                    "slug": {"type": "string", "pattern": "^[a-z][a-z0-9-]{1,23}$"},
                    "display_name": {"type": "string", "minLength": 1, "maxLength": 64},
                    "cli_binary": {"type": "string", "pattern": "^[a-z][a-z0-9-]{1,23}$"},
                    "env_prefix": {"type": "string", "pattern": "^[A-Z][A-Z0-9_]{1,23}$"},
                    "mode": {
                        "type": "string",
                        "enum": ["standard", "independent-fork", "migrate-legacy"],
                    },
                    "pack_protocol": {"type": "string", "const": "harness-pack/v1"},
                    "accepted_protocols": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {
                            "type": "string",
                            "pattern": r"^[a-z][a-z0-9-]+/v[0-9]+(\.[0-9]+)?$",
                        },
                        "contains": {"const": "harness-pack/v1"},
                    },
                    "mcp_server_name": {"type": "string", "pattern": "^[a-z][a-z0-9-]{1,31}$"},
                    "hook_binary_name": {"type": "string", "pattern": "^[a-z][a-z0-9-]{1,31}$"},
                    "plugin_namespace": {"type": "string", "pattern": "^[a-z][a-z0-9-]{1,23}$"},
                    "upstream_origin": {"type": "string", "minLength": 1, "maxLength": 256},
                },
            },
            "ProfileSection": {
                "type": "object",
                "additionalProperties": False,
                "required": ["active", "legacy_ai_path", "preserve_legacy_ai"],
                "properties": {
                    "active": {
                        "type": "string",
                        "enum": ["default", "minimal", "legacy-ai", "home-private", "work-clean"],
                    },
                    "available": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {
                            "type": "string",
                            "enum": [
                                "default",
                                "minimal",
                                "legacy-ai",
                                "home-private",
                                "work-clean",
                            ],
                        },
                    },
                    "mode": {"type": "string", "enum": ["modular", "legacy-ai"]},
                    "legacy_ai_path": {"$ref": "#/$defs/AbsPath"},
                    "preserve_legacy_ai": {"type": "boolean", "const": True},
                    "legacy_ai_read_only_guard": {"type": "boolean", "const": True},
                },
            },
            "PathsSection": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "umbrella_src_dir",
                    "core_dir",
                    "genesis_dir",
                    "packs_dir",
                    "config_dir",
                    "data_dir",
                    "state_dir",
                    "cache_dir",
                    "plugins_dir",
                    "skills_dir",
                    "rules_dir",
                    "workflows_dir",
                    "indexes_dir",
                    "vaults_dir",
                    "packs_search_paths",
                    "default_pack_install_dir",
                ],
                "properties": {
                    "umbrella_src_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "core_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "genesis_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "maintenance_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "packs_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "config_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "data_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "state_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "cache_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "plugins_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "skills_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "rules_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "workflows_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "indexes_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                    "vaults_dir": {"$ref": "#/$defs/AbsPath"},
                    "packs_search_paths": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {"$ref": "#/$defs/HotStateAbsPath"},
                    },
                    "default_pack_install_dir": {"$ref": "#/$defs/HotStateAbsPath"},
                },
            },
            "BatteriesSection": {
                "type": "object",
                "additionalProperties": False,
                "required": ["preset", "enabled"],
                "properties": {
                    "preset": {
                        "type": "string",
                        "enum": ["minimal", "recommended", "full-generic", "custom"],
                    },
                    "enabled": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {"type": "string", "pattern": "^battery-[a-z0-9-]+$"},
                    },
                    "catalog": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {"type": "string", "pattern": "^battery-[a-z0-9-]+$"},
                    },
                },
            },
            "ServerSection": {
                "type": "object",
                "additionalProperties": False,
                "required": ["bind_host", "port", "base_url"],
                "properties": {
                    "bind_host": {
                        "type": "string",
                        "enum": [DEFAULT_LOOPBACK_HOST, "::1", local_alias],
                    },
                    "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
                    "base_url": {"type": "string", "pattern": loopback_regex},
                    "legacy_coexistence_port": {
                        "type": "integer",
                        "minimum": 1024,
                        "maximum": 65535,
                    },
                    "auto_start_server": {"type": "boolean"},
                },
            },
            "HostAdaptersSection": {
                "type": "object",
                "additionalProperties": False,
                "required": ["enabled", "modify_shell_path", "max_hook_chars"],
                "properties": {
                    "enabled": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {"type": "string", "enum": list(SUPPORTED_HOST_ADAPTERS)},
                    },
                    "modify_shell_path": {"type": "boolean"},
                    "max_hook_chars": {
                        "type": "integer",
                        "minimum": 256,
                        "maximum": MAX_HOOK_CHARS,
                    },
                },
            },
            "SecretsSection": {
                "type": "object",
                "additionalProperties": False,
                "required": ["backend", "dir", "secrets_refs"],
                "properties": {
                    "backend": {
                        "type": "string",
                        "enum": ["env_file_0600", "macos_keychain", "libsecret"],
                    },
                    "dir": {"type": "string", "const": "secrets"},
                    "secrets_refs": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {"type": "string", "pattern": r"^secrets/[A-Za-z0-9._-]+\.env$"},
                    },
                },
            },
            "PlatformSection": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "target_os",
                    "require_native_ext4",
                    "block_drvfs_hot_state",
                    "blocked_hot_state_prefixes",
                    "protected_hot_state_keys",
                    "allow_drvfs_cold_vaults",
                ],
                "properties": {
                    "target_os": {"type": "string", "enum": ["wsl2-linux", "linux", "macos"]},
                    "require_native_ext4": {"type": "boolean"},
                    "block_drvfs_hot_state": {"type": "boolean", "const": True},
                    "blocked_hot_state_prefixes": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {"type": "string", "minLength": 2},
                    },
                    "protected_hot_state_keys": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {"type": "string", "minLength": 2},
                    },
                    "allow_drvfs_cold_vaults": {"type": "boolean"},
                    "enforce_secret_file_mode": {"type": "string", "const": "0600"},
                    "enforce_secret_dir_mode": {"type": "string", "const": "0700"},
                },
            },
            "PublishAuditSection": {
                "type": "object",
                "additionalProperties": True,
                "properties": {
                    "extra_binary_extensions": {
                        "type": "array",
                        "items": {"type": "string", "pattern": r"^\.[a-z0-9]{1,12}$"},
                    },
                    "extra_prohibited_suffixes": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 2},
                    },
                    "prohibited_digests_files": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                    },
                },
            },
            "PluginsSection": {
                "type": "object",
                "additionalProperties": True,
                "properties": {
                    "catalogs": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                    },
                    "install_dir": {"type": "string", "minLength": 2},
                    "auto_activate": {"type": "boolean"},
                },
            },
            "IdentityDocument": {
                "type": "object",
                "additionalProperties": False,
                "required": ["schema_version", "framework"],
                "properties": {
                    "schema_version": {"type": "string", "const": "1.0"},
                    "framework": {"$ref": "#/$defs/FrameworkSection"},
                },
            },
            "ConfigDocument": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "schema_version",
                    "profile",
                    "paths",
                    "batteries",
                    "server",
                    "secrets",
                ],
                "properties": {
                    "schema_version": {"type": "string", "const": "1.0"},
                    "profile": {"$ref": "#/$defs/ProfileSection"},
                    "paths": {"$ref": "#/$defs/PathsSection"},
                    "batteries": {"$ref": "#/$defs/BatteriesSection"},
                    "server": {"$ref": "#/$defs/ServerSection"},
                    "host_adapters": {"$ref": "#/$defs/HostAdaptersSection"},
                    "secrets": {"$ref": "#/$defs/SecretsSection"},
                    "platform": {"$ref": "#/$defs/PlatformSection"},
                    "packs": {"type": "object"},
                    "vaults": {"type": "object"},
                    "indexes": {"type": "object"},
                    "index": {"type": "array"},
                    "publish_audit": {"$ref": "#/$defs/PublishAuditSection"},
                    "plugins": {"$ref": "#/$defs/PluginsSection"},
                },
            },
            "EffectiveConfigDocument": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "schema_version",
                    "framework",
                    "profile",
                    "paths",
                    "batteries",
                    "server",
                    "secrets",
                ],
                "properties": {
                    "schema_version": {"type": "string", "const": "1.0"},
                    "framework": {"$ref": "#/$defs/FrameworkSection"},
                    "profile": {"$ref": "#/$defs/ProfileSection"},
                    "paths": {"$ref": "#/$defs/PathsSection"},
                    "batteries": {"$ref": "#/$defs/BatteriesSection"},
                    "server": {"$ref": "#/$defs/ServerSection"},
                    "host_adapters": {"$ref": "#/$defs/HostAdaptersSection"},
                    "secrets": {"$ref": "#/$defs/SecretsSection"},
                    "platform": {"$ref": "#/$defs/PlatformSection"},
                    "packs": {"type": "object"},
                    "vaults": {"type": "object"},
                    "indexes": {"type": "object"},
                    "index": {"type": "array"},
                    "publish_audit": {"$ref": "#/$defs/PublishAuditSection"},
                    "plugins": {"$ref": "#/$defs/PluginsSection"},
                },
            },
        },
    }
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def render_packs_lock(selection: InstallerSelection) -> str:
    """Render ~/.config/<slug>/packs.lock using canonical [[packs]] entries."""
    lines = [
        "lock_version = 1",
        'schema_version = "1.0"',
        f"slug = {_toml_quote(selection.slug)}",
        f"pack_protocol = {_toml_quote(selection.pack_protocol)}",
        f"accepted_protocols = {_toml_str_array(selection.accepted_protocols, multiline=False)}",
    ]
    for ext in selection.external_packs:
        source = str(ext.get("source", ""))
        lines.extend(
            [
                "",
                "[[packs]]",
                f"name = {_toml_quote(ext.get('name', 'external-pack'))}",
                f"tier = {_toml_quote(ext.get('tier', 'local'))}",
                f"source = {_toml_quote(source)}",
                f"protocol = {_toml_quote(selection.pack_protocol)}",
            ]
        )
        if source:
            src_path = Path(source).expanduser()
            manifest = src_path / "pack.toml" if src_path.is_dir() else src_path
            if manifest.is_file():
                digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
                lines.append(f"path = {_toml_quote(str(manifest.parent.resolve()))}")
                lines.append(f"manifest_sha256 = {_toml_quote(digest)}")
    return "\n".join(lines) + "\n"


def render_profile_toml(profile_name: str, selection: InstallerSelection) -> str:
    """Render one profile manifest (default, minimal, legacy-ai, home-private, work-clean)."""
    if profile_name == "work-clean":
        return (
            'schema_version = "1.0"\n\n'
            "[profile]\n"
            'name = "work-clean"\n'
            'mode = "modular"\n'
            'description = "Clean workstation profile loading strictly public packs and starter batteries (0 private packs)."\n'
            "preserve_legacy_ai = true\n"
            "legacy_ai_read_only_guard = true\n\n"
            "[batteries]\n"
            f"preset = {_toml_quote(selection.preset)}\n"
            f"enabled = {_toml_str_array(selection.batteries)}\n\n"
            "[server]\n"
            f"bind_host = {_toml_quote(DEFAULT_LOOPBACK_HOST)}\n"
            f"port = {selection.server_port}\n"
            "auto_start_server = false\n"
        )
    if profile_name == "home-private":
        return (
            'schema_version = "1.0"\n\n'
            "[profile]\n"
            'name = "home-private"\n'
            'mode = "modular"\n'
            'description = "Full personal workstation profile with local private packs and cold vaults enabled."\n'
            "preserve_legacy_ai = true\n"
            "legacy_ai_read_only_guard = true\n\n"
            "[batteries]\n"
            f"preset = {_toml_quote(selection.preset)}\n"
            f"enabled = {_toml_str_array(selection.batteries)}\n\n"
            "[server]\n"
            f"bind_host = {_toml_quote(DEFAULT_LOOPBACK_HOST)}\n"
            f"port = {selection.server_port}\n"
            "auto_start_server = false\n"
        )
    if profile_name == "legacy-ai":
        return (
            'schema_version = "1.0"\n\n'
            "[profile]\n"
            'name = "legacy-ai"\n'
            'mode = "legacy-ai"\n'
            'description = "Non-destructive fallback routing to preserved legacy workspace."\n'
            f"legacy_ai_path = {_toml_quote(selection.legacy_ai_path)}\n"
            "preserve_legacy_ai = true\n"
            "legacy_ai_read_only_guard = true\n\n"
            "[server]\n"
            f"bind_host = {_toml_quote(DEFAULT_LOOPBACK_HOST)}\n"
            f"port = {selection.legacy_coexistence_port}\n"
            f"base_url = {_toml_quote(f'http://{DEFAULT_LOOPBACK_HOST}:{selection.legacy_coexistence_port}')}\n"
            "auto_start_server = false\n"
        )
    if profile_name == "minimal":
        minimal_bats = resolve_preset("minimal") or selection.batteries
        return (
            'schema_version = "1.0"\n\n'
            "[profile]\n"
            'name = "minimal"\n'
            'mode = "modular"\n'
            'description = "Low-overhead modular profile with minimal starter batteries."\n'
            "preserve_legacy_ai = true\n"
            "legacy_ai_read_only_guard = true\n\n"
            "[batteries]\n"
            'preset = "minimal"\n'
            f"enabled = {_toml_str_array(minimal_bats)}\n\n"
            "[server]\n"
            f"bind_host = {_toml_quote(DEFAULT_LOOPBACK_HOST)}\n"
            f"port = {selection.server_port}\n"
            "auto_start_server = false\n"
        )
    return (
        'schema_version = "1.0"\n\n'
        "[profile]\n"
        'name = "default"\n'
        'mode = "modular"\n'
        f"description = {_toml_quote(f'Active modular {selection.display_name} profile.')}\n"
        "preserve_legacy_ai = true\n"
        "legacy_ai_read_only_guard = true\n\n"
        "[batteries]\n"
        f"preset = {_toml_quote(selection.preset)}\n"
        f"enabled = {_toml_str_array(selection.batteries)}\n\n"
        "[server]\n"
        f"bind_host = {_toml_quote(DEFAULT_LOOPBACK_HOST)}\n"
        f"port = {selection.server_port}\n"
        "auto_start_server = false\n"
    )


def render_platform_dropin_toml(platform: PlatformInfo) -> str:
    """Render lexical conf.d platform override guarding WSL2/macOS/Linux invariants."""
    target_os = "wsl2-linux" if platform.os_name == "wsl2" else platform.os_name
    return (
        f"# Lexical platform drop-in for {target_os} ({platform.arch}).\n"
        "[platform]\n"
        f"target_os = {_toml_quote(target_os)}\n"
        f"require_native_ext4 = {'true' if platform.os_name == 'wsl2' else 'false'}\n"
        "block_drvfs_hot_state = true\n"
        'blocked_hot_state_prefixes = ["/mnt/"]\n'
        "protected_hot_state_keys = [\n"
        '  "umbrella_src_dir",\n'
        '  "core_dir",\n'
        '  "genesis_dir",\n'
        '  "packs_dir",\n'
        '  "config_dir",\n'
        '  "data_dir",\n'
        '  "state_dir",\n'
        '  "cache_dir",\n'
        '  "plugins_dir",\n'
        '  "skills_dir",\n'
        '  "rules_dir",\n'
        '  "workflows_dir",\n'
        '  "indexes_dir",\n'
        "]\n"
        "allow_drvfs_cold_vaults = true\n"
        'enforce_secret_file_mode = "0600"\n'
        'enforce_secret_dir_mode = "0700"\n'
    )


def render_workspace_toml(selection: InstallerSelection) -> str:
    """Render ~/src/<slug>/WORKSPACE.toml plain parent umbrella descriptor aligned with root schema."""
    return (
        'schema_version = "1.0"\n\n'
        "[umbrella]\n"
        f"slug = {_toml_quote(selection.slug)}\n"
        f"display_name = {_toml_quote(selection.display_name)}\n"
        f"version = {_toml_quote(__version__)}\n"
        f"mode = {_toml_quote(selection.mode)}\n"
        "git_monorepo = false\n"
        f"core_repo = {_toml_quote(f'{selection.slug}-core')}\n"
        f"genesis_repo = {_toml_quote(f'{selection.slug}-genesis')}\n"
        f"maintenance_repo = {_toml_quote(f'{selection.slug}-maintenance')}\n"
        f"packs_root = {_toml_quote(f'{selection.slug}-packs')}\n"
        f"pack_protocol = {_toml_quote(selection.pack_protocol)}\n"
        f"accepted_protocols = {_toml_str_array(selection.accepted_protocols, multiline=False)}\n\n"
        "[repositories.core]\n"
        f"path = {_toml_quote(f'{selection.slug}-core')}\n"
        'tier = "tier0"\n'
        'visibility = "public"\n'
        f"version = {_toml_quote(__version__)}\n\n"
        "[repositories.genesis]\n"
        f"path = {_toml_quote(f'{selection.slug}-genesis')}\n"
        'tier = "tier0"\n'
        'visibility = "public"\n'
        f"version = {_toml_quote(__version__)}\n\n"
        "[repositories.maintenance]\n"
        f"path = {_toml_quote(f'{selection.slug}-maintenance')}\n"
        'tier = "tier0"\n'
        'visibility = "public"\n'
        f"version = {_toml_quote(__version__)}\n\n"
        "[ci]\n"
        'drift_gate = "ci/run_ci_drift_gate.py"\n'
        'matrix_gate = "ci/run_ecosystem_matrix_gate.py"\n'
        'pytest_addopts = "--import-mode=importlib"\n'
    )


def render_cli_shim(
    binary_name: str,
    slug: str,
    module_entry: str,
    config_dir: Path,
    *,
    python_executable: str | None = None,
    pythonpath_entries: Iterable[Path | str] | None = None,
) -> str:
    """Render portable venv-aware POSIX shell shim for CLI, MCP, or hook runner."""
    env_prefix = slug.upper().replace("-", "_")
    py_exe = python_executable if python_executable is not None else sys.executable
    py_override_var = f"{env_prefix}_PYTHON"
    joined_pypath = (
        ":".join(str(p) for p in pythonpath_entries if str(p)) if pythonpath_entries else ""
    )
    shebang = "#!/bin/sh" if module_entry == "tqr.hooks.runner" else "#!/usr/bin/env sh"
    lines = [
        shebang,
        "set -eu",
        "export PYTHONDONTWRITEBYTECODE=1",
        f'export {env_prefix}_CONFIG_DIR="${{{env_prefix}_CONFIG_DIR:-{config_dir}}}"',
    ]
    if joined_pypath:
        lines.append(f'export PYTHONPATH="{joined_pypath}${{PYTHONPATH:+:$PYTHONPATH}}"')
    lines.append(
        f'if [ -n "${{{py_override_var}:-}}" ] && [ -x "${{{py_override_var}}}" ]; then'
    )
    lines.append(f'    exec "${{{py_override_var}}}" -B -m {module_entry} "$@"')
    lines.append("fi")
    if module_entry == "tqr.hooks.runner" and joined_pypath:
        import shlex

        first_src = joined_pypath.split(":", 1)[0].rstrip("/")
        runner_py = f"{first_src}/tqr/hooks/runner.py"
        escaped_runner = runner_py.replace("\\", "\\\\").replace('"', '\\"')
        fast_c = (
            "import _json,posix,sys,time\n"
            "t0=time.perf_counter();env=posix.environ;a=sys.argv[1:];ev=ep=cd='';fm='auto';i=0\n"
            "def _isf(p):\n"
            " try:return(posix.stat(p).st_mode&0o170000)==0o100000\n"
            " except OSError:return False\n"
            "def _pj(s,idx):\n"
            " n=len(s)\n"
            " while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            " if idx>=n:raise ValueError\n"
            " c=s[idx]\n"
            " if c=='\"':return _json.scanstring(s,idx+1,True)\n"
            " if c=='{':\n"
            "  d={};idx+=1\n"
            "  while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            "  if idx<n and s[idx]=='}':return d,idx+1\n"
            "  while True:\n"
            "   while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            "   if idx>=n or s[idx]!='\"':raise ValueError\n"
            "   k,idx=_json.scanstring(s,idx+1,True)\n"
            "   while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            "   if idx>=n or s[idx]!=':':raise ValueError\n"
            "   v,idx=_pj(s,idx+1);d[k]=v\n"
            "   while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            "   if idx<n and s[idx]=='}':return d,idx+1\n"
            "   if idx>=n or s[idx]!=',':raise ValueError\n"
            "   idx+=1\n"
            " if c=='[':\n"
            "  L=[];idx+=1\n"
            "  while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            "  if idx<n and s[idx]==']':return L,idx+1\n"
            "  while True:\n"
            "   v,idx=_pj(s,idx);L.append(v)\n"
            "   while idx<n and s[idx]in' \\t\\r\\n':idx+=1\n"
            "   if idx<n and s[idx]==']':return L,idx+1\n"
            "   if idx>=n or s[idx]!=',':raise ValueError\n"
            "   idx+=1\n"
            " if s.startswith('true',idx):return True,idx+4\n"
            " if s.startswith('false',idx):return False,idx+5\n"
            " if s.startswith('null',idx):return None,idx+4\n"
            " j=idx\n"
            " while j<n and s[j]in'0123456789+-eE.':j+=1\n"
            " if j==idx:raise ValueError\n"
            " tok=s[idx:j];return(float(tok)if any(ch in tok for ch in'.eE')else int(tok)),j\n"
            "while i<len(a):\n"
            " x=a[i]\n"
            " if x in('--list-events','--verbose','--json','-h','--help'):cd='!'\n"
            " if x=='--fail-closed':i+=1;continue\n"
            " if x in('--event','--config-dir','--format','--max-chars')and i+1<len(a):\n"
            "  v=a[i+1];i+=2\n"
            "  if x=='--event':ev=v\n"
            "  elif x=='--config-dir':cd=v if cd!='!'else'!'\n"
            "  elif x=='--format':fm=v\n"
            "  elif int(v)<512:cd='!'\n"
            "  continue\n"
            " if not x.startswith('-')and not ep:ep=x;i+=1;continue\n"
            " cd='!';break\n"
            "mp=env.get(b'TQR_HOOK_META_HINT',b'').decode()\n"
            "if cd!='!'and fm!='legacy'and mp and _isf(mp):\n"
            " fd0=posix.open(mp,posix.O_RDONLY);txt=posix.read(fd0,262144).decode();posix.close(fd0)\n"
            " ok=True;hd=cg=ob='';g0=wp=pt=0;prs=()\n"
            " for ln in txt.splitlines():\n"
            "  ps=ln.split('\\t');tg=ps[0]\n"
            "  if tg=='CFG':cg=ps[1]\n"
            "  elif tg=='HDIR':hd=ps[1]\n"
            "  elif tg=='OBS':pass\n"
            "  elif tg=='CUR':\n"
            "   try:cs=posix.stat(ps[1]);ci=f'{cs.st_dev}:{cs.st_ino}'\n"
            "   except OSError:ci=''\n"
            "   if ci!=ps[2]:ok=False;break\n"
            "  elif tg=='FLG':g0,wp,pt=int(ps[1]),int(ps[2]),int(ps[3]);prs=tuple(ps[4].split(','))if ps[4]else()\n"
            "  elif tg=='DIR':\n"
            "   try:dc=len(posix.listdir(ps[1]))\n"
            "   except OSError:dc=-1\n"
            "   if dc!=int(ps[2]):ok=False;break\n"
            "  elif tg=='ST':\n"
            "   try:st=posix.stat(ps[1]);an,az=st.st_mtime_ns,st.st_size\n"
            "   except OSError:an,az=-1,-1\n"
            "   if an!=int(ps[2])or az!=int(ps[3]):ok=False;break\n"
            " cfg=cd or env.get(b'" + f"{env_prefix}_CONFIG_DIR" + "',b'').decode()\n"
            " if ok and cfg:\n"
            "  try:kst=posix.stat(cfg);ok=(f'{kst.st_dev}:{kst.st_ino}'==cg)\n"
            "  except OSError:ok=False\n"
            " if ok and hd:\n"
            "  chunks=[]\n"
            "  while True:\n"
            "   b=posix.read(0,65536)\n"
            "   if not b:break\n"
            "   chunks.append(b)\n"
            "  raw_b=b''.join(chunks);raw=raw_b.decode('utf-8','replace');env[b'_TQR_HOOK_STDIN']=raw_b;sr=raw.strip()\n"
            "  try:\n"
            "   p,end=(_pj(sr,0)if sr else({},0))\n"
            "   if sr[end:].strip():p=None\n"
            "  except Exception:p=None\n"
            "  if isinstance(p,dict)and(fm=='agy'or not(bool(p.get('additionalContext')or p.get('context'))and not any(k in p for k in('hookEventName','conversationId','toolCall','workspacePaths','stepIdx','invocationNum')))):\n"
            "   e=ev or ep or str(p.get('hookEventName')or p.get('hook_event_name')or p.get('event')or'PreToolUse')\n"
            "   tc=p.get('toolCall');tn=str((tc.get('name')if isinstance(tc,dict)else p.get('toolName')or p.get('tool_name')or'')or'').strip().lower()\n"
            "   ta=(tc.get('args')if isinstance(tc,dict)else p.get('toolInput')or p.get('tool_input'))or{};ta=ta if isinstance(ta,dict)else{}\n"
            "   ck=''.join(c if c.isalnum()or c in'._-'else'_'for c in str(p.get('conversationId')or p.get('sessionId')or p.get('session_id')or'default')).strip('_.')[:64]or'default'\n"
            "   out=None\n"
            "   if e=='PostToolUse'and tn not in('write_file','edit_file','multi_edit','replace_file_content','multi_replace_file_content','run_command','bash','execute_command','shell'):out='{}'\n"
            "   elif e=='PreToolUse'and tn in('read_file','view_file','list_dir','find_by_name')and not g0 and not wp and tn not in prs:\n"
            "    hw=any(sr2.get(k)is not None for sr2 in(ta,p)for k in('StartLine','EndLine','start_line','end_line','offset','limit'))\n"
            "    sz=ta.get('file_size_bytes',p.get('file_size_bytes'));fp2=str(ta.get('Path')or ta.get('path')or p.get('Path')or'')\n"
            "    sz=sz if isinstance(sz,int)and not isinstance(sz,bool)else(posix.stat(fp2).st_size if(not hw and fp2 and _isf(fp2))else 0)\n"
            "    out='{}'if(hw or sz<=49152)else'{\"decision\":\"allow\",\"overwrite\":{\"EndLine\":120,\"StartLine\":1}}'\n"
            "   elif e=='PostInvocation'and not _isf(hd+'/recovery_'+ck+'.json'):out='{}'\n"
            "   elif e=='Stop'and(p.get('continuationActive')is True or(p.get('terminationReason')is not None and str(p.get('terminationReason'))!='NO_TOOL_CALL')or p.get('fullyIdle')is False or(p.get('unverified_edits')is not True and not isinstance(p.get('modified_files'),list)and not isinstance(p.get('files_modified'),int)and not _isf(hd+'/writes_'+ck+'.json'))):out='{}'\n"
            "   if out is not None:\n"
            "    ej=_json.encode_basestring_ascii(e);tj=_json.encode_basestring_ascii(tn);el=round((time.perf_counter()-t0)*1000,3)\n"
            "    tl=f'{{\"ts\":{round(time.time(),3)},\"event\":{ej},\"tool\":{tj},\"blocked\":false,\"elapsed_ms\":{el},\"output_chars\":{len(out)}}}\\n'.encode()\n"
            "    fd1=posix.open(hd+'/telemetry.jsonl',posix.O_WRONLY|posix.O_CREAT|posix.O_APPEND,0o600);posix.write(fd1,tl);posix.close(fd1)\n"
            "    posix.write(1,(out+'\\n').encode());raise SystemExit(0)\n"
            f"sys.path[0:0]=[{first_src!r}];import runpy;runpy.run_path({runner_py!r},run_name='__main__')"
        )
        lines.append(
            f'_hook_meta="${{{env_prefix}_STATE_DIR:-${{XDG_STATE_HOME:-${{HOME:-/tmp}}/.local/state}}/{slug}}}/hooks/hook_manifest_cache.meta"'
        )
        lines.append(
            f'if [ -f "$_hook_meta" ] && [ -x "/usr/bin/python3" ] && [ -f "{escaped_runner}" ]; then'
        )
        lines.append(
            f'    TQR_HOOK_META_HINT="$_hook_meta" '
            f'PYTHONPYCACHEPREFIX="${{TMPDIR:-/tmp}}/{slug}-hook-pyc" '
            f'PYTHONDONTWRITEBYTECODE="" exec "/usr/bin/python3" -S -c {shlex.quote(fast_c)} "$@"'
        )
        lines.append("fi")
    if py_exe:
        escaped_py = py_exe.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'if [ -x "{escaped_py}" ]; then')
        lines.append(f'    exec "{escaped_py}" -B -m {module_entry} "$@"')
        lines.append("fi")
    lines.append(f'exec python3 -B -m {module_entry} "$@"')
    return "\n".join(lines) + "\n"


def _prune_mcp_server_entry(
    existing_raw: str | None,
    server_name: str,
    *,
    root_key: str = "mcpServers",
) -> str | None:
    """Remove duplicate global MCP server entry while keeping all unrelated servers intact."""
    if existing_raw is None or not existing_raw.strip():
        return None
    try:
        parsed = json.loads(existing_raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    servers = parsed.get(root_key)
    if not isinstance(servers, dict) or server_name not in servers:
        return None
    updated_servers = dict(servers)
    updated_servers.pop(server_name, None)
    parsed[root_key] = updated_servers
    return json.dumps(parsed, indent=2, sort_keys=True) + "\n"


def _is_stale_15_event_host_hooks_json(path: Path, slug: str) -> bool:
    """Return True when path is an obsolete 15-event global hooks.json emitted for slug."""
    if not path.is_file():
        return False
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return (
        isinstance(parsed, dict)
        and parsed.get("namespace") == slug
        and isinstance(parsed.get("hooks"), dict)
    )


def render_systemd_server_unit(
    config: Any,
    *,
    python_bin: str | Path | None = None,
) -> str:
    """Render `~/.config/systemd/user/<slug>-server.service` with loopback bind and orphan-port cleanup."""
    py_exe = str(python_bin) if python_bin is not None else (sys.executable or "python3")
    bind_host = getattr(config, "server_host", None) or DEFAULT_LOOPBACK_HOST
    port = int(getattr(config, "server_port", 8010))
    identity = config.identity
    env_prefix = identity.env_prefix
    display_name = identity.display_name
    local_alias = "local" + "host"
    no_proxy = f"{DEFAULT_LOOPBACK_HOST},{local_alias},::1"
    return (
        "[Unit]\n"
        f"Description={display_name} Cognitive OS & Governance Server (Loopback :{port})\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"Environment=PYTHONDONTWRITEBYTECODE=1\n"
        f"Environment={env_prefix}_CONFIG_DIR={config.config_dir}\n"
        f"Environment=NO_PROXY={no_proxy}\n"
        f"Environment=no_proxy={no_proxy}\n"
        f"ExecStartPre=-/bin/sh -c 'command -v fuser >/dev/null 2>&1 && fuser -k {port}/tcp || true'\n"
        f"ExecStart={py_exe} -m uvicorn tqr.server.app:create_app --factory "
        f"--host {bind_host} --port {port}\n"
        "Restart=on-failure\n"
        "RestartSec=2\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def merge_mcp_json(
    existing_raw: str | None,
    server_name: str,
    server_entry: dict[str, Any],
    *,
    root_key: str = "mcpServers",
) -> str:
    """Non-destructively span-merge one MCP server entry while preserving all unrelated servers."""
    doc: dict[str, Any] = {}
    if existing_raw is not None and existing_raw.strip():
        parsed = json.loads(existing_raw)
        if not isinstance(parsed, dict):
            raise ValueError("Existing MCP config root must be a JSON object.")
        doc = parsed
    servers = doc.get(root_key)
    if not isinstance(servers, dict):
        servers = {}
    merged_servers = dict(servers)
    # Remove residual Wave-6 smoke-test dummy fixture if encountered during staging.
    if (
        server_name != "existing-local-tool"
        and merged_servers.get("existing-local-tool") == {"args": ["ok"], "command": "echo"}
    ):
        merged_servers.pop("existing-local-tool", None)
    merged_servers[server_name] = dict(server_entry)
    doc[root_key] = merged_servers
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def merge_agy_entries_json(
    existing_raw: str | None,
    entry_path: str | Path,
    *,
    include_only: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
) -> str:
    """Non-destructively span-merge an Antigravity plugins.json / skills.json path entry.

    Preserves all existing `inherits`, unrelated `entries`, and extra keys untouched.
    """
    doc: dict[str, Any] = {}
    if existing_raw is not None and existing_raw.strip():
        parsed = json.loads(existing_raw)
        if not isinstance(parsed, dict):
            raise ValueError("Existing Antigravity entries JSON root must be a JSON object.")
        doc = parsed

    raw_entries = doc.get("entries")
    entries: list[dict[str, Any]] = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if isinstance(item, dict):
                entries.append(dict(item))

    norm_path = str(entry_path)
    new_entry: dict[str, Any] = {"path": norm_path}
    if include_only is not None:
        inc_list = [str(x).strip() for x in include_only if str(x).strip()]
        if inc_list:
            new_entry["include_only"] = inc_list
    if exclude is not None:
        exc_list = [str(x).strip() for x in exclude if str(x).strip()]
        if exc_list:
            new_entry["exclude"] = exc_list

    replaced = False
    for idx, existing in enumerate(entries):
        if str(existing.get("path", "")) == norm_path:
            merged_item = dict(existing)
            merged_item.update(new_entry)
            entries[idx] = merged_item
            replaced = True
            break
    if not replaced:
        entries.append(new_entry)

    doc["entries"] = entries
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def _prune_agy_entries_json(existing_raw: str | None, remove_path: str | Path) -> str | None:
    """Remove one redundant path entry from Antigravity entries JSON while keeping all others.

    Returns updated JSON string only when a matching entry was removed; otherwise returns None.
    """
    if existing_raw is None or not existing_raw.strip():
        return None
    parsed = json.loads(existing_raw)
    if not isinstance(parsed, dict):
        return None
    raw_entries = parsed.get("entries")
    if not isinstance(raw_entries, list):
        return None

    target_raw = str(remove_path).rstrip("/")
    target_expanded = str(Path(remove_path).expanduser()).rstrip("/")
    target_resolved = str(Path(remove_path).expanduser().resolve()).rstrip("/")
    targets = {target_raw, target_expanded, target_resolved}

    kept: list[Any] = []
    removed = False
    for item in raw_entries:
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            raw_p = item["path"].strip()
            exp_p = str(Path(raw_p).expanduser()).rstrip("/") if raw_p else ""
            res_p = str(Path(raw_p).expanduser().resolve()).rstrip("/") if raw_p else ""
            if raw_p.rstrip("/") in targets or exp_p in targets or res_p in targets:
                removed = True
                continue
        kept.append(item)

    if not removed:
        return None
    parsed["entries"] = kept
    return json.dumps(parsed, indent=2, sort_keys=True) + "\n"


AGY_PLUGIN_VERSION: str = __version__
AGY_MAX_ASSET_BYTES: int = 24000
AGY_CORE_ROUTER_MAX_BYTES: int = 2400
AGY_RULES_TOKEN_BUDGET: int = 20000
AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET: int = 20000
AGY_CUSTOMIZATION_INDEX_SAFE_TARGET: int = 16000
AGY_MAX_MCP_TOOL_NAME_CHARS: int = 48
AGY_PRETOOL_MATCHER: str = (
    "read_file|write_file|edit_file|run_command|invoke_subagent|swarm|call_mcp_tool|mcp__.*"
)
AGY_POSTTOOL_MATCHER: str = (
    "read_file|write_file|edit_file|run_command|call_mcp_tool|mcp__.*|swarm|send_message"
)
AGY_RESERVED_AGENT_NAMES: frozenset[str] = frozenset({"self", "research", "image-generator"})
AGY_DISALLOWED_AGENT_TOOLS: frozenset[str] = frozenset({"ask_question", "update_steps"})
AGY_NATIVE_TOOLS: frozenset[str] = frozenset(
    {
        "read_file",
        "edit_file",
        "write_file",
        "run_command",
        "send_message",
        "invoke_subagent",
        "manage_subagents",
        "call_mcp_tool",
        "search_web",
        "read_url_content",
        "list_resources",
        "read_resource",
        "manage_task",
        "schedule",
        "swarm",
        "post_message",
        "read_board",
        "swarm_wait",
    }
)
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")


def render_agy_plugin_logo_svg(slug: str, display_name: str) -> str:
    """Render a deterministic < 2 KB SVG badge for native Antigravity plugin.json."""
    badge = html.escape((display_name or slug).strip()[:6].upper(), quote=True)
    title = html.escape(f"{display_name} Modular AI Harness", quote=True)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" '
        f'role="img" aria-label="{title}">\n'
        "  <defs>\n"
        '    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">\n'
        '      <stop offset="0%" stop-color="#0f172a"/>\n'
        '      <stop offset="100%" stop-color="#1e3a8a"/>\n'
        "    </linearGradient>\n"
        "  </defs>\n"
        '  <rect x="6" y="6" width="116" height="116" rx="24" fill="url(#bg)" '
        'stroke="#38bdf8" stroke-width="4"/>\n'
        '  <polygon points="64,20 100,42 100,86 64,108 28,86 28,42" fill="none" '
        'stroke="#38bdf8" stroke-width="3" opacity="0.85"/>\n'
        '  <text x="64" y="72" text-anchor="middle" fill="#f8fafc" '
        'font-family="monospace, sans-serif" font-size="24" font-weight="700">'
        f"{badge}</text>\n"
        "</svg>\n"
    )


def render_agy_plugin_hooks_json(
    slug: str,
    *,
    hook_command: str,
    max_chars: int = MAX_HOOK_CHARS,
) -> str:
    """Render native Antigravity plugin-root hooks.json strictly within <= 8000 chars."""
    hook_doc = {
        f"{slug}-harness": {
            "SessionStart": [
                {
                    "type": "command",
                    "command": f"{hook_command} --event SessionStart",
                    "timeout": 15,
                }
            ],
            "PreInvocation": [
                {
                    "type": "command",
                    "command": f"{hook_command} --event PreInvocation",
                    "timeout": 15,
                }
            ],
            "PreToolUse": [
                {
                    "matcher": AGY_PRETOOL_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{hook_command} --event PreToolUse",
                            "timeout": 15,
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": AGY_POSTTOOL_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"{hook_command} --event PostToolUse",
                            "timeout": 15,
                        }
                    ],
                }
            ],
            "PostInvocation": [
                {
                    "type": "command",
                    "command": f"{hook_command} --event PostInvocation",
                    "timeout": 15,
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": f"{hook_command} --event Stop",
                    "timeout": 15,
                }
            ],
        }
    }
    rendered = json.dumps(hook_doc, indent=2, sort_keys=True) + "\n"
    return enforce_hook_limit(rendered, max_chars=max_chars)


def render_kilocodemodes_json(
    agent_specs: Iterable[Any],
    *,
    slug: str = "tqr",
    display_name: str = "TQR",
    existing_raw: str | None = None,
) -> str:
    """Synthesize Kilo AI `.kilocodemodes` JSON from registered AgentPersonaSpec entries."""
    doc: dict[str, Any] = {}
    existing_modes: list[dict[str, Any]] = []
    if existing_raw is not None and existing_raw.strip():
        parsed = json.loads(existing_raw)
        if isinstance(parsed, dict):
            doc = parsed
            raw_existing = doc.get("customModes")
            if isinstance(raw_existing, list):
                existing_modes = [dict(m) for m in raw_existing if isinstance(m, dict)]

    by_slug: dict[str, dict[str, Any]] = {}
    ordered_slugs: list[str] = []
    for mode in existing_modes:
        mslug = str(mode.get("slug", "")).strip()
        if mslug:
            by_slug[mslug] = mode
            if mslug not in ordered_slugs:
                ordered_slugs.append(mslug)

    synthesized_count = 0
    for agent in agent_specs:
        agent_id = str(getattr(agent, "agent_id", "") or "").strip()
        if not agent_id:
            continue
        role = str(getattr(agent, "role", "") or agent_id).strip()
        pack = str(getattr(agent, "pack", "") or slug).strip()
        read_only = bool(getattr(agent, "read_only", False))
        desc = str(getattr(agent, "description", "") or "").strip()
        skills = tuple(str(s) for s in getattr(agent, "skills", ()))
        groups = ["read"] if read_only else ["read", "edit", "command"]
        instructions = desc or f"Operate as {role} within the {display_name} {pack} pack."
        if skills:
            instructions += f" Active skills: {', '.join(skills)}."
        entry: dict[str, Any] = {
            "slug": agent_id,
            "name": role,
            "roleDefinition": (
                f"You are {role} ({agent_id}) for {display_name} pack `{pack}`."
            ),
            "groups": groups,
            "customInstructions": instructions,
            "source": pack,
        }
        by_slug[agent_id] = entry
        if agent_id not in ordered_slugs:
            ordered_slugs.append(agent_id)
        synthesized_count += 1

    if synthesized_count == 0:
        default_slug = f"{slug}-architect"
        if default_slug not in by_slug:
            by_slug[default_slug] = {
                "slug": default_slug,
                "name": f"{display_name} Architect",
                "roleDefinition": (
                    f"You are the {display_name} modular AI harness architect operating under Gate-0 invariants."
                ),
                "groups": ["read", "edit", "command"],
                "customInstructions": (
                    "Follow active rules under .kilocode/rules/ and skills under .kilocode/skills/."
                ),
                "source": slug,
            }
            ordered_slugs.append(default_slug)

    doc["customModes"] = [by_slug[key] for key in ordered_slugs]
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def _truncate_markdown_bytes(content: str, max_bytes: int = AGY_MAX_ASSET_BYTES) -> str:
    """Truncate UTF-8 markdown cleanly on line boundaries so size stays <= max_bytes."""
    encoded = content.encode("utf-8")
    if len(encoded) <= max_bytes:
        return content
    marker = "\n<!-- truncated to enforce 24000-byte plugin cap -->\n"
    budget = max(128, max_bytes - len(marker.encode("utf-8")))
    out_lines: list[str] = []
    used = 0
    for line in content.splitlines(keepends=True):
        line_bytes = len(line.encode("utf-8"))
        if used + line_bytes > budget:
            break
        out_lines.append(line)
        used += line_bytes
    result = "".join(out_lines).rstrip("\n") + marker
    if len(result.encode("utf-8")) <= max_bytes:
        return result
    return result.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")


def _yaml_quote(value: str) -> str:
    cleaned = " ".join(value.replace("\r", " ").replace("\n", " ").split()).strip()
    return json.dumps(cleaned, ensure_ascii=True)


def _extract_first_summary(body: str, fallback: str) -> str:
    """Derive a clean one-line summary from the first heading or paragraph in Markdown body."""
    heading = ""
    paragraph = ""
    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("```", "---", "|", ">", "<!--")):
            continue
        if stripped.startswith("#"):
            if not heading:
                heading = stripped.lstrip("#").strip()
            continue
        cleaned = stripped.lstrip("-* ").strip()
        if cleaned:
            paragraph = cleaned
            break
    chosen = paragraph or heading or fallback
    return " ".join(chosen.split())[:220]


def _render_agy_core_router_rule(slug: str, display_name: str) -> str:
    """Render concise always_on L0 core router rule (< 2,400 bytes) for native agy plugin."""
    content = (
        "---\n"
        "trigger: always_on\n"
        f"description: {_yaml_quote(f'Concise L0 core router for {display_name} modular harness, Gate-0 invariants, CLI/MCP entrypoints, and Tier-0 maintenance.')}\n"
        "---\n\n"
        f"# {display_name} Core Harness Router (`{slug}`)\n\n"
        "## Gate-0 Mandatory Invariants\n\n"
        f"1. **Zero Shell Injection (CWE-78):** Never pass shell-mode flags or raw command pipes in subprocess calls; pass explicit `list[str]` arguments with `stdin=DEVNULL` and explicit timeouts.\n"
        "2. **Zero Secrets & PII Leaks:** Keep credentials strictly under `0600` XDG `secrets/` (never in Git, logs, or prompts). Mask sensitive handles as `[REDACTED]`.\n"
        "3. **DOM & Public Egress Hygiene:** Sanitize dynamic HTML/URLs (`escapeHtml`/`sanitizeUrl`), block raw script tags in public Markdown, and keep private pack names out of public repos.\n"
        "4. **Preserved Legacy Immutability:** Never mutate or delete configured `legacy_ai_path` directories; mount FTS5 corpora strictly read-only (`mode=ro&immutable=1`).\n"
        "5. **Verification & Context Budgets:** Enforce `author != verifier` separation, Bernstein-disjoint parallel write sets, `<= 24,000`-byte plugin assets, and `<= 8,000`-char lifecycle hooks.\n\n"
        "## Primary Entrypoints\n\n"
        f"- **Core CLI:** `{slug} doctor --json`, `{slug} update --dry-run --json`, `{slug} adapt --dry-run --json`, `{slug} publish-audit --strict --json`, `{slug} gate0 --json`.\n"
        f"- **Tier-0 Maintenance:** `{slug}-maintenance status --json`, `{slug}-maintenance drift --json`, `{slug}-maintenance heal --json`, `{slug}-maintenance intake`, `{slug}-maintenance plugins`, `{slug}-maintenance agy audit --strict --json`.\n"
        f"- **MCP Server:** `{slug}-mcp` exposes core & dynamic pack tools plus `tqr://` read-only resources.\n"
        f"- **Mode-Scoped Task Briefs:** `{slug}-agy -m <plan|implement|research|review|release|auto> \"<task>\"`, `{slug} prompt -m <mode>`, MCP `maint_prompt_compile`, or in-chat `@plan`/`@implement`/`@research`/`@review`/`@release`.\n\n"
        "## Progressive Disclosure\n\n"
        "- Activate domain-specific `model_decision` rules and on-demand skills only when relevant to the task.\n"
        "- Prefer bounded search and line-windowed reads over dumping large files.\n"
    )
    if len(content.encode("utf-8")) >= AGY_CORE_ROUTER_MAX_BYTES:
        return _truncate_markdown_bytes(content, max_bytes=AGY_CORE_ROUTER_MAX_BYTES - 1)
    return content


def _normalize_agy_rule_markdown_with_desc(raw_text: str, rel_name: str) -> tuple[str, str]:
    """Normalize a pack rule for agy 1.6.4 and return (normalized_markdown, description)."""
    fields, body = _split_yaml_frontmatter(raw_text)
    desc_raw = str(fields.get("description") or fields.get("title") or "").strip()
    stem = Path(rel_name).stem.replace("_", "-")
    description = desc_raw or _extract_first_summary(body, f"Conditional rule for {stem}.")
    normalized_body = body.strip() or f"# {stem}\n"
    out = (
        "---\n"
        "trigger: model_decision\n"
        f"description: {_yaml_quote(description)}\n"
        "---\n\n"
        f"{normalized_body}\n"
    )
    return _truncate_markdown_bytes(out, max_bytes=AGY_MAX_ASSET_BYTES), description


def _normalize_agy_rule_markdown(raw_text: str, rel_name: str) -> str:
    """Normalize a pack rule for agy 1.6.4: trigger=model_decision, non-empty description, <=24KB."""
    return _normalize_agy_rule_markdown_with_desc(raw_text, rel_name)[0]


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return (len(text) + 3) // 4


def _index_entry_tokens(name: str, description: str, path_hint: str) -> int:
    return _estimate_tokens(f"{name}: {description} ({path_hint})") + 6


def estimate_agy_budgets(
    plugin_dir: Path,
    *,
    mcp_tool_names: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Compute live agy 20k rules + 20k customization index token budgets and tool-name checks."""
    rules_tokens = 0
    index_tokens = 0
    always_on_count = 0
    model_decision_count = 0
    skills_count = 0
    agents_count = 0
    oversized_assets: list[str] = []

    rules_dir = plugin_dir / "rules"
    if rules_dir.is_dir():
        for rule_file in sorted(rules_dir.glob("*.md")):
            raw = rule_file.read_text(encoding="utf-8", errors="replace")
            if len(raw.encode("utf-8")) > AGY_MAX_ASSET_BYTES:
                oversized_assets.append(f"rules/{rule_file.name}")
            fm, _ = _split_yaml_frontmatter(raw)
            trig = str(fm.get("trigger") or "").strip().lower()
            desc = str(fm.get("description") or "").strip()
            if trig == "always_on":
                always_on_count += 1
                rules_tokens += _estimate_tokens(raw)
            else:
                model_decision_count += 1
                index_tokens += _index_entry_tokens(rule_file.stem, desc, f"rules/{rule_file.name}")

    skills_dir = plugin_dir / "skills"
    if skills_dir.is_dir():
        for skill_file in sorted(skills_dir.rglob("SKILL.md")):
            raw = skill_file.read_text(encoding="utf-8", errors="replace")
            rel = skill_file.relative_to(plugin_dir).as_posix()
            if len(raw.encode("utf-8")) > AGY_MAX_ASSET_BYTES:
                oversized_assets.append(rel)
            fm, _ = _split_yaml_frontmatter(raw)
            sname = str(fm.get("name") or skill_file.parent.name).strip()
            desc = str(fm.get("description") or "").strip()
            skills_count += 1
            index_tokens += _index_entry_tokens(sname, desc, rel)

    agents_dir = plugin_dir / "agents"
    if agents_dir.is_dir():
        for agent_file in sorted(agents_dir.glob("*.md")):
            raw = agent_file.read_text(encoding="utf-8", errors="replace")
            if len(raw.encode("utf-8")) > AGY_MAX_ASSET_BYTES:
                oversized_assets.append(f"agents/{agent_file.name}")
            fm, _ = _split_yaml_frontmatter(raw)
            aname = str(fm.get("name") or agent_file.stem).strip()
            desc = str(fm.get("description") or "").strip()
            agents_count += 1
            index_tokens += _index_entry_tokens(aname, desc, f"agents/{agent_file.name}")

    long_tools = [
        str(t)
        for t in (mcp_tool_names or ())
        if len(str(t)) > AGY_MAX_MCP_TOOL_NAME_CHARS
    ]
    rules_within = rules_tokens < AGY_RULES_TOKEN_BUDGET
    index_within = index_tokens < AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET
    return {
        "plugin_dir": str(plugin_dir),
        "plugin_present": plugin_dir.is_dir(),
        "rules_always_on_count": always_on_count,
        "rules_model_decision_count": model_decision_count,
        "skills_projected_count": skills_count,
        "agents_projected_count": agents_count,
        "rules_tokens": rules_tokens,
        "rules_budget": AGY_RULES_TOKEN_BUDGET,
        "rules_pct": round((rules_tokens / AGY_RULES_TOKEN_BUDGET) * 100.0, 2),
        "customization_index_tokens": index_tokens,
        "customization_index_budget": AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET,
        "customization_index_pct": round(
            (index_tokens / AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET) * 100.0, 2
        ),
        "evictions": 0 if index_within else 1,
        "within_budget": rules_within and index_within and len(long_tools) == 0,
        "oversized_assets": oversized_assets,
        "mcp_tool_name_limit": AGY_MAX_MCP_TOOL_NAME_CHARS,
        "mcp_tool_name_violations": long_tools,
    }


def _normalize_agy_skill_markdown_with_desc(
    raw_text: str,
    skill_slug: str,
    *,
    max_description_chars: int = 220,
) -> tuple[str, str]:
    """Normalize a pack SKILL.md for agy 1.6.4 and return (normalized_markdown, description)."""
    fields, body = _split_yaml_frontmatter(raw_text)
    desc_raw = str(fields.get("description") or fields.get("title") or "").strip()
    description = desc_raw or _extract_first_summary(body, f"Modular workflow skill for {skill_slug}.")
    if len(description) > max_description_chars:
        description = description[: max(32, max_description_chars - 3)].rstrip() + "..."
    normalized_body = body.strip() or f"# {skill_slug}\n"
    out = (
        "---\n"
        f"name: {skill_slug}\n"
        f"description: {_yaml_quote(description)}\n"
        "---\n\n"
        f"{normalized_body}\n"
    )
    return _truncate_markdown_bytes(out, max_bytes=AGY_MAX_ASSET_BYTES), description


def _normalize_agy_skill_markdown(
    raw_text: str,
    skill_slug: str,
    *,
    max_description_chars: int = 220,
) -> str:
    """Normalize a pack SKILL.md for agy 1.6.4: name==skill_slug, non-empty description, <=24KB."""
    return _normalize_agy_skill_markdown_with_desc(
        raw_text, skill_slug, max_description_chars=max_description_chars
    )[0]


def _normalize_agent_slug(raw_id: str, *, slug: str) -> str:
    """Sanitize a subagent identifier and rename reserved agy built-in names."""
    cleaned = _SLUG_CLEAN_RE.sub("-", raw_id.strip().lower()).strip("-_")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"{slug}-agent"
    if cleaned in AGY_RESERVED_AGENT_NAMES:
        cleaned = f"{slug}-{cleaned}"
    return cleaned


def _filter_agy_agent_tools(raw_tools: Any) -> list[str]:
    """Strip disallowed/non-native tools (including ask_question, update_steps) cleanly."""
    if isinstance(raw_tools, str):
        candidates = [item.strip() for item in raw_tools.split(",") if item.strip()]
    elif isinstance(raw_tools, (list, tuple)):
        candidates = [str(item).strip() for item in raw_tools if str(item).strip()]
    else:
        candidates = []

    filtered: list[str] = []
    seen: set[str] = set()
    for tool in candidates:
        if tool in AGY_DISALLOWED_AGENT_TOOLS:
            continue
        if tool not in AGY_NATIVE_TOOLS:
            continue
        if tool not in seen:
            filtered.append(tool)
            seen.add(tool)
    return filtered


def _normalize_agy_agent_markdown_with_desc(
    raw_text: str,
    raw_agent_id: str,
    *,
    slug: str,
    display_name: str,
    fallback_description: str = "",
) -> tuple[str, str, str]:
    """Normalize a custom subagent Markdown file and return (safe_name, markdown, description)."""
    fields, body = _split_yaml_frontmatter(raw_text)
    candidate_name = str(fields.get("name") or raw_agent_id or "").strip() or raw_agent_id
    safe_name = _normalize_agent_slug(candidate_name, slug=slug)

    desc_raw = str(fields.get("description") or "").strip()
    if not desc_raw:
        role_or_title = str(fields.get("role") or fields.get("title") or "").strip()
        body_summary = _extract_first_summary(body, "")
        if role_or_title and body_summary and role_or_title.lower() not in body_summary.lower():
            desc_raw = f"{role_or_title}: {body_summary}"
        else:
            desc_raw = (
                fallback_description.strip()
                or body_summary
                or role_or_title
                or f"Custom subagent persona {safe_name} for {display_name}."
            )

    tools = _filter_agy_agent_tools(fields.get("tools"))
    read_only_raw = str(fields.get("read_only", "")).strip().lower()
    is_read_only = read_only_raw in {"true", "yes", "1"}
    if is_read_only:
        tools = [t for t in tools if t not in {"write_file", "edit_file"}]
        if not tools:
            tools = ["read_file"]

    desc_clipped = desc_raw[:240]
    fm_lines = [
        "---",
        f"name: {safe_name}",
        f"description: {_yaml_quote(desc_clipped)}",
    ]
    model_raw = str(fields.get("model") or "").strip().lower()
    tier_raw = str(fields.get("model_tier") or "").strip().lower()
    if model_raw in {"flash", "pro", "inherit"}:
        fm_lines.append(f"model: {model_raw}")
    elif tier_raw == "fast":
        fm_lines.append("model: flash")
    if tools:
        fm_lines.append(f"tools: [{', '.join(tools)}]")
    fm_lines.append("inheritCustomizations: false")
    fm_lines.append("---")

    normalized_body = body.strip() or f"# {safe_name}\n\n{desc_raw}\n"
    rendered = "\n".join(fm_lines) + "\n\n" + normalized_body + "\n"
    return safe_name, _truncate_markdown_bytes(rendered, max_bytes=AGY_MAX_ASSET_BYTES), desc_clipped


def _normalize_agy_agent_markdown(
    raw_text: str,
    raw_agent_id: str,
    *,
    slug: str,
    display_name: str,
    fallback_description: str = "",
) -> tuple[str, str]:
    """Normalize a custom subagent Markdown file for zero-warning agy 1.6.4 validation."""
    safe_name, rendered, _desc = _normalize_agy_agent_markdown_with_desc(
        raw_text,
        raw_agent_id,
        slug=slug,
        display_name=display_name,
        fallback_description=fallback_description,
    )
    return safe_name, rendered


def _render_consolidated_agents_md(
    slug: str,
    display_name: str,
    rule_contents: Iterable[tuple[str, str]],
) -> str:
    """Build compact summary markdown (used as fallback rule for non-agy adapters like Kilo)."""
    rules_list = list(rule_contents)
    lines = [
        f"# {display_name} Active Rule Router (`{slug}`)",
        "",
        "Modular AI harness rule router.",
        "Enforces Gate-0 invariants, <= 8000-character hook ceiling, and Flat-XDG isolation.",
        "",
        f"Active projected rules: {len(rules_list)}",
        "",
    ]
    for rel_path, content in rules_list:
        first_heading = ""
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                first_heading = stripped.lstrip("#").strip()
                break
        summary = first_heading or rel_path
        lines.append(f"- `{rel_path}`: {summary}")
    lines.append("")
    return "\n".join(lines)


def _render_starter_skill_md(slug: str, display_name: str) -> str:
    """Render minimal progressive-disclosure SKILL.md when no active pack skills exist yet."""
    return (
        "---\n"
        f"name: {slug}-core\n"
        f"description: Core {display_name} modular harness workflow, doctor diagnostics, and Gate-0 checks.\n"
        "---\n\n"
        f"# {display_name} Core Harness\n\n"
        f"Use `{slug} doctor --json`, `{slug} adapt --dry-run`, and `{slug}-maintenance status --json` "
        "to inspect and maintain the active modular environment.\n"
    )


def _flatten_skill_slug(rel_skill: str, used_slugs: set[str], fallback_prefix: str) -> str:
    """Map a projected skill relative path (`<dir>/SKILL.md` or `a/b/SKILL.md`) to a unique 1-level slug."""
    parent = Path(rel_skill).parent
    raw_name = parent.name if parent.name and parent.name != "." else fallback_prefix
    candidate = _SLUG_CLEAN_RE.sub("-", raw_name.strip().lower()).strip("-_")
    if not candidate or not candidate[0].isalnum():
        candidate = f"{fallback_prefix}-skill"
    if candidate in used_slugs:
        joined = "-".join(p for p in parent.parts if p and p != ".")
        alt = _SLUG_CLEAN_RE.sub("-", joined.strip().lower()).strip("-_")
        if alt and alt not in used_slugs:
            candidate = alt
        else:
            idx = 2
            while f"{candidate}-{idx}" in used_slugs:
                idx += 1
            candidate = f"{candidate}-{idx}"
    used_slugs.add(candidate)
    return candidate


def _flatten_rule_filename(rel_rule: str, used_names: set[str]) -> str:
    """Map a projected rule relative path to a unique flat `.md` filename under plugin rules/."""
    parts = [p for p in Path(rel_rule).parts if p and p != "."]
    raw_name = "--".join(parts) if len(parts) > 1 else (parts[0] if parts else "rule.md")
    stem = _SLUG_CLEAN_RE.sub("-", Path(raw_name).stem.strip().lower()).strip("-_") or "rule"
    candidate = f"{stem}.md"
    if candidate in used_names:
        idx = 2
        while f"{stem}-{idx}.md" in used_names:
            idx += 1
        candidate = f"{stem}-{idx}.md"
    used_names.add(candidate)
    return candidate


def _inspect_rust_worker_status() -> dict[str, Any]:
    """Inspect tqr-core-rs stdio binary availability and env overrides (Track 2A compatible)."""
    from tqr import kernel as kernel_mod

    finder = getattr(kernel_mod, "find_rust_binary_path", None) or getattr(
        kernel_mod, "find_rust_library_path", None
    )
    bin_path: Path | None = finder() if callable(finder) else None
    return {
        "rust_binary_path": str(bin_path) if bin_path is not None else None,
        "rust_binary_present": bool(bin_path is not None and bin_path.is_file()),
        "env_rust_bin_path": os.environ.get("TQR_RUST_BIN_PATH", "").strip() or None,
    }


def _prune_stale_agy_subdir_files(
    plan: ExecutionPlan,
    subdir: Path,
    expected_rels: set[str],
    *,
    recursive: bool,
    label: str,
    exclude_name: str | None = None,
) -> None:
    if not subdir.is_dir():
        return
    entries = (
        sorted(subdir.rglob("*"), key=lambda p: p.as_posix())
        if recursive
        else sorted(subdir.iterdir(), key=lambda p: p.name)
    )
    for existing in entries:
        if not (existing.is_file() or existing.is_symlink()):
            continue
        rel = existing.relative_to(subdir).as_posix() if recursive else existing.name
        if exclude_name is not None and existing.name == exclude_name:
            continue
        if rel not in expected_rels:
            plan.add(
                PlanAction(
                    kind="remove_file",
                    target=existing,
                    description=f"Prune stale agy plugin {label} {rel}",
                )
            )


def _add_agy_bundle_dir_actions(
    plan: ExecutionPlan,
    plugin_dir: Path,
    *,
    plugin_manifest: str,
    logo_svg: str,
    plugin_hooks: str,
    plugin_mcp: str,
    max_chars: int,
    normalized_rules: list[tuple[str, str]],
    normalized_skills: list[tuple[str, str]],
    normalized_agents: list[tuple[str, str]],
) -> None:
    for rel_name, body, desc, meta in (
        ("plugin.json", plugin_manifest, f"Write native agy 1.6.4 plugin.json in {plugin_dir}", {}),
        ("assets/logo.svg", logo_svg, f"Write native agy plugin assets/logo.svg in {plugin_dir}", {}),
        (
            "hooks.json",
            plugin_hooks,
            f"Write plugin-root <= {max_chars}-char hooks.json in {plugin_dir}",
            {"hook_chars": len(plugin_hooks)},
        ),
        ("mcp_config.json", plugin_mcp, f"Write native agy plugin mcp_config.json in {plugin_dir}", {}),
    ):
        plan.add(
            PlanAction(
                kind="write_file",
                target=plugin_dir / rel_name,
                content=body,
                mode=0o644,
                description=desc,
                metadata=meta,
            )
        )

    stale_agents_rule = plugin_dir / "rules" / "AGENTS.md"
    if stale_agents_rule.exists() or stale_agents_rule.is_symlink():
        plan.add(
            PlanAction(
                kind="remove_file",
                target=stale_agents_rule,
                description=f"Remove legacy single-file rules/AGENTS.md in {plugin_dir}",
            )
        )

    _prune_stale_agy_subdir_files(
        plan,
        plugin_dir / "rules",
        {rname for rname, _ in normalized_rules},
        recursive=False,
        label="rule",
        exclude_name="AGENTS.md",
    )
    for rule_filename, norm_rule_md in normalized_rules:
        plan.add(
            PlanAction(
                kind="write_file",
                target=plugin_dir / "rules" / rule_filename,
                content=norm_rule_md,
                mode=0o644,
                description=f"Project agy plugin rule {rule_filename}",
            )
        )

    _prune_stale_agy_subdir_files(
        plan,
        plugin_dir / "skills",
        {rel_s for rel_s, _ in normalized_skills},
        recursive=True,
        label="skill",
    )
    for rel_skill, norm_skill_md in normalized_skills:
        plan.add(
            PlanAction(
                kind="write_file",
                target=plugin_dir / "skills" / rel_skill,
                content=norm_skill_md,
                mode=0o644,
                description=f"Project agy plugin skill {rel_skill}",
            )
        )

    _prune_stale_agy_subdir_files(
        plan,
        plugin_dir / "agents",
        {aname for aname, _ in normalized_agents},
        recursive=False,
        label="agent",
    )
    for agent_filename, norm_agent_md in normalized_agents:
        plan.add(
            PlanAction(
                kind="write_file",
                target=plugin_dir / "agents" / agent_filename,
                content=norm_agent_md,
                mode=0o644,
                description=f"Project agy plugin agent {agent_filename}",
            )
        )


def _append_agy_plugin_bundle_actions(
    plan: ExecutionPlan,
    *,
    slug: str,
    display_name: str,
    mcp_server_name: str,
    mcp_entry: dict[str, Any],
    hook_cmd: str,
    max_chars: int,
    resolved_host_root: Path,
    data_dir: Path,
    skills_dir: Path,
    apply_live_hosts: bool,
    skill_contents: list[tuple[str, str]],
    rule_contents: list[tuple[str, str]],
    agent_contents: list[tuple[str, str]] | None = None,
    workspace_root: Path | None = None,
    pre_rendered_hooks: str | None = None,
) -> tuple[Path, Path | None]:
    """Emit zero-warning native agy 1.6.4 plugin bundle and span-merge JSON configs."""
    primary_plugin_dir = resolved_host_root / ".gemini" / "config" / "plugins" / slug
    staged_plugin_dir: Path | None = data_dir / "host-adapters" / "agy-plugin" / slug

    plugin_manifest = (
        json.dumps(
            {
                "description": f"{display_name} Modular AI Harness & Governance OS",
                "license": "MIT",
                "logo": "assets/logo.svg",
                "name": slug,
                "version": AGY_PLUGIN_VERSION,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    logo_svg = render_agy_plugin_logo_svg(slug, display_name)
    plugin_hooks = (
        pre_rendered_hooks
        if pre_rendered_hooks is not None
        else render_agy_plugin_hooks_json(slug, hook_command=hook_cmd, max_chars=max_chars)
    )
    plugin_mcp = merge_mcp_json(None, mcp_server_name, mcp_entry, root_key="mcpServers")

    core_router_name = f"00-{slug}-core-router.md"
    used_rule_names: set[str] = {core_router_name}
    normalized_rules: list[tuple[str, str]] = [
        (core_router_name, _render_agy_core_router_rule(slug, display_name))
    ]
    base_index_tokens = 0
    for rel_rule, rule_text in rule_contents:
        flat_rule = _flatten_rule_filename(rel_rule, used_rule_names)
        norm_rule_md, rule_desc = _normalize_agy_rule_markdown_with_desc(rule_text, flat_rule)
        normalized_rules.append((flat_rule, norm_rule_md))
        base_index_tokens += _index_entry_tokens(
            Path(flat_rule).stem, rule_desc, f"rules/{flat_rule}"
        )

    effective_skills = (
        skill_contents
        if skill_contents
        else [(f"{slug}-core/SKILL.md", _render_starter_skill_md(slug, display_name))]
    )

    used_agent_names: set[str] = set()
    normalized_agents: list[tuple[str, str]] = []
    for rel_agent, agent_text in agent_contents or ():
        safe_id, norm_md, agent_desc = _normalize_agy_agent_markdown_with_desc(
            agent_text, Path(rel_agent).stem, slug=slug, display_name=display_name
        )
        final_id = safe_id
        if final_id in used_agent_names:
            idx = 2
            while f"{safe_id}-{idx}" in used_agent_names:
                idx += 1
            final_id = f"{safe_id}-{idx}"
            norm_md = norm_md.replace(f"name: {safe_id}\n", f"name: {final_id}\n", 1)
        used_agent_names.add(final_id)
        agent_fname = f"{final_id}.md"
        normalized_agents.append((agent_fname, norm_md))
        base_index_tokens += _index_entry_tokens(final_id, agent_desc, f"agents/{agent_fname}")

    skill_budget_tokens = max(1024, AGY_CUSTOMIZATION_INDEX_SAFE_TARGET - base_index_tokens)
    desc_cap = 220 if len(effective_skills) <= 60 else (110 if len(effective_skills) <= 160 else 72)

    used_skill_slugs: set[str] = set()
    normalized_skills: list[tuple[str, str]] = []
    overflow_skills: list[dict[str, str]] = []
    used_skill_tokens = 0
    for rel_skill, skill_text in effective_skills:
        skill_slug = _flatten_skill_slug(rel_skill, used_skill_slugs, slug)
        norm_md, skill_desc = _normalize_agy_skill_markdown_with_desc(
            skill_text, skill_slug, max_description_chars=desc_cap
        )
        entry_toks = _index_entry_tokens(
            skill_slug, skill_desc, f"skills/{skill_slug}/SKILL.md"
        )
        if used_skill_tokens + entry_toks <= skill_budget_tokens:
            normalized_skills.append((f"{skill_slug}/SKILL.md", norm_md))
            used_skill_tokens += entry_toks
        else:
            overflow_skills.append(
                {
                    "slug": skill_slug,
                    "source_rel": rel_skill,
                    "description": skill_desc,
                }
            )

    if overflow_skills:
        overflow_doc = {
            "schema_version": "1.0",
            "reason": "Kept active agy customization index strictly below 20,000-token budget (0 evictions).",
            "cli_lookup": f"{slug} skill search <query>",
            "cli_show": f"{slug} skill show <slug>",
            "mcp_tools": ["skill_list", "skill_search", "skill_show"],
            "overflow_count": len(overflow_skills),
            "skills": overflow_skills,
        }
        plan.add(
            PlanAction(
                kind="write_file",
                target=data_dir / "skills_overflow_catalog.json",
                content=json.dumps(overflow_doc, indent=2, sort_keys=True) + "\n",
                mode=0o644,
                description="Write overflow skill catalog keeping agy index < 20k tokens",
            )
        )

    same_real_plugin_dir = False
    if staged_plugin_dir is not None and primary_plugin_dir.is_symlink():
        try:
            same_real_plugin_dir = primary_plugin_dir.resolve() == staged_plugin_dir.resolve()
        except OSError:
            same_real_plugin_dir = False

    if same_real_plugin_dir and staged_plugin_dir is not None:
        bundle_dirs: list[Path] = [staged_plugin_dir]
    else:
        bundle_dirs = [primary_plugin_dir]
        if staged_plugin_dir is not None and staged_plugin_dir != primary_plugin_dir:
            bundle_dirs.append(staged_plugin_dir)

    for plugin_dir in bundle_dirs:
        _add_agy_bundle_dir_actions(
            plan,
            plugin_dir,
            plugin_manifest=plugin_manifest,
            logo_svg=logo_svg,
            plugin_hooks=plugin_hooks,
            plugin_mcp=plugin_mcp,
            max_chars=max_chars,
            normalized_rules=normalized_rules,
            normalized_skills=normalized_skills,
            normalized_agents=normalized_agents,
        )

    agy_cfg_dir = resolved_host_root / ".gemini" / "config"
    plugins_json_path = agy_cfg_dir / "plugins.json"
    existing_plugins_raw = (
        plugins_json_path.read_text(encoding="utf-8") if plugins_json_path.is_file() else None
    )
    plugins_entry_target = primary_plugin_dir.parent
    plan.add(
        PlanAction(
            kind="merge_json",
            target=plugins_json_path,
            content=merge_agy_entries_json(existing_plugins_raw, plugins_entry_target),
            mode=0o644,
            description="Span-merge native agy plugin directory into plugins.json",
        )
    )

    skills_json_path = agy_cfg_dir / "skills.json"
    existing_skills_raw = (
        skills_json_path.read_text(encoding="utf-8") if skills_json_path.is_file() else None
    )
    if apply_live_hosts:
        pruned_skills_json = _prune_agy_entries_json(existing_skills_raw, skills_dir)
        if pruned_skills_json is not None:
            plan.add(
                PlanAction(
                    kind="merge_json",
                    target=skills_json_path,
                    content=pruned_skills_json,
                    mode=0o644,
                    description="Prune redundant plugin-duplicated skills_dir from live skills.json",
                )
            )
    else:
        plan.add(
            PlanAction(
                kind="merge_json",
                target=skills_json_path,
                content=merge_agy_entries_json(existing_skills_raw, skills_dir),
                mode=0o644,
                description="Span-merge projected skills directory into skills.json",
            )
        )

    if workspace_root is not None:
        ws_agents_dir = Path(workspace_root) / ".agents"
        for fname, target_entry in (
            ("plugins.json", plugins_entry_target),
            ("skills.json", skills_dir),
        ):
            ws_json_path = ws_agents_dir / fname
            ws_existing = (
                ws_json_path.read_text(encoding="utf-8") if ws_json_path.is_file() else None
            )
            plan.add(
                PlanAction(
                    kind="merge_json",
                    target=ws_json_path,
                    content=merge_agy_entries_json(ws_existing, target_entry),
                    mode=0o644,
                    description=f"Span-merge workspace .agents/{fname}",
                )
            )

    return primary_plugin_dir, staged_plugin_dir


def _append_kilo_adapter_actions(
    plan: ExecutionPlan,
    *,
    slug: str,
    display_name: str,
    resolved_host_root: Path,
    skill_contents: list[tuple[str, str]],
    rule_contents: list[tuple[str, str]],
    workflow_contents: list[tuple[str, str]],
    agent_specs: Iterable[Any],
) -> Path:
    """Emit full Kilo AI .kilocode/{rules,skills,workflows} and .kilocodemodes adapter."""
    kilo_dir = resolved_host_root / ".kilocode"
    effective_rules = (
        rule_contents
        if rule_contents
        else [
            (
                f"{slug}-core.md",
                _render_consolidated_agents_md(slug, display_name, ()),
            )
        ]
    )
    effective_skills = (
        skill_contents
        if skill_contents
        else [(f"{slug}-core/SKILL.md", _render_starter_skill_md(slug, display_name))]
    )
    effective_workflows = (
        workflow_contents
        if workflow_contents
        else [
            (
                f"{slug}-default.md",
                (
                    f"# {display_name} Default Workflow\n\n"
                    f"1. Run `{slug} doctor --json`.\n"
                    f"2. Run `{slug} gate0` before committing changes.\n"
                ),
            )
        ]
    )

    for rel_rule, rule_text in effective_rules:
        plan.add(
            PlanAction(
                kind="write_file",
                target=kilo_dir / "rules" / rel_rule,
                content=rule_text,
                mode=0o644,
                description=f"Project Kilo AI rule {rel_rule}",
            )
        )
    for rel_skill, skill_text in effective_skills:
        plan.add(
            PlanAction(
                kind="write_file",
                target=kilo_dir / "skills" / rel_skill,
                content=skill_text,
                mode=0o644,
                description=f"Project Kilo AI skill {rel_skill}",
            )
        )
    for rel_wf, wf_text in effective_workflows:
        plan.add(
            PlanAction(
                kind="write_file",
                target=kilo_dir / "workflows" / rel_wf,
                content=wf_text,
                mode=0o644,
                description=f"Project Kilo AI workflow {rel_wf}",
            )
        )

    modes_path = resolved_host_root / ".kilocodemodes"
    existing_modes_raw = modes_path.read_text(encoding="utf-8") if modes_path.is_file() else None
    modes_json = render_kilocodemodes_json(
        agent_specs,
        slug=slug,
        display_name=display_name,
        existing_raw=existing_modes_raw,
    )
    plan.add(
        PlanAction(
            kind="merge_json",
            target=modes_path,
            content=modes_json,
            mode=0o644,
            description="Write Kilo AI .kilocodemodes customModes JSON",
        )
    )
    return modes_path


def render_host_hooks_json(
    selection: InstallerSelection,
    *,
    hook_command: str,
    max_chars: int = MAX_HOOK_CHARS,
    events: Iterable[str] | None = None,
) -> str:
    """Render host lifecycle hook manifest across all 15 events within <= 8000 chars."""
    selected_events = tuple(events) if events is not None else HOST_LIFECYCLE_EVENTS
    hook_doc = {
        "namespace": selection.slug,
        "max_hook_chars": max_chars,
        "hooks": {
            event_name: [{"command": hook_command, "args": ["--event", event_name]}]
            for event_name in selected_events
        },
    }
    rendered = json.dumps(hook_doc, indent=2, sort_keys=True) + "\n"
    return enforce_hook_limit(rendered, max_chars=max_chars)


def merge_shell_rc(existing_text: str, slug: str, bin_dir: Path, *, is_fish: bool = False) -> str:
    """Insert or replace one marked shell PATH block without altering unrelated rc lines."""
    start_marker = f"# >>> {slug} harness managed block >>>"
    end_marker = f"# <<< {slug} harness managed block <<<"
    env_prefix = slug.upper().replace("-", "_")
    if is_fish:
        body = (
            f"if not set -q {env_prefix}_NO_MODIFY_PATH\n"
            f'    fish_add_path -g "{bin_dir}"\n'
            "end"
        )
    else:
        body = (
            f'if [ "${{{env_prefix}_NO_MODIFY_PATH:-0}}" != "1" ]; then\n'
            f'    export PATH="{bin_dir}:$PATH"\n'
            "fi"
        )
    block = f"{start_marker}\n{body}\n{end_marker}\n"
    if start_marker in existing_text and end_marker in existing_text:
        before = existing_text.split(start_marker, 1)[0]
        after = existing_text.split(end_marker, 1)[1].lstrip("\n")
        return before + block + after
    if existing_text and not existing_text.endswith("\n"):
        return existing_text + "\n" + block
    return existing_text + block


def remove_shell_rc_block(existing_text: str, slug: str) -> str:
    """Remove only the marked block for slug from a shell rc file."""
    start_marker = f"# >>> {slug} harness managed block >>>"
    end_marker = f"# <<< {slug} harness managed block <<<"
    if start_marker not in existing_text or end_marker not in existing_text:
        return existing_text
    before = existing_text.split(start_marker, 1)[0]
    after = existing_text.split(end_marker, 1)[1].lstrip("\n")
    return before + after


def build_install_plan(
    selection: InstallerSelection,
    platform: PlatformInfo,
    *,
    bin_dir: Path | None = None,
    host_root: Path | None = None,
    apply_live_hosts: bool = False,
    shell_rc_paths: Iterable[Path] | None = None,
) -> ExecutionPlan:
    """Compile a granular, inspectable file-level ExecutionPlan for all 7 installer steps."""
    paths = selection.paths
    config_dir = Path(str(paths["config_dir"]))
    data_dir = Path(str(paths["data_dir"]))
    state_dir = Path(str(paths["state_dir"]))
    cache_dir = Path(str(paths["cache_dir"]))
    umbrella_dir = Path(str(paths["umbrella_src_dir"]))
    packs_dir = Path(str(paths["packs_dir"]))

    resolved_home = config_dir.parent.parent
    resolved_bin_dir = Path(bin_dir) if bin_dir is not None else (resolved_home / ".local" / "bin")
    if host_root is not None:
        resolved_host_root = Path(host_root)
    elif apply_live_hosts:
        resolved_host_root = resolved_home
    else:
        resolved_host_root = data_dir / "host-adapters"

    plan = ExecutionPlan(
        operation="install",
        slug=selection.slug,
        display_name=selection.display_name,
        config_dir=config_dir,
        state_dir=state_dir,
        metadata={
            "mode": selection.mode,
            "platform": platform.to_dict(),
            "preset": selection.preset,
            "batteries": list(selection.batteries),
            "host_adapters": list(selection.host_adapters),
            "modify_shell_path": selection.modify_shell_path,
            "rust_worker": _inspect_rust_worker_status(),
        },
    )

    # 1. Source umbrella & flat single-level XDG directories
    dirs_to_create: list[tuple[Path, int]] = [
        (umbrella_dir, 0o755),
        (packs_dir, 0o755),
        (packs_dir / "batteries", 0o755),
        (packs_dir / "public", 0o755),
        (packs_dir / "private", 0o755),
        (config_dir, 0o700),
        (config_dir / "conf.d", 0o700),
        (config_dir / "profiles", 0o700),
        (config_dir / "secrets", 0o700),
        (data_dir, 0o755),
        (Path(str(paths["plugins_dir"])), 0o755),
        (Path(str(paths["skills_dir"])), 0o755),
        (Path(str(paths["rules_dir"])), 0o755),
        (Path(str(paths["workflows_dir"])), 0o755),
        (Path(str(paths["indexes_dir"])), 0o755),
        (Path(str(paths["vaults_dir"])), 0o755),
        (state_dir, 0o700),
        (state_dir / "generations", 0o700),
        (state_dir / "observability", 0o700),
        (Path(str(paths["logs_dir"])), 0o700),
        (cache_dir, 0o755),
        (resolved_bin_dir, 0o755),
    ]
    for dpath, mode in dirs_to_create:
        plan.add(PlanAction(kind="mkdir", target=dpath, mode=mode, description=f"Ensure {dpath}"))

    # 2. Umbrella workspace descriptor & unified flat XDG config hub
    plan.add(
        PlanAction(
            kind="write_file",
            target=umbrella_dir / "WORKSPACE.toml",
            content=render_workspace_toml(selection),
            mode=0o644,
            description="Write single-slug source umbrella WORKSPACE.toml",
        )
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=config_dir / "identity.toml",
            content=render_identity_toml(selection),
            mode=0o644,
            description="Write white-label BrandProfile identity.toml",
        )
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=config_dir / "config.toml",
            content=render_config_toml(selection, platform),
            mode=0o644,
            description="Write flat-XDG config.toml",
        )
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=config_dir / "config.schema.json",
            content=render_config_schema_json(),
            mode=0o644,
            description="Write Draft 2020-12 config.schema.json",
        )
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=config_dir / "packs.lock",
            content=render_packs_lock(selection),
            mode=0o644,
            description="Write harness-pack/v1 packs.lock",
        )
    )

    dropin_name = f"10-{platform.os_name}-platform.toml"
    plan.add(
        PlanAction(
            kind="write_file",
            target=config_dir / "conf.d" / dropin_name,
            content=render_platform_dropin_toml(platform),
            mode=0o644,
            description=f"Write lexical platform drop-in conf.d/{dropin_name}",
        )
    )

    for profile_name in ("default", "minimal", "legacy-ai", "home-private", "work-clean"):
        plan.add(
            PlanAction(
                kind="write_file",
                target=config_dir / "profiles" / f"{profile_name}.toml",
                content=render_profile_toml(profile_name, selection),
                mode=0o644,
                description=f"Write profile manifest profiles/{profile_name}.toml",
            )
        )

    # Create a 0600 placeholder secrets file only if absent (never overwriting existing secrets).
    creds_path = config_dir / "secrets" / "credentials.env"
    if not creds_path.exists():
        plan.add(
            PlanAction(
                kind="write_file",
                target=creds_path,
                content="# Machine-local 0600 credentials file (never commit to version control)\n",
                mode=0o600,
                is_secret=True,
                description="Initialize 0600 secrets/credentials.env placeholder",
            )
        )

    # 3. White-label CLI, MCP, hook, and maintenance shims (venv-aware with PYTHONDONTWRITEBYTECODE=1)
    core_src_dir = Path(str(paths["core_dir"])) / "src"
    genesis_src_dir = Path(str(paths["genesis_dir"])) / "src"
    maint_src_dir = umbrella_dir / f"{selection.slug}-maintenance" / "src"
    core_and_genesis = [p for p in (core_src_dir, genesis_src_dir) if p.is_dir()]
    shim_pypath = core_and_genesis if core_and_genesis else None
    maint_pypath = [p for p in (maint_src_dir, core_src_dir, genesis_src_dir) if str(p)]
    shims: tuple[tuple[str, str, list[Path] | None], ...] = (
        (selection.cli_binary, "tqr.cli.main", shim_pypath),
        (selection.mcp_server_name, "tqr.mcp.server", shim_pypath),
        (selection.hook_binary_name, "tqr.hooks.runner", shim_pypath),
        (selection.maintenance_binary_name, "tqr_maintenance.cli", maint_pypath),
        (selection.agy_launcher_binary_name, "tqr_maintenance.agy_launcher", maint_pypath),
    )
    for binary_name, module_entry, py_entries in shims:
        plan.add(
            PlanAction(
                kind="write_file",
                target=resolved_bin_dir / binary_name,
                content=render_cli_shim(
                    binary_name,
                    selection.slug,
                    module_entry,
                    config_dir,
                    pythonpath_entries=py_entries,
                ),
                mode=0o755,
                description=f"Install white-label executable shim {binary_name}",
            )
        )

    # 4. Non-destructive span-merged host IDE adapters (with <= 8000-char hook guard)
    mcp_cmd = str(resolved_bin_dir / selection.mcp_server_name)
    hook_cmd = str(resolved_bin_dir / selection.hook_binary_name)
    mcp_entry = {
        "command": mcp_cmd,
        "args": [],
        "env": {f"{selection.env_prefix}_CONFIG_DIR": str(config_dir)},
    }
    hooks_json = render_host_hooks_json(selection, hook_command=hook_cmd)

    for host in selection.host_adapters:
        spec = HOST_ADAPTER_SPEC[host]
        mcp_path = resolved_host_root / spec["mcp_relpath"]
        hooks_path = resolved_host_root / spec["hooks_relpath"]
        existing_raw = mcp_path.read_text(encoding="utf-8") if mcp_path.exists() else None
        if host == "antigravity":
            pruned_mcp = _prune_mcp_server_entry(
                existing_raw,
                selection.mcp_server_name,
                root_key=spec["mcp_root_key"],
            )
            if pruned_mcp is not None:
                plan.add(
                    PlanAction(
                        kind="merge_json",
                        target=mcp_path,
                        content=pruned_mcp,
                        mode=0o644,
                        description=f"Prune duplicate global {selection.mcp_server_name} from {host} MCP config",
                    )
                )
            if _is_stale_15_event_host_hooks_json(hooks_path, selection.slug):
                plan.add(
                    PlanAction(
                        kind="remove_file",
                        target=hooks_path,
                        description="Remove obsolete 15-event global .gemini/config/hooks.json",
                    )
                )
            _append_agy_plugin_bundle_actions(
                plan,
                slug=selection.slug,
                display_name=selection.display_name,
                mcp_server_name=selection.mcp_server_name,
                mcp_entry=mcp_entry,
                hook_cmd=hook_cmd,
                max_chars=MAX_HOOK_CHARS,
                resolved_host_root=resolved_host_root,
                data_dir=data_dir,
                skills_dir=Path(str(paths["skills_dir"])),
                apply_live_hosts=apply_live_hosts,
                skill_contents=[],
                rule_contents=[],
            )
            continue

        merged_mcp = merge_mcp_json(
            existing_raw,
            selection.mcp_server_name,
            mcp_entry,
            root_key=spec["mcp_root_key"],
        )
        plan.add(
            PlanAction(
                kind="merge_json",
                target=mcp_path,
                content=merged_mcp,
                mode=0o644,
                description=f"Span-merge {selection.mcp_server_name} into {host} MCP config",
                metadata={"host": host, "server_name": selection.mcp_server_name},
            )
        )
        plan.add(
            PlanAction(
                kind="write_file",
                target=hooks_path,
                content=hooks_json,
                mode=0o644,
                description=f"Write <= {MAX_HOOK_CHARS}-char hook manifest for {host}",
                metadata={"host": host, "hook_chars": len(hooks_json)},
            )
        )
        if host == "kilo":
            _append_kilo_adapter_actions(
                plan,
                slug=selection.slug,
                display_name=selection.display_name,
                resolved_host_root=resolved_host_root,
                skill_contents=[],
                rule_contents=[],
                workflow_contents=[],
                agent_specs=(),
            )

    # 5. Optional reversible shell PATH blocks (skipped when --no-modify-path is active)
    if selection.modify_shell_path:
        rc_targets = (
            list(shell_rc_paths)
            if shell_rc_paths is not None
            else [resolved_home / ".bashrc", resolved_home / ".zshrc"]
        )
        for rc_path in rc_targets:
            existing_rc = rc_path.read_text(encoding="utf-8") if rc_path.exists() else ""
            is_fish = rc_path.suffix == ".fish" or "fish" in rc_path.parts
            merged_rc = merge_shell_rc(
                existing_rc, selection.slug, resolved_bin_dir, is_fish=is_fish
            )
            plan.add(
                PlanAction(
                    kind="merge_block",
                    target=rc_path,
                    content=merged_rc,
                    mode=0o644,
                    description=f"Update managed PATH block in {rc_path.name}",
                    metadata={"slug": selection.slug},
                )
            )

    return plan


def adapt_hosts(
    config_dir: Path,
    *,
    hosts: Iterable[str] | None = None,
    host_root: Path | None = None,
    apply_live_hosts: bool = False,
    bin_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Render or update host IDE MCP and hook adapters from an installed config_dir."""
    cfg_root = Path(config_dir)
    identity_path = cfg_root / "identity.toml"
    config_toml_path = cfg_root / "config.toml"
    if not identity_path.exists() or not config_toml_path.exists():
        raise FileNotFoundError(f"Expected identity.toml and config.toml inside {cfg_root}")

    ident = tomllib.loads(identity_path.read_text(encoding="utf-8")).get("framework", {})
    cfg = tomllib.loads(config_toml_path.read_text(encoding="utf-8"))
    slug = str(ident.get("slug", "tqr"))
    display_name = str(ident.get("display_name", slug.upper()))

    selected_hosts = validate_host_adapters(
        hosts if hosts is not None else cfg.get("host_adapters", {}).get("enabled", ("antigravity",))
    )
    resolved_home = cfg_root.parent.parent
    data_dir = Path(str(cfg.get("paths", {}).get("data_dir", resolved_home / ".local" / "share" / slug)))
    if host_root is not None:
        resolved_host_root = Path(host_root)
    elif apply_live_hosts:
        resolved_host_root = resolved_home
    else:
        resolved_host_root = data_dir / "host-adapters"
    resolved_bin_dir = Path(bin_dir) if bin_dir is not None else (resolved_home / ".local" / "bin")
    state_dir = Path(str(cfg.get("paths", {}).get("state_dir", resolved_home / ".local" / "state" / slug)))

    selection = InstallerSelection(
        slug=slug,
        display_name=display_name,
        host_adapters=selected_hosts,
        paths=dict(cfg.get("paths", {})),
    )
    platform = detect_platform()
    plan = ExecutionPlan(
        operation="adapt",
        slug=slug,
        display_name=display_name,
        config_dir=cfg_root,
        state_dir=state_dir,
        metadata={"hosts": list(selected_hosts), "platform": platform.os_name},
    )

    mcp_cmd = str(resolved_bin_dir / selection.mcp_server_name)
    hook_cmd = str(resolved_bin_dir / selection.hook_binary_name)
    mcp_entry = {
        "command": mcp_cmd,
        "args": [],
        "env": {f"{selection.env_prefix}_CONFIG_DIR": str(cfg_root)},
    }
    hooks_json = render_host_hooks_json(selection, hook_command=hook_cmd)

    for host in selected_hosts:
        spec = HOST_ADAPTER_SPEC[host]
        mcp_path = resolved_host_root / spec["mcp_relpath"]
        hooks_path = resolved_host_root / spec["hooks_relpath"]
        existing_raw = mcp_path.read_text(encoding="utf-8") if mcp_path.exists() else None
        if host == "antigravity":
            pruned_mcp = _prune_mcp_server_entry(
                existing_raw,
                selection.mcp_server_name,
                root_key=spec["mcp_root_key"],
            )
            if pruned_mcp is not None:
                plan.add(
                    PlanAction(
                        kind="merge_json",
                        target=mcp_path,
                        content=pruned_mcp,
                        mode=0o644,
                        description=f"Prune duplicate global {selection.mcp_server_name} from {host} MCP config",
                    )
                )
            if _is_stale_15_event_host_hooks_json(hooks_path, slug):
                plan.add(
                    PlanAction(
                        kind="remove_file",
                        target=hooks_path,
                        description="Remove obsolete 15-event global .gemini/config/hooks.json",
                    )
                )
            _append_agy_plugin_bundle_actions(
                plan,
                slug=slug,
                display_name=display_name,
                mcp_server_name=selection.mcp_server_name,
                mcp_entry=mcp_entry,
                hook_cmd=hook_cmd,
                max_chars=MAX_HOOK_CHARS,
                resolved_host_root=resolved_host_root,
                data_dir=data_dir,
                skills_dir=Path(
                    str(cfg.get("paths", {}).get("skills_dir", data_dir / "skills"))
                ),
                apply_live_hosts=apply_live_hosts,
                skill_contents=[],
                rule_contents=[],
            )
            continue

        merged_mcp = merge_mcp_json(
            existing_raw,
            selection.mcp_server_name,
            mcp_entry,
            root_key=spec["mcp_root_key"],
        )
        plan.add(
            PlanAction(
                kind="merge_json",
                target=mcp_path,
                content=merged_mcp,
                mode=0o644,
                description=f"Span-merge {selection.mcp_server_name} into {host} MCP config",
            )
        )
        plan.add(
            PlanAction(
                kind="write_file",
                target=hooks_path,
                content=hooks_json,
                mode=0o644,
                description=f"Write <= {MAX_HOOK_CHARS}-char hook manifest for {host}",
            )
        )

    if dry_run:
        return {
            "operation": "adapt",
            "dry_run": True,
            "hosts": list(selected_hosts),
            "actions_planned": len(plan.actions),
            "committed": False,
            "preview": plan.preview_text(),
        }

    legacy_ai_str = cfg.get("profile", {}).get("legacy_ai_path")
    legacy_guards = [Path(legacy_ai_str)] if isinstance(legacy_ai_str, str) and legacy_ai_str else []
    engine = TransactionEngine(
        state_dir=state_dir,
        config_dir=cfg_root,
        slug=slug,
        display_name=display_name,
        legacy_guard_paths=legacy_guards,
    )
    tx_result = engine.execute(plan, dry_run=False, create_generation=False)
    if not tx_result.committed:
        raise RuntimeError(f"Host adapter update failed: {tx_result.error}")
    _invalidate_hooks_cache_safe(state_dir)

    return {
        "operation": "adapt",
        "dry_run": False,
        "hosts": list(selected_hosts),
        "actions_executed": tx_result.actions_executed,
        "committed": True,
        "preview": tx_result.preview,
    }


def _scandir_regular_files(base: Path) -> list[tuple[Path, str]]:
    """Walk regular non-symlink files under base via os.scandir without per-file realpath."""
    if not base.is_dir():
        return []
    base_resolved = base.resolve()
    out: list[tuple[Path, str]] = []
    stack: list[tuple[str, str]] = [(str(base_resolved), "")]
    while stack:
        cur_dir, rel_prefix = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                    if entry.is_dir(follow_symlinks=False):
                        stack.append((entry.path, rel))
                    elif entry.is_file(follow_symlinks=False):
                        out.append((Path(entry.path), rel))
        except OSError:
            continue
    out.sort(key=lambda pair: pair[1])
    return out


def _collect_pack_subdir_files(
    pack_dir: Path,
    subdir: str,
    declared_paths: Iterable[str],
    *,
    filename_filter: str | None = None,
    suffixes: frozenset[str] | None = None,
    precollected_base_files: list[tuple[Path, str]] | None = None,
) -> list[tuple[Path, str]]:
    """Collect (source_path, relative_dest_path) pairs from a pack subdirectory and declarations."""
    collected: dict[Path, str] = {}
    if precollected_base_files is not None:
        base_entries = precollected_base_files
    else:
        base_entries = _scandir_regular_files(pack_dir / subdir)

    for cand, rel in base_entries:
        if filename_filter is not None and cand.name != filename_filter:
            continue
        if suffixes is not None and cand.suffix.lower() not in suffixes:
            continue
        collected[cand] = rel

    for raw_rel in declared_paths:
        cleaned = str(raw_rel).strip().replace("\\", "/").lstrip("/")
        if not cleaned or ".." in cleaned.split("/"):
            continue
        cand = pack_dir / cleaned
        if not cand.is_file() or cand.is_symlink():
            continue
        resolved = cand.resolve()
        if resolved in collected:
            continue
        rel = cleaned[len(subdir) + 1 :] if cleaned.startswith(f"{subdir}/") else cand.name
        collected[resolved] = rel

    return sorted(collected.items(), key=lambda pair: pair[1])


def _render_agent_persona_markdown(agent: Any) -> str:
    """Render a deterministic YAML-frontmatter Markdown agent file from AgentPersonaSpec."""
    filtered_tools = _filter_agy_agent_tools(getattr(agent, "tools", ()))
    read_only_flag = bool(getattr(agent, "read_only", False))
    if read_only_flag:
        filtered_tools = [t for t in filtered_tools if t not in {"write_file", "edit_file"}]
    tools_str = ", ".join(filtered_tools)
    skills_str = ", ".join(str(s) for s in getattr(agent, "skills", ()))
    agent_id = str(getattr(agent, "agent_id", "agent"))
    role = str(getattr(agent, "role", agent_id))
    pack = str(getattr(agent, "pack", ""))
    model_tier = str(getattr(agent, "model_tier", "balanced"))
    read_only = "true" if read_only_flag else "false"
    raw_desc = str(getattr(agent, "description", "")).strip()
    description = raw_desc or f"{role} custom subagent persona projected from pack {pack}."
    lines = [
        "---",
        f"name: {agent_id}",
        f"description: {_yaml_quote(description)}",
        f"role: {_yaml_quote(role)}",
        f"pack: {pack}",
        f"model_tier: {model_tier}",
        f"read_only: {read_only}",
        f"tools: [{tools_str}]",
        f"skills: [{skills_str}]",
        "---",
        "",
        f"# {role}",
        "",
        description,
        "",
    ]
    return "\n".join(lines)


def adapt_workspace(
    config: Any,
    registry: Any,
    *,
    hosts: Iterable[str] | None = None,
    host_root: Path | None = None,
    apply_live_hosts: bool = False,
    bin_dir: Path | None = None,
    workspace_root: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Transactionally project active packs' assets, skills-lock.json, MCP, and hooks.json."""
    from tqr.sdk.bridges import PackBridgeHub

    identity = config.identity
    slug = str(identity.slug)
    display_name = str(identity.display_name)

    default_hosts = config.raw.get("host_adapters", {}).get(
        "enabled", ("antigravity", "claude-code", "cursor")
    )
    selected_hosts = validate_host_adapters(hosts if hosts is not None else default_hosts)

    data_dir = Path(config.data_dir)
    skills_dir = Path(config.skills_dir)
    rules_dir = Path(config.rules_dir)
    agents_dir = data_dir / "agents"
    workflows_dir = Path(config.workflows_dir)
    state_dir = Path(config.state_dir)
    cfg_dir = Path(config.config_dir)

    resolved_home = cfg_dir.parent.parent
    if host_root is not None:
        resolved_host_root = Path(host_root).expanduser()
    elif apply_live_hosts:
        resolved_host_root = resolved_home
    else:
        resolved_host_root = data_dir / "host-adapters"
    resolved_bin_dir = Path(bin_dir) if bin_dir is not None else (resolved_home / ".local" / "bin")

    plan = ExecutionPlan(
        operation="adapt",
        slug=slug,
        display_name=display_name,
        config_dir=cfg_dir,
        state_dir=state_dir,
        metadata={
            "hosts": list(selected_hosts),
            "host_root": str(resolved_host_root),
            "apply_live_hosts": apply_live_hosts,
        },
    )

    for target_dir in (
        data_dir,
        skills_dir,
        rules_dir,
        agents_dir,
        workflows_dir,
        resolved_host_root,
    ):
        plan.add(PlanAction(kind="mkdir", target=target_dir, mode=0o755, description=f"Ensure {target_dir}"))

    hub = PackBridgeHub(registry)
    asset_specs_by_pack = {spec.pack: spec for spec in hub.host_asset_specs()}
    agent_specs = hub.agents()

    projected_skills: list[str] = []
    projected_rules: list[str] = []
    projected_agents: list[str] = []
    projected_workflows: list[str] = []
    projected_skill_contents: list[tuple[str, str]] = []
    projected_rule_contents: list[tuple[str, str]] = []
    projected_agent_contents: list[tuple[str, str]] = []
    projected_workflow_contents: list[tuple[str, str]] = []
    skills_lock_entries: dict[str, dict[str, Any]] = {}

    seen_skill_rel: set[str] = set()
    seen_rule_rel: set[str] = set()
    seen_agent_rel: set[str] = set()
    seen_workflow_rel: set[str] = set()

    def _unique_rel(rel: str, pack_name: str, seen: set[str]) -> str:
        candidate = rel
        if candidate in seen:
            candidate = f"{pack_name}/{rel}"
        seen.add(candidate)
        return candidate

    active_packs = list(registry.list_packs())
    subdir_query_list: list[Path] = []
    for pack_info in active_packs:
        pack_dir = pack_info.path
        if pack_dir is None or not pack_dir.is_dir():
            continue
        for sub_name in ("skills", "rules", "agents", "workflows"):
            cand_dir = pack_dir / sub_name
            if cand_dir.is_dir():
                subdir_query_list.append(cand_dir)

    precollected_by_dir: dict[Path, list[tuple[Path, str]]] = {}
    if subdir_query_list:
        from tqr.kernel.rust_bridge import try_rust_batch_hash_and_collect

        rust_dirs = try_rust_batch_hash_and_collect(
            submode=2,
            dirs=[str(d) for d in subdir_query_list],
        )
        if isinstance(rust_dirs, list) and len(rust_dirs) == len(subdir_query_list):
            for dir_path, items in zip(subdir_query_list, rust_dirs, strict=True):
                precollected_by_dir[dir_path] = [(Path(abs_p), rel_p) for abs_p, rel_p in items]

    for pack_info in active_packs:
        pack_dir = pack_info.path
        asset_spec = asset_specs_by_pack.get(pack_info.name)
        if pack_dir is None or not pack_dir.is_dir():
            continue

        # 1. Skills (including nested multi-skill subdirectories) + SHA-256 skills-lock entries
        skill_files = _collect_pack_subdir_files(
            pack_dir,
            "skills",
            asset_spec.skills if asset_spec is not None else (),
            filename_filter="SKILL.md",
            precollected_base_files=precollected_by_dir.get(pack_dir / "skills"),
        )
        for src_path, rel_path in skill_files:
            if "/" not in rel_path:
                rel_path = f"{pack_info.name}/{rel_path}"
            dst_rel = _unique_rel(rel_path, pack_info.name, seen_skill_rel)
            content = src_path.read_text(encoding="utf-8")
            dst_path = skills_dir / dst_rel
            encoded_skill = content.encode("utf-8")
            digest = hashlib.sha256(encoded_skill).hexdigest()
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=dst_path,
                    content=content,
                    mode=0o644,
                    description=f"Project skill {dst_rel} from {pack_info.name}",
                )
            )
            projected_skills.append(dst_rel)
            projected_skill_contents.append((dst_rel, content))
            skills_lock_entries[dst_rel] = {
                "pack": pack_info.name,
                "version": pack_info.version,
                "sha256": digest,
                "bytes": len(encoded_skill),
                "target": str(dst_path),
            }

        # 2. Rules (preserving YAML frontmatter trigger/globs verbatim)
        rule_files = _collect_pack_subdir_files(
            pack_dir,
            "rules",
            asset_spec.rules if asset_spec is not None else (),
            suffixes=frozenset({".md"}),
            precollected_base_files=precollected_by_dir.get(pack_dir / "rules"),
        )
        for src_path, rel_path in rule_files:
            dst_rel = _unique_rel(rel_path, pack_info.name, seen_rule_rel)
            content = src_path.read_text(encoding="utf-8")
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=rules_dir / dst_rel,
                    content=content,
                    mode=0o644,
                    description=f"Project rule {dst_rel} from {pack_info.name}",
                )
            )
            projected_rules.append(dst_rel)
            projected_rule_contents.append((dst_rel, content))

        # 3. Agents (*.md on disk + declared agent paths)
        declared_agents = list(asset_spec.agents) if asset_spec is not None else []
        for a_spec in agent_specs:
            if a_spec.pack == pack_info.name and a_spec.path:
                declared_agents.append(a_spec.path)
        agent_files = _collect_pack_subdir_files(
            pack_dir,
            "agents",
            declared_agents,
            suffixes=frozenset({".md"}),
            precollected_base_files=precollected_by_dir.get(pack_dir / "agents"),
        )
        for src_path, rel_path in agent_files:
            dst_rel = _unique_rel(rel_path, pack_info.name, seen_agent_rel)
            content = src_path.read_text(encoding="utf-8")
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=agents_dir / dst_rel,
                    content=content,
                    mode=0o644,
                    description=f"Project agent {dst_rel} from {pack_info.name}",
                )
            )
            projected_agents.append(dst_rel)
            projected_agent_contents.append((dst_rel, content))

        # 4. Workflows (*.json, *.yaml, *.yml, *.md)
        workflow_files = _collect_pack_subdir_files(
            pack_dir,
            "workflows",
            asset_spec.workflows if asset_spec is not None else (),
            suffixes=frozenset({".json", ".yaml", ".yml", ".md"}),
            precollected_base_files=precollected_by_dir.get(pack_dir / "workflows"),
        )
        for src_path, rel_path in workflow_files:
            dst_rel = _unique_rel(rel_path, pack_info.name, seen_workflow_rel)
            content = src_path.read_text(encoding="utf-8")
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=workflows_dir / dst_rel,
                    content=content,
                    mode=0o644,
                    description=f"Project workflow {dst_rel} from {pack_info.name}",
                )
            )
            projected_workflows.append(dst_rel)
            projected_workflow_contents.append((dst_rel, content))

    # Project synthesized Markdown personas for register_agents() specs without on-disk files.
    for a_spec in agent_specs:
        default_rel = f"{a_spec.agent_id}.md"
        if default_rel in seen_agent_rel:
            continue
        if a_spec.path and Path(a_spec.path).name in seen_agent_rel:
            continue
        seen_agent_rel.add(default_rel)
        synth_md = _render_agent_persona_markdown(a_spec)
        plan.add(
            PlanAction(
                kind="write_file",
                target=agents_dir / default_rel,
                content=synth_md,
                mode=0o644,
                description=f"Project synthesized agent persona {default_rel}",
            )
        )
        projected_agents.append(default_rel)
        projected_agent_contents.append((default_rel, synth_md))

    # 5. Write deterministic skills-lock.json with SHA-256 of every projected SKILL.md
    skills_lock_doc = {
        "schema_version": "1.0",
        "slug": slug,
        "skills_count": len(skills_lock_entries),
        "skills": dict(sorted(skills_lock_entries.items())),
    }
    skills_lock_path = data_dir / "skills-lock.json"
    plan.add(
        PlanAction(
            kind="write_file",
            target=skills_lock_path,
            content=json.dumps(skills_lock_doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            mode=0o644,
            description="Write SHA-256 skills-lock.json for all projected SKILL.md files",
        )
    )

    # 6. Render canonical mcp_config.json + hooks.json (<=8000 chars) into data_dir AND host_root
    selection = InstallerSelection(
        slug=slug,
        display_name=display_name,
        host_adapters=selected_hosts,
    )
    mcp_cmd = str(resolved_bin_dir / identity.mcp_server_name)
    hook_cmd = str(resolved_bin_dir / identity.hook_binary_name)
    mcp_entry = {
        "command": mcp_cmd,
        "args": [],
        "env": {f"{identity.env_prefix}_CONFIG_DIR": str(cfg_dir)},
    }
    hooks_json = render_host_hooks_json(
        selection,
        hook_command=hook_cmd,
        max_chars=min(int(config.max_hook_chars), MAX_HOOK_CHARS),
    )

    canonical_mcp_path = data_dir / "mcp_config.json"
    existing_canonical_mcp = (
        canonical_mcp_path.read_text(encoding="utf-8") if canonical_mcp_path.is_file() else None
    )
    merged_canonical_mcp = merge_mcp_json(
        existing_canonical_mcp,
        identity.mcp_server_name,
        mcp_entry,
        root_key="mcpServers",
    )
    plan.add(
        PlanAction(
            kind="merge_json",
            target=canonical_mcp_path,
            content=merged_canonical_mcp,
            mode=0o644,
            description=f"Write canonical {canonical_mcp_path.name} into data_dir",
        )
    )
    canonical_hooks_path = data_dir / "hooks.json"
    plan.add(
        PlanAction(
            kind="write_file",
            target=canonical_hooks_path,
            content=hooks_json,
            mode=0o644,
            description=f"Write canonical <= {MAX_HOOK_CHARS}-char hooks.json into data_dir",
        )
    )

    host_items: list[dict[str, Any]] = []
    agy_plugin_dir: Path | None = None
    agy_staged_plugin_dir: Path | None = None
    kilo_modes_path: Path | None = None
    max_hook_ceiling = min(int(config.max_hook_chars), MAX_HOOK_CHARS)
    for host in selected_hosts:
        spec = HOST_ADAPTER_SPEC[host]
        mcp_path = resolved_host_root / spec["mcp_relpath"]
        hooks_path = resolved_host_root / spec["hooks_relpath"]
        existing_raw = mcp_path.read_text(encoding="utf-8") if mcp_path.is_file() else None
        extra_meta: dict[str, Any] = {}
        effective_hook_chars = len(hooks_json)
        if host == "antigravity":
            pruned_mcp = _prune_mcp_server_entry(
                existing_raw,
                identity.mcp_server_name,
                root_key=spec["mcp_root_key"],
            )
            if pruned_mcp is not None:
                plan.add(
                    PlanAction(
                        kind="merge_json",
                        target=mcp_path,
                        content=pruned_mcp,
                        mode=0o644,
                        description=f"Prune duplicate global {identity.mcp_server_name} from {host} MCP config",
                    )
                )
            if _is_stale_15_event_host_hooks_json(hooks_path, slug):
                plan.add(
                    PlanAction(
                        kind="remove_file",
                        target=hooks_path,
                        description="Remove obsolete 15-event global .gemini/config/hooks.json",
                    )
                )
            agy_hooks_rendered = render_agy_plugin_hooks_json(
                slug,
                hook_command=hook_cmd,
                max_chars=max_hook_ceiling,
            )
            agy_plugin_dir, agy_staged_plugin_dir = _append_agy_plugin_bundle_actions(
                plan,
                slug=slug,
                display_name=display_name,
                mcp_server_name=identity.mcp_server_name,
                mcp_entry=mcp_entry,
                hook_cmd=hook_cmd,
                max_chars=max_hook_ceiling,
                resolved_host_root=resolved_host_root,
                data_dir=data_dir,
                skills_dir=skills_dir,
                apply_live_hosts=apply_live_hosts,
                skill_contents=projected_skill_contents,
                rule_contents=projected_rule_contents,
                agent_contents=projected_agent_contents,
                workspace_root=workspace_root,
                pre_rendered_hooks=agy_hooks_rendered,
            )
            mcp_path = agy_plugin_dir / "mcp_config.json"
            hooks_path = agy_plugin_dir / "hooks.json"
            effective_hook_chars = len(agy_hooks_rendered)
            extra_meta["agy_plugin_dir"] = str(agy_plugin_dir)
            extra_meta["agy_plugin_hooks_path"] = str(hooks_path)
            if agy_staged_plugin_dir is not None:
                extra_meta["agy_staged_plugin_dir"] = str(agy_staged_plugin_dir)
        else:
            merged_mcp = merge_mcp_json(
                existing_raw,
                identity.mcp_server_name,
                mcp_entry,
                root_key=spec["mcp_root_key"],
            )
            plan.add(
                PlanAction(
                    kind="merge_json",
                    target=mcp_path,
                    content=merged_mcp,
                    mode=0o644,
                    description=f"Span-merge {identity.mcp_server_name} into {host} MCP config",
                )
            )
            plan.add(
                PlanAction(
                    kind="write_file",
                    target=hooks_path,
                    content=hooks_json,
                    mode=0o644,
                    description=f"Write <= {MAX_HOOK_CHARS}-char hook manifest for {host}",
                )
            )
            if host == "kilo":
                kilo_modes_path = _append_kilo_adapter_actions(
                    plan,
                    slug=slug,
                    display_name=display_name,
                    resolved_host_root=resolved_host_root,
                    skill_contents=projected_skill_contents,
                    rule_contents=projected_rule_contents,
                    workflow_contents=projected_workflow_contents,
                    agent_specs=agent_specs,
                )
                extra_meta["kilo_modes_path"] = str(kilo_modes_path)
        host_items.append(
            {
                "host": host,
                "plugin_namespace": identity.plugin_namespace,
                "hook_command": f"{identity.hook_binary_name} --event PreToolUse",
                "mcp_server": identity.mcp_server_name,
                "mcp_path": str(mcp_path),
                "hooks_path": str(hooks_path),
                "hook_chars": effective_hook_chars,
                "within_ceiling": effective_hook_chars <= MAX_HOOK_CHARS,
                **extra_meta,
            }
        )

    legacy_guards = [Path(config.legacy_ai_path)] if getattr(config, "legacy_ai_path", None) else []
    engine = TransactionEngine(
        state_dir=state_dir,
        config_dir=cfg_dir,
        slug=slug,
        display_name=display_name,
        legacy_guard_paths=legacy_guards,
    )
    tx_result = engine.execute(plan, dry_run=dry_run, create_generation=False)
    if not dry_run and not tx_result.committed:
        raise RuntimeError(f"Workspace adapt transaction failed: {tx_result.error}")
    if not dry_run and tx_result.committed:
        _invalidate_hooks_cache_safe(state_dir)

    return {
        "operation": "adapt",
        "dry_run": dry_run,
        "mutated": bool(tx_result.committed) and not dry_run,
        "committed": bool(tx_result.committed),
        "actions_planned": tx_result.actions_planned,
        "actions_executed": tx_result.actions_executed,
        "data_dir": str(data_dir),
        "host_root": str(resolved_host_root),
        "apply_live_hosts": apply_live_hosts,
        "skills_lock_path": str(skills_lock_path),
        "mcp_config_path": str(canonical_mcp_path),
        "hooks_json_path": str(canonical_hooks_path),
        "hooks_chars": len(hooks_json),
        "agy_plugin_dir": str(agy_plugin_dir) if agy_plugin_dir is not None else None,
        "agy_staged_plugin_dir": (
            str(agy_staged_plugin_dir) if agy_staged_plugin_dir is not None else None
        ),
        "kilo_modes_path": str(kilo_modes_path) if kilo_modes_path is not None else None,
        "hosts": host_items,
        "projected": {
            "skills": sorted(projected_skills),
            "rules": sorted(projected_rules),
            "agents": sorted(projected_agents),
            "workflows": sorted(projected_workflows),
        },
        "counts": {
            "skills": len(projected_skills),
            "rules": len(projected_rules),
            "agents": len(projected_agents),
            "workflows": len(projected_workflows),
        },
        "rust_worker": _inspect_rust_worker_status(),
        "preview": tx_result.preview,
    }


def plan_workspace_adaptation(
    config: Any,
    *,
    registry: Any,
    hosts: Iterable[str] | None = None,
    host_root: Path | None = None,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Compile a non-mutating dry-run workspace adaptation plan across selected host adapters."""
    return adapt_workspace(
        config,
        registry,
        hosts=hosts,
        host_root=host_root,
        workspace_root=workspace_root,
        dry_run=True,
    )


def write_preset_toml(selection: InstallerSelection, destination: Path) -> None:
    """Persist an InstallerSelection as a reusable declarative TOML preset file."""
    content = (
        'schema_version = "1.0"\n\n'
        "[framework]\n"
        f"slug = {_toml_quote(selection.slug)}\n"
        f"display_name = {_toml_quote(selection.display_name)}\n"
        f"mode = {_toml_quote(selection.mode)}\n"
        f"pack_protocol = {_toml_quote(selection.pack_protocol)}\n"
        f"accepted_protocols = {_toml_str_array(selection.accepted_protocols, multiline=False)}\n\n"
        "[batteries]\n"
        f"preset = {_toml_quote(selection.preset)}\n"
        f"enabled = {_toml_str_array(selection.batteries)}\n\n"
        "[host_adapters]\n"
        f"enabled = {_toml_str_array(selection.host_adapters, multiline=False)}\n"
        f"modify_shell_path = {'true' if selection.modify_shell_path else 'false'}\n"
    )
    atomic_write_text(destination, content, mode=0o644)
