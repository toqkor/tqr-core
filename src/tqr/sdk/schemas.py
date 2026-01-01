"""Typed frozen dataclass schemas, tolerant normalizers, and canonical helpers for harness-pack/v1.1."""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from tqr.kernel import get_kernel

MAX_HOOK_CHARS_LIMIT: int = 8000
PALACE_TUNNELS_SCHEMA_VERSION: str = "palace.tunnels/2.0"
VALID_CHAIN_MODALITIES: frozenset[str] = frozenset(
    {"universal", "usual", "possible", "desired"}
)


def _str_tuple(raw: Any) -> tuple[str, ...]:
    """Normalize a string or iterable of strings/dicts into an immutable string tuple."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else ()
    if isinstance(raw, Sequence):
        out: list[str] = []
        for item in raw:
            if isinstance(item, str):
                cleaned = item.strip()
                if cleaned:
                    out.append(cleaned)
            elif isinstance(item, Mapping):
                candidate = str(
                    item.get("path")
                    or item.get("id")
                    or item.get("name")
                    or item.get("skill")
                    or ""
                ).strip()
                if candidate:
                    out.append(candidate)
        return tuple(dict.fromkeys(out))
    return ()


def _as_mapping(raw: Any) -> Mapping[str, Any]:
    if isinstance(raw, Mapping):
        return raw
    if hasattr(raw, "to_dict") and callable(raw.to_dict):
        res = raw.to_dict()
        if isinstance(res, Mapping):
            return res
    raise TypeError(f"Expected a mapping or schema instance, got {type(raw).__name__}")


def _clean_relpath(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    return cleaned


# ---------------------------------------------------------------------------
# Shared Canonical Helpers (Zero Cross-Pack Algorithmic Drift)
# ---------------------------------------------------------------------------


def canonical_merkle_root(leaves: Sequence[str]) -> str:
    """Compute canonical binary SHA-256 Merkle root via the active dual-kernel."""
    return get_kernel().merkle_root(leaves)


def canonical_ast_cyclomatic(source_or_node: str | ast.AST) -> int:
    """Compute canonical McCabe cyclomatic complexity over Python source or AST node.

    Formula:
        1 + branching statements (If, For, AsyncFor, While, ExceptHandler, With,
          AsyncWith, IfExp) + boolean short-circuits (len(values) - 1)
          + comprehension filter clauses (len(ifs)) + match_case branches.
    """
    node: ast.AST = (
        ast.parse(source_or_node) if isinstance(source_or_node, str) else source_or_node
    )
    complexity = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.ExceptHandler,
                ast.With,
                ast.AsyncWith,
                ast.IfExp,
            ),
        ):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            complexity += len(child.ifs)
        elif isinstance(child, ast.match_case):
            complexity += 1
    return complexity


# ---------------------------------------------------------------------------
# v1 Hookspec Schemas (10 Core Microkernel Extension Points)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CliCommandSpec:
    """Typed descriptor for a CLI subcommand registered by a pack."""

    name: str
    pack: str = ""
    help: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("CliCommandSpec.name must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "pack": self.pack, "help": self.help}


@dataclass(frozen=True, slots=True)
class McpToolSpec:
    """Typed descriptor for an MCP JSON-RPC tool registered by a pack."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    source: str = "pack"
    has_handler: bool = False

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("McpToolSpec.name must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": dict(self.input_schema),
            "source": self.source,
            "has_handler": self.has_handler,
        }


@dataclass(frozen=True, slots=True)
class FastApiRouterSpec:
    """Typed descriptor for a dynamically mounted pack FastAPI router."""

    pack: str
    prefix: str = ""
    routes_count: int = 0

    def __post_init__(self) -> None:
        if not self.pack.strip():
            raise ValueError("FastApiRouterSpec.pack must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack": self.pack,
            "prefix": self.prefix,
            "routes_count": self.routes_count,
        }


@dataclass(frozen=True, slots=True)
class WorkbenchViewSpec:
    """Typed descriptor for a Workbench UI tab contributed by a pack."""

    id: str
    label: str
    route: str = ""
    endpoint: str = ""
    pack: str = ""
    source: str = "pack"

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("WorkbenchViewSpec.id must be non-empty")
        if not self.label.strip():
            raise ValueError("WorkbenchViewSpec.label must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "route": self.route,
            "endpoint": self.endpoint,
            "pack": self.pack,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class Gate0RuleSpec:
    """Typed descriptor for a Gate-0 regex or callable rule registered by a pack."""

    rule_id: str
    message: str = ""
    pattern: str = ""
    severity: str = "HIGH"
    is_callable: bool = False

    def __post_init__(self) -> None:
        if not self.rule_id.strip():
            raise ValueError("Gate0RuleSpec.rule_id must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "message": self.message,
            "pattern": self.pattern,
            "severity": self.severity,
            "is_callable": self.is_callable,
        }


@dataclass(frozen=True, slots=True)
class HostAssetSpec:
    """Canonical host IDE asset bundle descriptor (skills, rules, agents, workflows, hooks)."""

    pack: str
    tier: str = "public"
    skills: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    agents: tuple[str, ...] = ()
    workflows: tuple[str, ...] = ()
    hooks: tuple[str, ...] = ()
    max_hook_chars: int = MAX_HOOK_CHARS_LIMIT

    def __post_init__(self) -> None:
        if not self.pack.strip():
            raise ValueError("HostAssetSpec.pack must be non-empty")
        if not (1 <= self.max_hook_chars <= MAX_HOOK_CHARS_LIMIT):
            raise ValueError(
                f"HostAssetSpec.max_hook_chars must be in 1..{MAX_HOOK_CHARS_LIMIT}, "
                f"got {self.max_hook_chars}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack": self.pack,
            "tier": self.tier,
            "skills": list(self.skills),
            "rules": list(self.rules),
            "agents": list(self.agents),
            "workflows": list(self.workflows),
            "hooks": list(self.hooks),
            "max_hook_chars": self.max_hook_chars,
        }


@dataclass(frozen=True, slots=True)
class DataVaultSpec:
    """Canonical pack-owned data vault descriptor with mandatory relative_path."""

    vault_id: str
    relative_path: str
    pack: str = ""
    tier: str = "public"
    read_only: bool = True
    engine: str = "filesystem"
    description: str = ""

    def __post_init__(self) -> None:
        if not self.vault_id.strip():
            raise ValueError("DataVaultSpec.vault_id must be non-empty")
        cleaned = _clean_relpath(self.relative_path)
        if not cleaned:
            raise ValueError("DataVaultSpec.relative_path is mandatory and must be non-empty")
        parts = [part for part in cleaned.split("/") if part]
        if ".." in parts:
            raise ValueError(
                f"DataVaultSpec.relative_path must not contain parent traversal: {self.relative_path!r}"
            )
        object.__setattr__(self, "relative_path", cleaned)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vault_id": self.vault_id,
            "relative_path": self.relative_path,
            "pack": self.pack,
            "tier": self.tier,
            "read_only": self.read_only,
            "engine": self.engine,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class PalaceTunnelSpec:
    """Canonical cross-domain Palace Tunnel descriptor supporting palace.tunnels/2.0 metadata."""

    id: str
    type: str = "conceptual_bridge"
    hall: str = ""
    domain_a: str = ""
    domain_b: str = ""
    weight: float = 1.0
    bidirectional: bool = True
    corpus_lending: bool = False
    boundary_object: str = ""
    node_a: str = ""
    node_b: str = ""
    schema_version: str = PALACE_TUNNELS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("PalaceTunnelSpec.id must be non-empty")
        if self.weight < 0.0:
            raise ValueError(f"PalaceTunnelSpec.weight must be non-negative, got {self.weight}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "hall": self.hall,
            "domain_a": self.domain_a,
            "domain_b": self.domain_b,
            "weight": self.weight,
            "bidirectional": self.bidirectional,
            "corpus_lending": self.corpus_lending,
            "boundary_object": self.boundary_object,
            "node_a": self.node_a,
            "node_b": self.node_b,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True, slots=True)
class PalaceWingSpec:
    """Canonical knowledge palace wing descriptor with typed 2.0 tunnels."""

    id: str
    title: str
    domain: str = ""
    halls: tuple[str, ...] = ()
    tunnels: tuple[PalaceTunnelSpec, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("PalaceWingSpec.id must be non-empty")
        if not self.title.strip():
            raise ValueError("PalaceWingSpec.title must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "domain": self.domain,
            "halls": list(self.halls),
            "tunnels": [tunnel.to_dict() for tunnel in self.tunnels],
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class FactoryLineSpec:
    """Canonical Open Factory Spec (ofs/v1) production line descriptor."""

    line_id: str
    pack: str = ""
    factory_spec: str = "factory.yaml"
    stages: tuple[str, ...] = ()
    archetype: str = "generic"
    ofs_version: str = "ofs/v1"
    wire_protocol: str = "harness-pack/v1.1"
    private_quarantined: bool = False
    allow_public_release: bool = True

    def __post_init__(self) -> None:
        if not self.line_id.strip():
            raise ValueError("FactoryLineSpec.line_id must be non-empty")
        if self.private_quarantined and self.allow_public_release:
            raise ValueError(
                f"FactoryLineSpec {self.line_id!r} cannot combine "
                "private_quarantined=True with allow_public_release=True"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_id": self.line_id,
            "pack": self.pack,
            "factory_spec": self.factory_spec,
            "stages": list(self.stages),
            "archetype": self.archetype,
            "ofs_version": self.ofs_version,
            "wire_protocol": self.wire_protocol,
            "private_quarantined": self.private_quarantined,
            "allow_public_release": self.allow_public_release,
        }


@dataclass(frozen=True, slots=True)
class WorkflowFormulaSpec:
    """Canonical declarative workflow formula descriptor."""

    id: str
    pack: str = ""
    title: str = ""
    stages: tuple[str, ...] = ()
    spec_path: str = ""
    description: str = ""

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("WorkflowFormulaSpec.id must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "pack": self.pack,
            "title": self.title,
            "stages": list(self.stages),
            "spec_path": self.spec_path,
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# v1.1 Additive Hookspec Schemas (8 New Extension Points)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AgentPersonaSpec:
    """Typed descriptor for a custom subagent persona (`agents/*.md`)."""

    agent_id: str
    role: str = ""
    pack: str = ""
    path: str = ""
    model_tier: str = "balanced"
    read_only: bool = False
    tools: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.agent_id.strip():
            raise ValueError("AgentPersonaSpec.agent_id must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "pack": self.pack,
            "path": self.path,
            "model_tier": self.model_tier,
            "read_only": self.read_only,
            "tools": list(self.tools),
            "skills": list(self.skills),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class SkillChainSpec:
    """Typed descriptor for a multi-skill workflow chain."""

    chain_id: str
    skills: tuple[str, ...] = ()
    pack: str = ""
    modality: str = "usual"
    terminal_skill: str = ""
    trigger_keywords: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.chain_id.strip():
            raise ValueError("SkillChainSpec.chain_id must be non-empty")
        if self.modality not in VALID_CHAIN_MODALITIES:
            raise ValueError(
                f"SkillChainSpec.modality {self.modality!r} not in {sorted(VALID_CHAIN_MODALITIES)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "skills": list(self.skills),
            "pack": self.pack,
            "modality": self.modality,
            "terminal_skill": self.terminal_skill,
            "trigger_keywords": list(self.trigger_keywords),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class PreToolMiddlewareSpec:
    """Typed descriptor for a pack-provided PreToolUse/lifecycle middleware hook."""

    middleware_id: str
    pack: str = ""
    priority: int = 100
    events: tuple[str, ...] = ("PreToolUse",)
    tools: tuple[str, ...] = ()
    handler: Callable[..., Any] | None = None
    description: str = ""

    def __post_init__(self) -> None:
        if not self.middleware_id.strip():
            raise ValueError("PreToolMiddlewareSpec.middleware_id must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "middleware_id": self.middleware_id,
            "pack": self.pack,
            "priority": self.priority,
            "events": list(self.events),
            "tools": list(self.tools),
            "has_handler": callable(self.handler),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class PostToolVerifierSpec:
    """Typed descriptor for a pack-provided PostToolUse syntax or invariant verifier."""

    verifier_id: str
    pack: str = ""
    extensions: tuple[str, ...] = ()
    priority: int = 100
    handler: Callable[..., Any] | None = None
    description: str = ""

    def __post_init__(self) -> None:
        if not self.verifier_id.strip():
            raise ValueError("PostToolVerifierSpec.verifier_id must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "verifier_id": self.verifier_id,
            "pack": self.pack,
            "extensions": list(self.extensions),
            "priority": self.priority,
            "has_handler": callable(self.handler),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class SecurityProfileSpec:
    """Typed descriptor for a pack security posture and invariant profile."""

    profile_id: str
    pack: str = ""
    invariant_count: int = 0
    fail_closed: bool = True
    max_hook_chars: int = MAX_HOOK_CHARS_LIMIT
    rules: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.profile_id.strip():
            raise ValueError("SecurityProfileSpec.profile_id must be non-empty")
        if self.invariant_count < 0:
            raise ValueError("SecurityProfileSpec.invariant_count must be non-negative")
        if not (1 <= self.max_hook_chars <= MAX_HOOK_CHARS_LIMIT):
            raise ValueError(
                f"SecurityProfileSpec.max_hook_chars must be in 1..{MAX_HOOK_CHARS_LIMIT}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "pack": self.pack,
            "invariant_count": self.invariant_count,
            "fail_closed": self.fail_closed,
            "max_hook_chars": self.max_hook_chars,
            "rules": list(self.rules),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class CommandAdvisorEntry:
    """Typed entry for curated CLI commands and runtime quarantine replacements."""

    command_id: str
    command: str
    pack: str = ""
    category: str = "general"
    quarantined: bool = False
    replacement: str = ""
    tags: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.command_id.strip():
            raise ValueError("CommandAdvisorEntry.command_id must be non-empty")
        if not self.command.strip():
            raise ValueError("CommandAdvisorEntry.command must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "command_id": self.command_id,
            "command": self.command,
            "pack": self.pack,
            "category": self.category,
            "quarantined": self.quarantined,
            "replacement": self.replacement,
            "tags": list(self.tags),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class OrgTopologySpec:
    """Typed descriptor for multi-agent organizational guilds, councils, and veto roles."""

    org_id: str
    pack: str = ""
    guilds: tuple[str, ...] = ()
    councils: tuple[str, ...] = ()
    max_span_of_control: int = 7
    veto_roles: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.org_id.strip():
            raise ValueError("OrgTopologySpec.org_id must be non-empty")
        if self.max_span_of_control < 1:
            raise ValueError("OrgTopologySpec.max_span_of_control must be >= 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "org_id": self.org_id,
            "pack": self.pack,
            "guilds": list(self.guilds),
            "councils": list(self.councils),
            "max_span_of_control": self.max_span_of_control,
            "veto_roles": list(self.veto_roles),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class McpResourceSpec:
    """Typed descriptor for a read-only or dynamic MCP resource URI."""

    uri: str
    name: str
    pack: str = ""
    mime_type: str = "text/plain"
    read_only: bool = True
    description: str = ""

    def __post_init__(self) -> None:
        if not self.uri.strip():
            raise ValueError("McpResourceSpec.uri must be non-empty")
        if not self.name.strip():
            raise ValueError("McpResourceSpec.name must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.name,
            "pack": self.pack,
            "mimeType": self.mime_type,
            "mime_type": self.mime_type,
            "read_only": self.read_only,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class ContextCodecSpec:
    """Typed descriptor for an opaque context codec mounted dynamically via PackGateway."""

    codec_id: str
    name: str = ""
    pack: str = ""
    version: str = "1.0"
    media_type: str = "text/plain"
    extensions: tuple[str, ...] = ()
    encode: Callable[..., Any] | None = None
    decode: Callable[..., Any] | None = None
    verify: Callable[..., Any] | None = None
    normalize: Callable[..., Any] | None = None
    description: str = ""

    def __post_init__(self) -> None:
        if not self.codec_id.strip():
            raise ValueError("ContextCodecSpec.codec_id must be non-empty")
        if not self.name.strip():
            object.__setattr__(self, "name", self.codec_id)

    def capabilities(self) -> list[str]:
        ops: list[str] = []
        if callable(self.encode):
            ops.append("encode")
        if callable(self.decode):
            ops.append("decode")
        if callable(self.verify):
            ops.append("verify")
        if callable(self.normalize):
            ops.append("normalize")
        return ops

    def to_dict(self) -> dict[str, Any]:
        return {
            "codec_id": self.codec_id,
            "name": self.name,
            "pack": self.pack,
            "version": self.version,
            "media_type": self.media_type,
            "extensions": list(self.extensions),
            "capabilities": self.capabilities(),
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# Tolerant Normalizers (v1 Backward-Compatible -> Canonical v1.1 Dataclasses)
# ---------------------------------------------------------------------------


def normalize_cli_command(raw: Any, *, default_pack: str = "") -> CliCommandSpec:
    """Normalize a string or mapping into CliCommandSpec."""
    if isinstance(raw, CliCommandSpec):
        return raw
    if isinstance(raw, str):
        return CliCommandSpec(name=raw.strip(), pack=default_pack)
    data = _as_mapping(raw)
    return CliCommandSpec(
        name=str(data.get("name") or data.get("command") or "").strip(),
        pack=str(data.get("pack") or default_pack).strip(),
        help=str(data.get("help") or data.get("description") or ""),
    )


def normalize_mcp_tool(raw: Any, *, default_source: str = "pack") -> McpToolSpec:
    """Normalize a dict or tool object into McpToolSpec."""
    if isinstance(raw, McpToolSpec):
        return raw
    if isinstance(raw, Mapping):
        schema_raw = raw.get("inputSchema") or raw.get("input_schema") or {}
        schema = dict(schema_raw) if isinstance(schema_raw, Mapping) else {}
        return McpToolSpec(
            name=str(raw.get("name") or "").strip(),
            description=str(raw.get("description") or ""),
            input_schema=schema,
            source=str(raw.get("source") or raw.get("pack") or default_source),
            has_handler=callable(raw.get("handler")),
        )
    name = str(getattr(raw, "name", "")).strip()
    schema_obj = getattr(raw, "inputSchema", None) or getattr(raw, "input_schema", None) or {}
    schema = dict(schema_obj) if isinstance(schema_obj, Mapping) else {}
    return McpToolSpec(
        name=name,
        description=str(getattr(raw, "description", "")),
        input_schema=schema,
        source=str(getattr(raw, "source", default_source)),
        has_handler=callable(getattr(raw, "handler", None)) or callable(raw),
    )


def normalize_fastapi_router(raw: Any) -> FastApiRouterSpec:
    """Normalize a `(pack, router)` tuple, dict, or APIRouter into FastApiRouterSpec."""
    if isinstance(raw, FastApiRouterSpec):
        return raw
    if isinstance(raw, tuple) and len(raw) == 2 and isinstance(raw[0], str):
        routes = getattr(raw[1], "routes", ())
        prefix = str(getattr(raw[1], "prefix", ""))
        return FastApiRouterSpec(pack=raw[0].strip(), prefix=prefix, routes_count=len(routes))
    if isinstance(raw, Mapping):
        router_obj = raw.get("router")
        routes = getattr(router_obj, "routes", ()) if router_obj is not None else ()
        pack = str(raw.get("pack") or raw.get("pack_name") or raw.get("name") or "").strip()
        prefix = str(raw.get("prefix") or getattr(router_obj, "prefix", "") or "")
        count = int(raw.get("routes_count", len(routes)))
        return FastApiRouterSpec(pack=pack, prefix=prefix, routes_count=count)
    pack_attr = str(getattr(raw, "pack_name", "") or "").strip()
    prefix_attr = str(getattr(raw, "prefix", "") or "")
    if not pack_attr and prefix_attr:
        parts = [p for p in prefix_attr.strip("/").split("/") if p]
        pack_attr = parts[-1] if parts else "pack"
    routes_attr = getattr(raw, "routes", ())
    return FastApiRouterSpec(
        pack=pack_attr or "pack",
        prefix=prefix_attr,
        routes_count=len(routes_attr),
    )


def normalize_workbench_view(raw: Any) -> WorkbenchViewSpec:
    """Normalize a Workbench UI view descriptor into WorkbenchViewSpec."""
    if isinstance(raw, WorkbenchViewSpec):
        return raw
    data = _as_mapping(raw)
    vid = str(data.get("id") or data.get("view_id") or "").strip()
    label = str(data.get("label") or data.get("title") or vid).strip()
    return WorkbenchViewSpec(
        id=vid,
        label=label,
        route=str(data.get("route") or ""),
        endpoint=str(data.get("endpoint") or ""),
        pack=str(data.get("pack") or ""),
        source=str(data.get("source") or data.get("pack") or "pack"),
    )


def normalize_gate0_rule(raw: Any) -> Gate0RuleSpec:
    """Normalize a callable or mapping Gate-0 rule into Gate0RuleSpec."""
    if isinstance(raw, Gate0RuleSpec):
        return raw
    if callable(raw):
        name = str(getattr(raw, "__name__", "callable_rule")).strip() or "callable_rule"
        return Gate0RuleSpec(
            rule_id=name.upper(),
            message=str(getattr(raw, "__doc__", "") or "Dynamic callable Gate-0 rule").splitlines()[0].strip(),
            is_callable=True,
        )
    data = _as_mapping(raw)
    pat = data.get("pattern", "")
    pat_str = pat.pattern if hasattr(pat, "pattern") else str(pat)
    return Gate0RuleSpec(
        rule_id=str(data.get("rule_id") or data.get("id") or "PACK_CUSTOM_RULE").strip(),
        message=str(data.get("message") or ""),
        pattern=pat_str,
        severity=str(data.get("severity") or "HIGH").upper(),
        is_callable=False,
    )


def normalize_host_asset(raw: Any, *, default_pack: str = "") -> HostAssetSpec:
    """Normalize any v1/v1.1 host-asset payload (dict-list, str-list, or battery key)."""
    if isinstance(raw, HostAssetSpec):
        return raw
    data = _as_mapping(raw)
    pack_name = str(
        data.get("pack") or data.get("battery") or data.get("name") or default_pack
    ).strip()
    tier = str(data.get("tier") or ("battery" if "battery" in data else "public")).strip()
    max_chars_raw = data.get("max_hook_chars", MAX_HOOK_CHARS_LIMIT)
    max_chars = int(max_chars_raw) if isinstance(max_chars_raw, int) else MAX_HOOK_CHARS_LIMIT
    return HostAssetSpec(
        pack=pack_name,
        tier=tier,
        skills=_str_tuple(data.get("skills")),
        rules=_str_tuple(data.get("rules")),
        agents=_str_tuple(data.get("agents")),
        workflows=_str_tuple(data.get("workflows")),
        hooks=_str_tuple(data.get("hooks")),
        max_hook_chars=max_chars,
    )


def normalize_data_vault(raw: Any, *, default_pack: str = "") -> DataVaultSpec:
    """Normalize v1/v1.1 data vault descriptors, enforcing mandatory relative_path."""
    if isinstance(raw, DataVaultSpec):
        return raw
    data = _as_mapping(raw)
    vault_id = str(data.get("vault_id") or data.get("id") or data.get("name") or "").strip()
    rel_path = str(
        data.get("relative_path") or data.get("storage_root") or data.get("path") or ""
    ).strip()
    pack_name = str(data.get("pack") or default_pack).strip()
    tier = str(data.get("tier") or "public").strip()

    if "read_only" in data:
        read_only = bool(data["read_only"])
    elif "read_only_default" in data:
        read_only = bool(data["read_only_default"])
    elif "read_only_cold_archive" in data:
        read_only = bool(data["read_only_cold_archive"])
    else:
        mode_text = str(data.get("mode") or data.get("access_mode") or "read-only").lower()
        read_only = mode_text in {"read-only", "readonly", "ro", "r"}

    engine = str(data.get("engine") or data.get("backend") or "filesystem").strip()
    return DataVaultSpec(
        vault_id=vault_id,
        relative_path=rel_path,
        pack=pack_name,
        tier=tier,
        read_only=read_only,
        engine=engine,
        description=str(data.get("description") or ""),
    )


def normalize_palace_tunnel(raw: Any, *, default_domain_a: str = "") -> PalaceTunnelSpec:
    """Normalize string or 2.0 dict tunnel metadata into PalaceTunnelSpec."""
    if isinstance(raw, PalaceTunnelSpec):
        return raw
    if isinstance(raw, str):
        target = raw.strip()
        tid = f"{default_domain_a}->{target}" if default_domain_a else target
        return PalaceTunnelSpec(
            id=tid,
            domain_a=default_domain_a,
            domain_b=target,
        )
    data = _as_mapping(raw)
    domain_a = str(
        data.get("domain_a")
        or data.get("source")
        or data.get("from_domain")
        or data.get("from_wing")
        or default_domain_a
    ).strip()
    domain_b = str(
        data.get("domain_b")
        or data.get("target")
        or data.get("to_domain")
        or data.get("to_wing")
        or ""
    ).strip()
    tunnel_id = str(
        data.get("id") or data.get("tunnel_id") or (f"{domain_a}->{domain_b}" if domain_b else "")
    ).strip()
    raw_weight = data.get("weight", 1.0)
    weight = float(raw_weight) if isinstance(raw_weight, (int, float)) else 1.0
    return PalaceTunnelSpec(
        id=tunnel_id,
        type=str(data.get("type") or data.get("tunnel_type") or data.get("kind") or "conceptual_bridge").strip(),
        hall=str(data.get("hall") or "").strip(),
        domain_a=domain_a,
        domain_b=domain_b,
        weight=weight,
        bidirectional=bool(data.get("bidirectional", True)),
        corpus_lending=bool(data.get("corpus_lending", False)),
        boundary_object=str(data.get("boundary_object") or "").strip(),
        node_a=str(data.get("node_a") or "").strip(),
        node_b=str(data.get("node_b") or "").strip(),
        schema_version=str(data.get("schema_version") or PALACE_TUNNELS_SCHEMA_VERSION),
    )


def normalize_palace_wing(raw: Any, *, default_domain: str = "") -> PalaceWingSpec:
    """Normalize v1/v1.1 palace wing descriptor and nested tunnels into PalaceWingSpec."""
    if isinstance(raw, PalaceWingSpec):
        return raw
    data = _as_mapping(raw)
    wing_id = str(data.get("id") or data.get("wing_id") or "").strip()
    title = str(data.get("title") or data.get("name") or wing_id).strip()
    domain = str(data.get("domain") or data.get("pack") or default_domain or wing_id).strip()
    raw_tunnels = data.get("tunnels", ())
    tunnels: list[PalaceTunnelSpec] = []
    if isinstance(raw_tunnels, Sequence) and not isinstance(raw_tunnels, str):
        for item in raw_tunnels:
            tunnels.append(normalize_palace_tunnel(item, default_domain_a=domain))
    return PalaceWingSpec(
        id=wing_id,
        title=title,
        domain=domain,
        halls=_str_tuple(data.get("halls")),
        tunnels=tuple(tunnels),
        description=str(data.get("description") or ""),
    )


def normalize_factory_line(raw: Any, *, default_pack: str = "") -> FactoryLineSpec:
    """Normalize v1/v1.1 Open Factory Spec line descriptors into FactoryLineSpec."""
    if isinstance(raw, FactoryLineSpec):
        return raw
    data = _as_mapping(raw)
    line_id = str(data.get("line_id") or data.get("id") or data.get("name") or "").strip()
    pack = str(data.get("pack") or data.get("source") or default_pack).strip()
    factory_spec = str(data.get("factory_spec") or data.get("spec") or "factory.yaml").strip()
    raw_ofs = str(data.get("ofs_version") or data.get("api_version") or "ofs/v1").strip()
    ofs_version = "ofs/v1" if raw_ofs in {"1.0", "ofs/v1"} else raw_ofs
    private_q = bool(data.get("private_quarantined", False))
    allow_pub = bool(data.get("allow_public_release", not private_q))
    return FactoryLineSpec(
        line_id=line_id,
        pack=pack,
        factory_spec=factory_spec,
        stages=_str_tuple(data.get("stages")),
        archetype=str(data.get("archetype") or "generic").strip(),
        ofs_version=ofs_version,
        wire_protocol=str(data.get("wire_protocol") or "harness-pack/v1.1").strip(),
        private_quarantined=private_q,
        allow_public_release=allow_pub,
    )


def normalize_workflow_formula(raw: Any, *, default_pack: str = "") -> WorkflowFormulaSpec:
    """Normalize declarative workflow descriptors into WorkflowFormulaSpec."""
    if isinstance(raw, WorkflowFormulaSpec):
        return raw
    data = _as_mapping(raw)
    wf_id = str(data.get("id") or data.get("workflow_id") or data.get("name") or "").strip()
    return WorkflowFormulaSpec(
        id=wf_id,
        pack=str(data.get("pack") or data.get("source") or default_pack).strip(),
        title=str(data.get("title") or wf_id).strip(),
        stages=_str_tuple(data.get("stages") or data.get("steps") or data.get("waves")),
        spec_path=str(data.get("spec_path") or data.get("spec") or data.get("path") or "").strip(),
        description=str(data.get("description") or ""),
    )


def normalize_agent_persona(raw: Any, *, default_pack: str = "") -> AgentPersonaSpec:
    """Normalize an agent persona descriptor into AgentPersonaSpec."""
    if isinstance(raw, AgentPersonaSpec):
        return raw
    data = _as_mapping(raw)
    agent_id = str(data.get("agent_id") or data.get("id") or data.get("name") or "").strip()
    return AgentPersonaSpec(
        agent_id=agent_id,
        role=str(data.get("role") or data.get("title") or agent_id).strip(),
        pack=str(data.get("pack") or default_pack).strip(),
        path=str(data.get("path") or "").strip(),
        model_tier=str(data.get("model_tier") or data.get("tier") or "balanced").strip(),
        read_only=bool(data.get("read_only", False)),
        tools=_str_tuple(data.get("tools")),
        skills=_str_tuple(data.get("skills")),
        description=str(data.get("description") or ""),
    )


def normalize_skill_chain(raw: Any, *, default_pack: str = "") -> SkillChainSpec:
    """Normalize a skill chain descriptor into SkillChainSpec."""
    if isinstance(raw, SkillChainSpec):
        return raw
    data = _as_mapping(raw)
    chain_id = str(data.get("chain_id") or data.get("id") or data.get("name") or "").strip()
    skills = _str_tuple(data.get("skills") or data.get("steps") or data.get("chain"))
    modality = str(data.get("modality") or "usual").strip().lower()
    if modality not in VALID_CHAIN_MODALITIES:
        modality = "usual"
    terminal = str(data.get("terminal_skill") or (skills[-1] if skills else "")).strip()
    return SkillChainSpec(
        chain_id=chain_id,
        skills=skills,
        pack=str(data.get("pack") or default_pack).strip(),
        modality=modality,
        terminal_skill=terminal,
        trigger_keywords=_str_tuple(data.get("trigger_keywords") or data.get("triggers")),
        description=str(data.get("description") or ""),
    )


def normalize_pretool_middleware(raw: Any, *, default_pack: str = "") -> PreToolMiddlewareSpec:
    """Normalize a callable or mapping into PreToolMiddlewareSpec."""
    if isinstance(raw, PreToolMiddlewareSpec):
        return raw
    if callable(raw):
        mw_id = str(getattr(raw, "__name__", "pack_middleware")).strip() or "pack_middleware"
        return PreToolMiddlewareSpec(
            middleware_id=mw_id,
            pack=default_pack,
            handler=raw,
        )
    data = _as_mapping(raw)
    mw_id = str(data.get("middleware_id") or data.get("id") or data.get("name") or "").strip()
    events = _str_tuple(data.get("events")) or ("PreToolUse",)
    handler_obj = data.get("handler")
    return PreToolMiddlewareSpec(
        middleware_id=mw_id,
        pack=str(data.get("pack") or default_pack).strip(),
        priority=int(data.get("priority", 100)),
        events=events,
        tools=_str_tuple(data.get("tools")),
        handler=handler_obj if callable(handler_obj) else None,
        description=str(data.get("description") or ""),
    )


def normalize_posttool_verifier(raw: Any, *, default_pack: str = "") -> PostToolVerifierSpec:
    """Normalize a callable or mapping into PostToolVerifierSpec."""
    if isinstance(raw, PostToolVerifierSpec):
        return raw
    if callable(raw):
        ver_id = str(getattr(raw, "__name__", "pack_verifier")).strip() or "pack_verifier"
        return PostToolVerifierSpec(
            verifier_id=ver_id,
            pack=default_pack,
            handler=raw,
        )
    data = _as_mapping(raw)
    ver_id = str(data.get("verifier_id") or data.get("id") or data.get("name") or "").strip()
    raw_exts = _str_tuple(data.get("extensions"))
    norm_exts = tuple(ext if ext.startswith(".") else f".{ext}" for ext in raw_exts)
    handler_obj = data.get("handler")
    return PostToolVerifierSpec(
        verifier_id=ver_id,
        pack=str(data.get("pack") or default_pack).strip(),
        extensions=norm_exts,
        priority=int(data.get("priority", 100)),
        handler=handler_obj if callable(handler_obj) else None,
        description=str(data.get("description") or ""),
    )


def normalize_security_profile(raw: Any, *, default_pack: str = "") -> SecurityProfileSpec:
    """Normalize a security profile mapping into SecurityProfileSpec."""
    if isinstance(raw, SecurityProfileSpec):
        return raw
    data = _as_mapping(raw)
    profile_id = str(data.get("profile_id") or data.get("id") or data.get("name") or "").strip()
    rules = _str_tuple(data.get("rules"))
    inv_count = int(data.get("invariant_count", len(rules)))
    return SecurityProfileSpec(
        profile_id=profile_id,
        pack=str(data.get("pack") or default_pack).strip(),
        invariant_count=inv_count,
        fail_closed=bool(data.get("fail_closed", True)),
        max_hook_chars=int(data.get("max_hook_chars", MAX_HOOK_CHARS_LIMIT)),
        rules=rules,
        description=str(data.get("description") or ""),
    )


def normalize_command_advisor_entry(raw: Any, *, default_pack: str = "") -> CommandAdvisorEntry:
    """Normalize a curated CLI command entry into CommandAdvisorEntry."""
    if isinstance(raw, CommandAdvisorEntry):
        return raw
    data = _as_mapping(raw)
    cmd_id = str(data.get("command_id") or data.get("id") or data.get("name") or "").strip()
    command = str(data.get("command") or data.get("template") or data.get("cmd") or "").strip()
    return CommandAdvisorEntry(
        command_id=cmd_id,
        command=command,
        pack=str(data.get("pack") or default_pack).strip(),
        category=str(data.get("category") or "general").strip(),
        quarantined=bool(data.get("quarantined", False)),
        replacement=str(data.get("replacement") or "").strip(),
        tags=_str_tuple(data.get("tags")),
        description=str(data.get("description") or ""),
    )


def normalize_org_topology(raw: Any, *, default_pack: str = "") -> OrgTopologySpec:
    """Normalize an org topology descriptor into OrgTopologySpec."""
    if isinstance(raw, OrgTopologySpec):
        return raw
    data = _as_mapping(raw)
    org_id = str(data.get("org_id") or data.get("id") or data.get("name") or "").strip()
    return OrgTopologySpec(
        org_id=org_id,
        pack=str(data.get("pack") or default_pack).strip(),
        guilds=_str_tuple(data.get("guilds")),
        councils=_str_tuple(data.get("councils")),
        max_span_of_control=int(data.get("max_span_of_control", 7)),
        veto_roles=_str_tuple(data.get("veto_roles")),
        description=str(data.get("description") or ""),
    )


def normalize_mcp_resource(raw: Any, *, default_pack: str = "") -> McpResourceSpec:
    """Normalize an MCP resource descriptor into McpResourceSpec."""
    if isinstance(raw, McpResourceSpec):
        return raw
    data = _as_mapping(raw)
    uri = str(data.get("uri") or "").strip()
    name = str(data.get("name") or uri).strip()
    return McpResourceSpec(
        uri=uri,
        name=name,
        pack=str(data.get("pack") or default_pack).strip(),
        mime_type=str(data.get("mime_type") or data.get("mimeType") or "text/plain").strip(),
        read_only=bool(data.get("read_only", True)),
        description=str(data.get("description") or ""),
    )


def normalize_context_codec(raw: Any, *, default_pack: str = "") -> ContextCodecSpec:
    """Normalize an opaque context codec descriptor into ContextCodecSpec."""
    if isinstance(raw, ContextCodecSpec):
        return raw
    data = _as_mapping(raw)
    codec_id = str(data.get("codec_id") or data.get("id") or data.get("name") or "").strip()
    name = str(data.get("name") or codec_id).strip()
    raw_handlers = data.get("handlers")
    handlers: Mapping[str, Any] = raw_handlers if isinstance(raw_handlers, Mapping) else {}
    enc = data.get("encode", handlers.get("encode"))
    dec = data.get("decode", handlers.get("decode"))
    ver = data.get("verify", data.get("validate", handlers.get("verify", handlers.get("validate"))))
    norm = data.get("normalize", data.get("parse", handlers.get("normalize", handlers.get("parse"))))
    raw_exts = _str_tuple(data.get("extensions") or data.get("file_extensions"))
    norm_exts = tuple(ext if ext.startswith(".") else f".{ext}" for ext in raw_exts)
    return ContextCodecSpec(
        codec_id=codec_id,
        name=name,
        pack=str(data.get("pack") or data.get("source") or default_pack).strip(),
        version=str(data.get("version") or "1.0").strip(),
        media_type=str(data.get("media_type") or data.get("mime_type") or "text/plain").strip(),
        extensions=norm_exts,
        encode=enc if callable(enc) else None,
        decode=dec if callable(dec) else None,
        verify=ver if callable(ver) else None,
        normalize=norm if callable(norm) else None,
        description=str(data.get("description") or ""),
    )


__all__ = [
    "MAX_HOOK_CHARS_LIMIT",
    "PALACE_TUNNELS_SCHEMA_VERSION",
    "VALID_CHAIN_MODALITIES",
    "AgentPersonaSpec",
    "CliCommandSpec",
    "CommandAdvisorEntry",
    "ContextCodecSpec",
    "DataVaultSpec",
    "FactoryLineSpec",
    "FastApiRouterSpec",
    "Gate0RuleSpec",
    "HostAssetSpec",
    "McpResourceSpec",
    "McpToolSpec",
    "OrgTopologySpec",
    "PalaceTunnelSpec",
    "PalaceWingSpec",
    "PostToolVerifierSpec",
    "PreToolMiddlewareSpec",
    "SecurityProfileSpec",
    "SkillChainSpec",
    "WorkbenchViewSpec",
    "WorkflowFormulaSpec",
    "canonical_ast_cyclomatic",
    "canonical_merkle_root",
    "normalize_agent_persona",
    "normalize_cli_command",
    "normalize_command_advisor_entry",
    "normalize_context_codec",
    "normalize_data_vault",
    "normalize_factory_line",
    "normalize_fastapi_router",
    "normalize_gate0_rule",
    "normalize_host_asset",
    "normalize_mcp_resource",
    "normalize_mcp_tool",
    "normalize_org_topology",
    "normalize_palace_tunnel",
    "normalize_palace_wing",
    "normalize_posttool_verifier",
    "normalize_pretool_middleware",
    "normalize_security_profile",
    "normalize_skill_chain",
    "normalize_workbench_view",
    "normalize_workflow_formula",
]
