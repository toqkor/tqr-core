"""Aggregation bridges over all twenty-four HarnessPackSpec v1 and v1.1 pluggy hooks."""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any

from tqr.sdk.registry import PackRegistry
from tqr.sdk.schemas import (
    AgentPersonaSpec,
    CommandAdvisorEntry,
    ContextCodecSpec,
    DataVaultSpec,
    FactoryLineSpec,
    HostAssetSpec,
    McpResourceSpec,
    OrgTopologySpec,
    PalaceWingSpec,
    PostToolVerifierSpec,
    PreToolMiddlewareSpec,
    SecurityProfileSpec,
    SkillChainSpec,
    WorkflowFormulaSpec,
    normalize_agent_persona,
    normalize_command_advisor_entry,
    normalize_context_codec,
    normalize_data_vault,
    normalize_factory_line,
    normalize_host_asset,
    normalize_mcp_resource,
    normalize_org_topology,
    normalize_palace_wing,
    normalize_posttool_verifier,
    normalize_pretool_middleware,
    normalize_security_profile,
    normalize_skill_chain,
    normalize_workflow_formula,
)


def _flatten_list_results(raw_results: list[Any]) -> list[Any]:
    flattened: list[Any] = []
    for item in raw_results:
        if item is None:
            continue
        if isinstance(item, (list, tuple)):
            flattened.extend(item)
        else:
            flattened.append(item)
    return flattened


def _to_dict_item(item: Any) -> dict[str, Any] | None:
    if isinstance(item, dict):
        return item
    if hasattr(item, "to_dict") and callable(item.to_dict):
        res = item.to_dict()
        if isinstance(res, dict):
            return res
    if is_dataclass(item) and not isinstance(item, type):
        return asdict(item)
    return None


def _collect_dict_entries(raw_results: list[Any]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for item in _flatten_list_results(raw_results):
        converted = _to_dict_item(item)
        if converted is not None:
            collected.append(converted)
    return collected


# ---------------------------------------------------------------------------
# 10 v1 Hook Bridges (100% Backward-Compatible)
# ---------------------------------------------------------------------------


def collect_cli_commands(registry: PackRegistry, subparsers: Any) -> list[str]:
    """Invoke register_cli_commands(subparsers=subparsers) and collect command names."""
    results = registry.pm.hook.register_cli_commands(subparsers=subparsers)
    return [str(name) for name in _flatten_list_results(results)]


def collect_mcp_tools(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_mcp_tools() and collect MCP tool descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_mcp_tools())


def collect_fastapi_routers(registry: PackRegistry) -> list[Any]:
    """Invoke register_fastapi_routers() and collect FastAPI router entries."""
    return _flatten_list_results(registry.pm.hook.register_fastapi_routers())


def collect_workbench_views(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_workbench_views() and collect Workbench UI tab descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_workbench_views())


def collect_gate0_rules(registry: PackRegistry) -> list[Any]:
    """Invoke register_gate0_rules() and collect pack Gate-0 rule definitions."""
    return _flatten_list_results(registry.pm.hook.register_gate0_rules())


def collect_host_assets(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_host_assets() and collect host asset maps."""
    collected: list[dict[str, Any]] = []
    for item in registry.pm.hook.register_host_assets():
        converted = _to_dict_item(item)
        if converted is not None:
            collected.append(converted)
    return collected


def collect_palace_wings(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_palace_wings() and collect knowledge wing descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_palace_wings())


def collect_factory_lines(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_factory_lines() and collect Open Factory Spec line descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_factory_lines())


def collect_workflows(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_workflows() and collect declarative workflow descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_workflows())


def collect_data_vaults(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_data_vaults() and collect isolated data vault descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_data_vaults())


# ---------------------------------------------------------------------------
# 8 v1.1 Additive Hook Bridges
# ---------------------------------------------------------------------------


def collect_agents(registry: PackRegistry) -> list[AgentPersonaSpec]:
    """Invoke register_agents() and return normalized AgentPersonaSpec entries."""
    specs: list[AgentPersonaSpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_agents()):
        try:
            specs.append(normalize_agent_persona(item))
        except (TypeError, ValueError):
            continue
    return specs


def collect_skill_chains(registry: PackRegistry) -> list[SkillChainSpec]:
    """Invoke register_skill_chains() and return normalized SkillChainSpec entries."""
    specs: list[SkillChainSpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_skill_chains()):
        try:
            specs.append(normalize_skill_chain(item))
        except (TypeError, ValueError):
            continue
    return specs


def collect_pretool_middleware(registry: PackRegistry) -> list[PreToolMiddlewareSpec]:
    """Invoke register_pretool_middleware() and return priority-sorted middleware specs."""
    specs: list[PreToolMiddlewareSpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_pretool_middleware()):
        try:
            specs.append(normalize_pretool_middleware(item))
        except (TypeError, ValueError):
            continue
    return sorted(specs, key=lambda spec: (spec.priority, spec.middleware_id))


def collect_posttool_verifiers(registry: PackRegistry) -> list[PostToolVerifierSpec]:
    """Invoke register_posttool_verifiers() and return priority-sorted verifier specs."""
    specs: list[PostToolVerifierSpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_posttool_verifiers()):
        try:
            specs.append(normalize_posttool_verifier(item))
        except (TypeError, ValueError):
            continue
    return sorted(specs, key=lambda spec: (spec.priority, spec.verifier_id))


def collect_security_profiles(registry: PackRegistry) -> list[SecurityProfileSpec]:
    """Invoke register_security_profiles() and return normalized SecurityProfileSpec entries."""
    specs: list[SecurityProfileSpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_security_profiles()):
        try:
            specs.append(normalize_security_profile(item))
        except (TypeError, ValueError):
            continue
    return specs


def collect_command_advisor(registry: PackRegistry) -> list[CommandAdvisorEntry]:
    """Invoke register_command_advisor() and return normalized CommandAdvisorEntry entries."""
    specs: list[CommandAdvisorEntry] = []
    for item in _flatten_list_results(registry.pm.hook.register_command_advisor()):
        try:
            specs.append(normalize_command_advisor_entry(item))
        except (TypeError, ValueError):
            continue
    return specs


def collect_org_topology(registry: PackRegistry) -> list[OrgTopologySpec]:
    """Invoke register_org_topology() and return normalized OrgTopologySpec entries."""
    specs: list[OrgTopologySpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_org_topology()):
        try:
            specs.append(normalize_org_topology(item))
        except (TypeError, ValueError):
            continue
    return specs


def collect_mcp_resources(registry: PackRegistry) -> list[McpResourceSpec]:
    """Invoke register_mcp_resources() and return normalized McpResourceSpec entries."""
    specs: list[McpResourceSpec] = []
    for item in _flatten_list_results(registry.pm.hook.register_mcp_resources()):
        try:
            specs.append(normalize_mcp_resource(item))
        except (TypeError, ValueError):
            continue
    return specs


def collect_context_codecs(registry: PackRegistry) -> list[ContextCodecSpec]:
    """Invoke register_context_codecs() and return normalized ContextCodecSpec entries."""
    specs: list[ContextCodecSpec] = []
    seen: set[str] = set()
    for item in _flatten_list_results(registry.pm.hook.register_context_codecs()):
        try:
            spec = normalize_context_codec(item)
        except (TypeError, ValueError):
            continue
        if spec.codec_id not in seen:
            seen.add(spec.codec_id)
            specs.append(spec)
    return sorted(specs, key=lambda spec: spec.codec_id)


# ---------------------------------------------------------------------------
# 3 Modular Plugin Microkernel Hook Bridges (100% Backward-Compatible)
# ---------------------------------------------------------------------------


def collect_workbench_assets(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_workbench_assets() and collect Workbench CSS/JS asset descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_workbench_assets())


def collect_audit_extensions(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_audit_extensions() and collect additive publish-audit extensions."""
    return _collect_dict_entries(registry.pm.hook.register_audit_extensions())


def collect_plugin_lifecycle(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_plugin_lifecycle() and collect plugin lifecycle hook tables."""
    return _collect_dict_entries(registry.pm.hook.register_plugin_lifecycle())


def collect_monitored_services(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_monitored_services() and collect plugin service probe/repair descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_monitored_services())


def collect_evolution_policies(registry: PackRegistry) -> list[dict[str, Any]]:
    """Invoke register_evolution_policies() and collect evolutionary policy descriptors."""
    return _collect_dict_entries(registry.pm.hook.register_evolution_policies())


class PackBridgeHub:
    """High-level facade invoking all twenty-four HarnessPackSpec hook bridges."""

    def __init__(self, registry: PackRegistry) -> None:
        self.registry = registry

    def cli_commands(self, subparsers: Any) -> list[str]:
        return collect_cli_commands(self.registry, subparsers)

    def mcp_tools(self) -> list[dict[str, Any]]:
        return collect_mcp_tools(self.registry)

    def fastapi_routers(self) -> list[Any]:
        return collect_fastapi_routers(self.registry)

    def workbench_views(self) -> list[dict[str, Any]]:
        return collect_workbench_views(self.registry)

    def gate0_rules(self) -> list[Any]:
        return collect_gate0_rules(self.registry)

    def host_assets(self) -> list[dict[str, Any]]:
        return collect_host_assets(self.registry)

    def host_asset_specs(self) -> list[HostAssetSpec]:
        specs: list[HostAssetSpec] = []
        for item in self.host_assets():
            try:
                specs.append(normalize_host_asset(item))
            except (TypeError, ValueError):
                continue
        return specs

    def palace_wings(self) -> list[dict[str, Any]]:
        return collect_palace_wings(self.registry)

    def palace_wing_specs(self) -> list[PalaceWingSpec]:
        specs: list[PalaceWingSpec] = []
        for item in self.palace_wings():
            try:
                specs.append(normalize_palace_wing(item))
            except (TypeError, ValueError):
                continue
        return specs

    def factory_lines(self) -> list[dict[str, Any]]:
        return collect_factory_lines(self.registry)

    def factory_line_specs(self) -> list[FactoryLineSpec]:
        specs: list[FactoryLineSpec] = []
        for item in self.factory_lines():
            try:
                specs.append(normalize_factory_line(item))
            except (TypeError, ValueError):
                continue
        return specs

    def workflows(self) -> list[dict[str, Any]]:
        return collect_workflows(self.registry)

    def workflow_formula_specs(self) -> list[WorkflowFormulaSpec]:
        specs: list[WorkflowFormulaSpec] = []
        for item in self.workflows():
            try:
                specs.append(normalize_workflow_formula(item))
            except (TypeError, ValueError):
                continue
        return specs

    def data_vaults(self) -> list[dict[str, Any]]:
        return collect_data_vaults(self.registry)

    def data_vault_specs(self) -> list[DataVaultSpec]:
        specs: list[DataVaultSpec] = []
        for item in self.data_vaults():
            try:
                specs.append(normalize_data_vault(item))
            except (TypeError, ValueError):
                continue
        return specs

    def agents(self) -> list[AgentPersonaSpec]:
        return collect_agents(self.registry)

    def skill_chains(self) -> list[SkillChainSpec]:
        return collect_skill_chains(self.registry)

    def pretool_middleware(self) -> list[PreToolMiddlewareSpec]:
        return collect_pretool_middleware(self.registry)

    def posttool_verifiers(self) -> list[PostToolVerifierSpec]:
        return collect_posttool_verifiers(self.registry)

    def security_profiles(self) -> list[SecurityProfileSpec]:
        return collect_security_profiles(self.registry)

    def command_advisor(self) -> list[CommandAdvisorEntry]:
        return collect_command_advisor(self.registry)

    def org_topology(self) -> list[OrgTopologySpec]:
        return collect_org_topology(self.registry)

    def mcp_resources(self) -> list[McpResourceSpec]:
        return collect_mcp_resources(self.registry)

    def context_codecs(self) -> list[ContextCodecSpec]:
        return collect_context_codecs(self.registry)

    def workbench_assets(self) -> list[dict[str, Any]]:
        return collect_workbench_assets(self.registry)

    def audit_extensions(self) -> list[dict[str, Any]]:
        return collect_audit_extensions(self.registry)

    def plugin_lifecycle(self) -> list[dict[str, Any]]:
        return collect_plugin_lifecycle(self.registry)

    def monitored_services(self) -> list[dict[str, Any]]:
        return collect_monitored_services(self.registry)

    def evolution_policies(self) -> list[dict[str, Any]]:
        return collect_evolution_policies(self.registry)

    def summary(self) -> dict[str, Any]:
        """Collect non-mutating bridge inventory across all packs and 24 hookspecs."""
        return {
            "packs": [p.to_dict() for p in self.registry.list_packs()],
            "mcp_tools": len(self.mcp_tools()),
            "fastapi_routers": len(self.fastapi_routers()),
            "workbench_views": len(self.workbench_views()),
            "gate0_rules": len(self.gate0_rules()),
            "host_assets": len(self.host_assets()),
            "palace_wings": len(self.palace_wings()),
            "factory_lines": len(self.factory_lines()),
            "workflows": len(self.workflows()),
            "data_vaults": len(self.data_vaults()),
            "agents": len(self.agents()),
            "skill_chains": len(self.skill_chains()),
            "pretool_middleware": len(self.pretool_middleware()),
            "posttool_verifiers": len(self.posttool_verifiers()),
            "security_profiles": len(self.security_profiles()),
            "command_advisor": len(self.command_advisor()),
            "org_topology": len(self.org_topology()),
            "mcp_resources": len(self.mcp_resources()),
            "context_codecs": len(self.context_codecs()),
            "workbench_assets": len(self.workbench_assets()),
            "audit_extensions": len(self.audit_extensions()),
            "plugin_lifecycle": len(self.plugin_lifecycle()),
            "monitored_services": len(self.monitored_services()),
            "evolution_policies": len(self.evolution_policies()),
            "load_errors": list(self.registry.load_errors),
        }


class PackGateway:
    """Opaque runtime gateway mounting pack-contributed codecs, tools, views, and routers.

    Zero knowledge of any private pack internals is hardcoded in core: every capability
    is discovered exclusively through `HarnessPackSpec` pluggy hooks at runtime.
    """

    def __init__(self, registry: PackRegistry) -> None:
        self.registry = registry
        self._hub = PackBridgeHub(registry)

    def list_codecs(self) -> list[ContextCodecSpec]:
        """Return all dynamically mounted opaque context codecs."""
        return self._hub.context_codecs()

    def get_codec(self, codec_id: str) -> ContextCodecSpec | None:
        """Look up a mounted context codec by identifier or extension."""
        needle = codec_id.strip().lower()
        for spec in self.list_codecs():
            if spec.codec_id.lower() == needle or spec.name.lower() == needle:
                return spec
            if needle in {ext.lower().lstrip(".") for ext in spec.extensions}:
                return spec
        return None

    def invoke_codec(self, codec_id: str, operation: str, payload: Any, **kwargs: Any) -> Any:
        """Invoke an opaque codec operation (`encode`, `decode`, `verify`, `normalize`)."""
        spec = self.get_codec(codec_id)
        if spec is None:
            raise KeyError(f"Context codec not mounted: {codec_id!r}")
        op = operation.strip().lower()
        fn = getattr(spec, op, None) if op in {"encode", "decode", "verify", "normalize"} else None
        if not callable(fn):
            raise NotImplementedError(
                f"Context codec {spec.codec_id!r} does not implement operation {op!r}."
            )
        return fn(payload, **kwargs) if kwargs else fn(payload)

    def encode(self, codec_id: str, payload: Any, **kwargs: Any) -> Any:
        return self.invoke_codec(codec_id, "encode", payload, **kwargs)

    def decode(self, codec_id: str, payload: Any, **kwargs: Any) -> Any:
        return self.invoke_codec(codec_id, "decode", payload, **kwargs)

    def verify(self, codec_id: str, payload: Any, **kwargs: Any) -> Any:
        return self.invoke_codec(codec_id, "verify", payload, **kwargs)

    def normalize(self, codec_id: str, payload: Any, **kwargs: Any) -> Any:
        return self.invoke_codec(codec_id, "normalize", payload, **kwargs)

    def snapshot(self) -> dict[str, Any]:
        """Return an opaque, white-labeled runtime gateway inventory for OS/CLI/MCP."""
        codecs = [spec.to_dict() for spec in self.list_codecs()]
        tools = [
            {
                "name": str(t.get("name", "")),
                "source": str(t.get("source") or t.get("pack") or "pack"),
            }
            for t in self._hub.mcp_tools()
            if isinstance(t, dict) and t.get("name")
        ]
        views = [
            {
                "id": str(v.get("id", "")),
                "label": str(v.get("label", "")),
                "route": str(v.get("route", "")),
                "source": str(v.get("pack") or v.get("source") or "pack"),
            }
            for v in self._hub.workbench_views()
            if isinstance(v, dict) and v.get("id")
        ]
        return {
            "opaque_gateway": True,
            "packs_loaded": len(self.registry.list_packs()),
            "codecs_count": len(codecs),
            "codecs": codecs,
            "mcp_tools_count": len(tools),
            "mcp_tools": tools,
            "workbench_views_count": len(views),
            "workbench_views": views,
            "fastapi_routers_count": len(self._hub.fastapi_routers()),
            "mcp_resources_count": len(self._hub.mcp_resources()),
        }
