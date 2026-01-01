"""Brand-neutral pluggy hook specifications for harness-pack/v1 and harness-pack/v1.1."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, TypeVar, cast

HOOKSPEC_NAMESPACE = "harness_pack_v1"

_F = TypeVar("_F", bound=Callable[..., Any])


class _MarkerCallable:
    def __call__(self, function: _F | None = None, **kwargs: Any) -> Any: ...


if TYPE_CHECKING:
    from pluggy import HookimplMarker, HookspecMarker

    hookspec: HookspecMarker = HookspecMarker(HOOKSPEC_NAMESPACE)
    hookimpl: HookimplMarker = HookimplMarker(HOOKSPEC_NAMESPACE)
    PLUGGY_AVAILABLE = True
else:
    try:
        import pluggy as _pluggy

        hookspec = _pluggy.HookspecMarker(HOOKSPEC_NAMESPACE)
        hookimpl = _pluggy.HookimplMarker(HOOKSPEC_NAMESPACE)
        PLUGGY_AVAILABLE = True
    except ImportError:  # pragma: no cover - stdlib-only bootstrap fallback
        _pluggy = None
        PLUGGY_AVAILABLE = False

        class _FallbackMarker:
            """Minimal decorator fallback when pluggy is absent in bare stdlib mode."""

            def __init__(self, project_name: str, attr_suffix: str) -> None:
                self.project_name = project_name
                self._attr = f"_{project_name}_{attr_suffix}"

            def __call__(self, function: _F | None = None, **kwargs: Any) -> Any:
                def decorator(fn: _F) -> _F:
                    setattr(fn, self._attr, dict(kwargs))
                    return fn

                if function is not None:
                    return decorator(function)
                return decorator

        hookspec = cast(_MarkerCallable, _FallbackMarker(HOOKSPEC_NAMESPACE, "spec"))
        hookimpl = cast(_MarkerCallable, _FallbackMarker(HOOKSPEC_NAMESPACE, "impl"))


class HarnessPackSpec:
    """Twenty-four brand-neutral microkernel extension points for harness-pack/v1 and v1.1."""

    @hookspec
    def register_cli_commands(self, subparsers: Any) -> list[str] | None:
        """Attach pack CLI subcommands dynamically onto the root subparsers object."""
        return None

    @hookspec
    def register_mcp_tools(self) -> list[dict[str, Any]] | None:
        """Return MCP JSON-RPC tool definitions and handlers exposed by this pack."""
        return None

    @hookspec
    def register_fastapi_routers(self) -> list[Any] | None:
        """Return FastAPI router descriptors mounted under /api/v1/packs/<pack>/*."""
        return None

    @hookspec
    def register_workbench_views(self) -> list[dict[str, Any]] | None:
        """Return Workbench UI view/tab descriptors for the white-labeled OS shell."""
        return None

    @hookspec
    def register_gate0_rules(self) -> list[Any] | None:
        """Return additional Gate-0 text/payload validation rules or callables."""
        return None

    @hookspec
    def register_host_assets(self) -> dict[str, Any] | None:
        """Return host IDE asset descriptors (skills, rules, agents, workflows, hooks <= 8000 chars)."""
        return None

    @hookspec
    def register_palace_wings(self) -> list[dict[str, Any]] | None:
        """Return dynamic knowledge wings and cross-pack tunnel descriptors."""
        return None

    @hookspec
    def register_factory_lines(self) -> list[dict[str, Any]] | None:
        """Return Open Factory Spec (factory.yaml) production line descriptors."""
        return None

    @hookspec
    def register_workflows(self) -> list[dict[str, Any]] | None:
        """Return declarative workflow formulas and wave definitions."""
        return None

    @hookspec
    def register_data_vaults(self) -> list[dict[str, Any]] | None:
        """Return pack-owned data vault descriptors for isolated local/cold storage."""
        return None

    # -----------------------------------------------------------------------
    # harness-pack/v1.1 additive hookspecs (8 new extension points)
    # -----------------------------------------------------------------------

    @hookspec
    def register_agents(self) -> list[dict[str, Any]] | None:
        """Return custom subagent persona descriptors (`agents/*.md`) provided by this pack."""
        return None

    @hookspec
    def register_skill_chains(self) -> list[dict[str, Any]] | None:
        """Return multi-skill workflow chain definitions and trigger keywords."""
        return None

    @hookspec
    def register_pretool_middleware(self) -> list[Any] | None:
        """Return PreToolUse/lifecycle middleware descriptors or callables."""
        return None

    @hookspec
    def register_posttool_verifiers(self) -> list[Any] | None:
        """Return PostToolUse file/syntax/invariant verifier descriptors or callables."""
        return None

    @hookspec
    def register_security_profiles(self) -> list[dict[str, Any]] | None:
        """Return pack security posture and invariant profile descriptors."""
        return None

    @hookspec
    def register_command_advisor(self) -> list[dict[str, Any]] | None:
        """Return curated CLI command guidance and quarantined command replacements."""
        return None

    @hookspec
    def register_org_topology(self) -> list[dict[str, Any]] | None:
        """Return multi-agent organizational guilds, councils, and veto role descriptors."""
        return None

    @hookspec
    def register_mcp_resources(self) -> list[dict[str, Any]] | None:
        """Return read-only or dynamic MCP resource URI descriptors exposed by this pack."""
        return None

    # -----------------------------------------------------------------------
    # Opaque context-codec gateway hookspec (100% backward-compatible with v1/v1.1)
    # -----------------------------------------------------------------------

    @hookspec
    def register_context_codecs(self) -> list[dict[str, Any]] | None:
        """Return opaque context codec descriptors (encode/decode/verify/normalize callables)."""
        return None

    # -----------------------------------------------------------------------
    # Modular plugin microkernel hookspecs (100% backward-compatible with v1/v1.1)
    # -----------------------------------------------------------------------

    @hookspec
    def register_workbench_assets(self) -> dict[str, Any] | None:
        """Return Workbench UI CSS stylesheet and ES6 module script descriptors enqueued by priority."""
        return None

    @hookspec
    def register_audit_extensions(self) -> dict[str, Any] | None:
        """Return additive publish-audit extensions (binary extensions, prohibited suffixes/digests)."""
        return None

    @hookspec
    def register_plugin_lifecycle(self) -> dict[str, Any] | None:
        """Return optional plugin lifecycle callbacks (on_install, on_activate, on_update, on_deactivate, on_uninstall)."""
        return None

    # -----------------------------------------------------------------------
    # Observability & self-healing service probe hookspec (23rd extension point)
    # -----------------------------------------------------------------------

    @hookspec
    def register_monitored_services(self) -> list[dict[str, Any]] | None:
        """Return monitored service descriptors (service_id, label, kind, probe_fn, repair_fn)."""
        return None

    # -----------------------------------------------------------------------
    # Bio-cybernetic evolution & homeostasis policy hookspec (24th extension point)
    # -----------------------------------------------------------------------

    @hookspec
    def register_evolution_policies(self) -> list[dict[str, Any]] | None:
        """Return evolutionary stability policy descriptors (policy_id, label, discipline, evaluate_fn)."""
        return None
