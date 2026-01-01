"""Lifecycle hook v2 runner and middleware package enforcing the 8,000-character ceiling."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tqr.hooks.middleware import (
        HOOK_V2_CAPABILITIES,
        MiddlewareContext,
        MiddlewareResult,
        normalize_lock_path,
        paths_overlap,
        run_middleware_pipeline,
    )
    from tqr.hooks.runner import (
        AGY_LIFECYCLE_EVENTS,
        LIFECYCLE_EVENTS,
        MAX_HOOK_OUTPUT_CHARS,
        HookResult,
        collect_dynamic_gate0_rules,
        evaluate_agy_hook_event,
        evaluate_hook_event,
        format_hook_output,
        invalidate_hook_manifest_cache,
        main,
    )

_RUNNER_EXPORTS: frozenset[str] = frozenset(
    {
        "AGY_LIFECYCLE_EVENTS",
        "LIFECYCLE_EVENTS",
        "MAX_HOOK_OUTPUT_CHARS",
        "HookResult",
        "collect_dynamic_gate0_rules",
        "evaluate_agy_hook_event",
        "evaluate_hook_event",
        "format_hook_output",
        "invalidate_hook_manifest_cache",
        "main",
    }
)

_MIDDLEWARE_EXPORTS: frozenset[str] = frozenset(
    {
        "HOOK_V2_CAPABILITIES",
        "MiddlewareContext",
        "MiddlewareResult",
        "normalize_lock_path",
        "paths_overlap",
        "run_middleware_pipeline",
    }
)

__all__ = [
    "AGY_LIFECYCLE_EVENTS",
    "HOOK_V2_CAPABILITIES",
    "LIFECYCLE_EVENTS",
    "MAX_HOOK_OUTPUT_CHARS",
    "HookResult",
    "MiddlewareContext",
    "MiddlewareResult",
    "collect_dynamic_gate0_rules",
    "evaluate_agy_hook_event",
    "evaluate_hook_event",
    "format_hook_output",
    "invalidate_hook_manifest_cache",
    "main",
    "normalize_lock_path",
    "paths_overlap",
    "run_middleware_pipeline",
]


def __getattr__(name: str) -> Any:
    if name in _RUNNER_EXPORTS:
        from tqr.hooks import runner as _runner_mod

        return getattr(_runner_mod, name)
    if name in _MIDDLEWARE_EXPORTS:
        from tqr.hooks import middleware as _middleware_mod

        return getattr(_middleware_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
