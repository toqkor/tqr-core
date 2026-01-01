"""White-labeled Cognitive OS FastAPI server and 7-view Workbench shell."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tqr.server.app import CORE_API_ROUTES, create_app
    from tqr.server.workbench_ui import (
        WorkbenchView,
        collect_workbench_views,
        render_workbench_html,
        sanitize_url,
    )

__all__ = [
    "CORE_API_ROUTES",
    "WorkbenchView",
    "collect_workbench_views",
    "create_app",
    "render_workbench_html",
    "sanitize_url",
]

_APP_EXPORTS: frozenset[str] = frozenset({"CORE_API_ROUTES", "create_app"})
_UI_EXPORTS: frozenset[str] = frozenset(
    {
        "WorkbenchView",
        "collect_workbench_views",
        "render_workbench_html",
        "sanitize_url",
    }
)


def __getattr__(name: str) -> Any:
    if name in _APP_EXPORTS:
        from tqr.server import app as _app_mod

        return getattr(_app_mod, name)
    if name in _UI_EXPORTS:
        from tqr.server import workbench_ui as _ui_mod

        return getattr(_ui_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
