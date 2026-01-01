"""Built-in Core Plugin Manager for harness-pack/v1 and v1.1 plugins."""

from __future__ import annotations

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

__all__ = [
    "activate_plugin",
    "deactivate_plugin",
    "discover_catalog",
    "install_plugin",
    "list_plugins",
    "preflight_verify_plugin",
    "search_catalog",
    "uninstall_plugin",
    "update_plugin",
]
