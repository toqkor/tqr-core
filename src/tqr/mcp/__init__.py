"""Composable JSON-RPC 2.0 MCP server (stdio and Streamable HTTP)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tqr.mcp.server import (
        CORE_TOOL_NAMES,
        MCP_PROTOCOL_VERSION,
        McpServer,
        McpTool,
        create_mcp_server,
        main,
        serve_stdio,
    )

__all__ = [
    "CORE_TOOL_NAMES",
    "MCP_PROTOCOL_VERSION",
    "McpServer",
    "McpTool",
    "create_mcp_server",
    "main",
    "serve_stdio",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from tqr.mcp import server as _server_mod

        return getattr(_server_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
