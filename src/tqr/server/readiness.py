"""Agent Readiness (RFC 9727/8288, A2A agent.json, SEP-1649, OAS 3.1.0) for TQR OS."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

from tqr import __version__
from tqr.config import TqrConfig
from tqr.mcp.server import MCP_PROTOCOL_VERSION, McpServer
from tqr.sdk.bridges import PackGateway
from tqr.sdk.registry import PackRegistry

CONTENT_SIGNAL_HEADER: str = "ai-train=no, search=yes, ai-input=yes"
LINK_DISCOVERY_HEADER: str = (
    '</.well-known/api-catalog>; rel="api-catalog", '
    '</api/v1/openapi.json>; rel="service-desc", '
    '</.well-known/agent.json>; rel="describedby", '
    '</.well-known/mcp/server-card.json>; rel="related"'
)


def build_agent_card(
    config: TqrConfig,
    registry: PackRegistry,
    mcp_server: McpServer,
) -> dict[str, Any]:
    """Build white-labeled `/.well-known/agent.json` Agent Card."""
    identity = config.identity
    gateway = PackGateway(registry)
    return {
        "schema_version": "1.0",
        "name": f"{identity.display_name} Cognitive OS",
        "slug": identity.slug,
        "version": __version__,
        "description": (
            f"White-label zero-domain {identity.display_name} AI agent harness OS "
            f"speaking {identity.pack_protocol} and MCP {MCP_PROTOCOL_VERSION}."
        ),
        "url": config.server_base_url,
        "protocols": {
            "pack_protocol": identity.pack_protocol,
            "accepted_protocols": list(identity.accepted_protocols),
            "mcp_version": MCP_PROTOCOL_VERSION,
            "openapi_version": "3.1.0",
        },
        "capabilities": {
            "streaming_sse": True,
            "streamable_http_mcp": True,
            "opaque_pack_gateway": True,
            "read_only_vaults": True,
            "hook_governance_ceiling_chars": config.max_hook_chars,
        },
        "endpoints": {
            "workbench": "/os",
            "health": "/health",
            "openapi": "/api/v1/openapi.json",
            "mcp_http": "/api/v1/mcp",
            "events_sse": "/api/v1/events/stream",
            "agy_status": "/api/v1/agy/status",
            "agy_budgets": "/api/v1/agy/budgets",
            "gateway": "/api/v1/os/gateway",
            "compute": "/api/v1/os/compute",
            "containers": "/api/v1/os/containers",
            "vaults": "/api/v1/vaults",
            "api_catalog": "/.well-known/api-catalog",
            "mcp_server_card": "/.well-known/mcp/server-card.json",
        },
        "stats": {
            "packs_loaded": len(registry.list_packs()),
            "mcp_tools": len(mcp_server.tool_names()),
            "mcp_resources": len(mcp_server.resource_uris()),
            "codecs_mounted": len(gateway.list_codecs()),
        },
    }


def build_api_catalog(config: TqrConfig) -> dict[str, Any]:
    """Build RFC 9727 `/.well-known/api-catalog` linkset+json document."""
    base = config.server_base_url.rstrip("/")
    return {
        "linkset": [
            {
                "anchor": f"{base}/api/v1",
                "service-desc": [
                    {
                        "href": f"{base}/api/v1/openapi.json",
                        "type": "application/openapi+json;version=3.1.0",
                    }
                ],
                "service-doc": [
                    {
                        "href": f"{base}/os",
                        "type": "text/html",
                    }
                ],
                "status": [
                    {
                        "href": f"{base}/health",
                        "type": "application/json",
                    }
                ],
                "describedby": [
                    {
                        "href": f"{base}/.well-known/agent.json",
                        "type": "application/json",
                    }
                ],
            }
        ]
    }


def build_mcp_server_card(
    config: TqrConfig,
    mcp_server: McpServer,
) -> dict[str, Any]:
    """Build SEP-1649 `/.well-known/mcp/server-card.json` descriptor."""
    return {
        "schema_version": "1.0",
        "serverInfo": {
            "name": mcp_server.server_name,
            "version": __version__,
        },
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": {
            "type": "streamable-http",
            "endpoint": "/api/v1/mcp",
            "legacy_endpoint": "/mcp",
            "methods": ["POST", "GET", "DELETE"],
        },
        "capabilities": {
            "tools": {"listChanged": False, "count": len(mcp_server.tool_names())},
            "resources": {"listChanged": False, "count": len(mcp_server.resource_uris())},
        },
        "authentication": {
            "type": "loopback-capability-token",
            "header": "X-TQR-Capability-Token",
            "loopback_only": True,
        },
        "active_profile": config.active_profile,
    }


def build_oas31_document(app: FastAPI, config: TqrConfig) -> dict[str, Any]:
    """Return strict OpenAPI 3.1.0 specification with Draft 2020-12 dialect."""
    schema = dict(app.openapi())
    schema["openapi"] = "3.1.0"
    schema["jsonSchemaDialect"] = "https://json-schema.org/draft/2020-12/schema"
    info = dict(schema.get("info", {}))
    info["title"] = f"{config.identity.display_name} Cognitive OS & Governance Server"
    info["version"] = __version__
    schema["info"] = info
    return schema


__all__ = [
    "CONTENT_SIGNAL_HEADER",
    "LINK_DISCOVERY_HEADER",
    "build_agent_card",
    "build_api_catalog",
    "build_mcp_server_card",
    "build_oas31_document",
]
