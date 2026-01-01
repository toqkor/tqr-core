"""Example 02: Minimal harness-pack/v1 plugin, private quarantine, MCP tool, and Gate-0 hook.

Demonstrates zero-mutation pack extension inside a temporary directory:
- Writing and validating a compliant `pack.toml` (`harness-pack/v1`)
- Proving private-pack quarantine rejects `allow_public_release = true`
- Registering a multi-hook `HarnessPackSpec` plugin through `PackRegistry` & `PackBridgeHub`
- Calling a pack-contributed MCP tool over JSON-RPC 2.0
- Triggering a pack-contributed Gate-0 rule via `evaluate_hook_event()` under `<= 8000` chars
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from typing import Any

from tqr.config import load_config
from tqr.hooks.runner import MAX_HOOK_OUTPUT_CHARS, evaluate_hook_event
from tqr.mcp.server import create_mcp_server
from tqr.sdk import PackBridgeHub, PackInfo, PackRegistry, hookimpl, load_pack_manifest


class AcmeDiagnosticsPlugin:
    """Minimal harness-pack/v1 adapter extending CLI, MCP, Gate-0, Workbench, and Palace."""

    PACK_INFO = PackInfo(
        name="acme-diagnostics",
        version="1.0.0",
        protocol="harness-pack/v1",
        tier="public",
        path=None,
        private_quarantined=False,
        allow_public_release=True,
        description="Synthetic public diagnostic pack for harness-pack/v1 verification.",
        source="manual",
    )

    @hookimpl
    def register_cli_commands(self, subparsers: Any) -> list[str]:
        parser = subparsers.add_parser("acme-ping", help="Check Acme Diagnostics health.")
        parser.set_defaults(func=lambda _args: 0)
        return ["acme-ping"]

    @hookimpl
    def register_mcp_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "acme_ping",
                "description": "Return synthetic diagnostic status for Acme Diagnostics.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                    "additionalProperties": False,
                },
                "handler": lambda args: {
                    "ok": True,
                    "pack": "acme-diagnostics",
                    "target": str(args.get("target", "default")),
                },
            }
        ]

    @hookimpl
    def register_gate0_rules(self) -> list[Any]:
        return [
            {
                "rule_id": "ACME_FORBIDDEN_MARKER",
                "pattern": r"\bDO_NOT_SHIP_MARKER\b",
                "message": "Synthetic pre-release marker must not reach production hooks.",
                "severity": "HIGH",
            }
        ]

    @hookimpl
    def register_workbench_views(self) -> list[dict[str, Any]]:
        return [
            {
                "id": "acme-diagnostics",
                "label": "Acme Diagnostics",
                "route": "#view=pack-acme-diagnostics",
                "endpoint": "/api/v1/packs",
                "pack": "acme-diagnostics",
            }
        ]

    @hookimpl
    def register_palace_wings(self) -> list[dict[str, Any]]:
        return [{"id": "acme-wing", "name": "Acme Diagnostics Wing", "tunnels": ["operations"]}]

    @hookimpl
    def register_workflows(self) -> list[dict[str, Any]]:
        return [{"id": "acme-nightly-check", "protocol": "harness-pack/v1"}]


async def _exercise_mcp(config_dir: Path, registry: PackRegistry) -> dict[str, Any]:
    cfg = load_config(config_dir=config_dir)
    mcp = create_mcp_server(config=cfg, registry=registry)
    assert "harness_status" in mcp.tool_names()
    assert "acme_ping" in mcp.tool_names()

    response = await mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "acme_ping", "arguments": {"target": "edge-node"}},
        }
    )
    assert isinstance(response, dict)
    assert response["result"]["isError"] is False
    return dict(response["result"]["structuredContent"])


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_ex02_") as tmp:
        root = Path(tmp)

        # 1. Validate a compliant public pack.toml manifest.
        public_pack_dir = root / "packs" / "acme-manifest-only"
        public_pack_dir.mkdir(parents=True)
        (public_pack_dir / "pack.toml").write_text(
            'pack_protocol = "harness-pack/v1"\n'
            'name = "acme-manifest-only"\n'
            'version = "1.0.0"\n'
            'tier = "public"\n'
            "max_hook_chars = 8000\n"
            "private_quarantined = false\n"
            "allow_public_release = true\n",
            encoding="utf-8",
        )
        parsed = load_pack_manifest(public_pack_dir / "pack.toml")
        assert parsed.name == "acme-manifest-only"

        # 2. Prove private quarantine blocks allow_public_release = true.
        bad_private_dir = root / "packs" / "bad-private"
        bad_private_dir.mkdir(parents=True)
        (bad_private_dir / "pack.toml").write_text(
            'pack_protocol = "harness-pack/v1"\n'
            'name = "bad-private"\n'
            'version = "1.0.0"\n'
            'tier = "private"\n'
            "allow_public_release = true\n",
            encoding="utf-8",
        )
        quarantine_blocked = False
        try:
            load_pack_manifest(bad_private_dir / "pack.toml")
        except ValueError:
            quarantine_blocked = True
        assert quarantine_blocked is True

        # 3. Register the in-memory plugin and inspect all bridge counts.
        cfg_dir = root / "config" / "tqr"
        cfg = load_config(config_dir=cfg_dir)
        registry = PackRegistry(config=cfg)
        registry.register_plugin(AcmeDiagnosticsPlugin())
        hub = PackBridgeHub(registry)
        summary = hub.summary()
        assert summary["mcp_tools"] == 1
        assert summary["gate0_rules"] == 1
        assert summary["workbench_views"] == 1
        assert summary["palace_wings"] == 1
        assert summary["workflows"] == 1

        # 4. Call the dynamic MCP tool over JSON-RPC 2.0.
        mcp_out = asyncio.run(_exercise_mcp(cfg_dir, registry))
        assert mcp_out == {"ok": True, "pack": "acme-diagnostics", "target": "edge-node"}

        # 5. Evaluate a PreToolUse hook event triggering the pack Gate-0 rule within <= 8000 chars.
        hook_out = evaluate_hook_event(
            "PreToolUse",
            {"text": "Found DO_NOT_SHIP_MARKER in staged config"},
            config=cfg,
            registry=registry,
        )
        encoded = json.dumps(hook_out, ensure_ascii=True, separators=(",", ":"))
        assert hook_out["blocked"] is True
        assert hook_out["decision"] == "deny"
        assert len(encoded) <= MAX_HOOK_OUTPUT_CHARS

        print(
            f"[OK] Registered={parsed.name}+acme-diagnostics | "
            f"private_quarantine_lock=PASS | mcp_tool={mcp_out['target']} | "
            f"hook_blocked={hook_out['blocked']} ({len(encoded)} chars <= {MAX_HOOK_OUTPUT_CHARS})"
        )


if __name__ == "__main__":
    main()
