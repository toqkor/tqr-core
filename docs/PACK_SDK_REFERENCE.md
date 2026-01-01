# Pack SDK Reference (`harness-pack/v1` and `harness-pack/v1.1`)

*Diataxis register: Reference.*

This reference specifies the `harness-pack/v1` and `harness-pack/v1.1` wire protocols, `pack.toml`, repo-native `factory.yaml`, all 24 `HarnessPackSpec` `@hookspec` contracts, runtime sidecar plugin discovery, and per-pack `active | suspended | ignored` lifecycle states.

Core never imports external domain modules statically, because hard coupling breaks zero-domain releases. Instead, `PackRegistry.discover()` mounts compliant packs and external sidecar plugins dynamically through Python entry points and declarative manifests.

## 1. Wire Protocol, Discovery Sources, and Lifecycle States

`tqr.sdk` defines one brand-neutral `pluggy` namespace (`HOOKSPEC_NAMESPACE = "harness_pack_v1"`) and discovers packs from four sources in deterministic order:

1. **PEP 621 Entry Points:** `harness.packs.v1` and `<slug>.packs.v1`.
2. **Configured Pack Directories:** All paths listed in `config.packs_search_paths` (batteries, public packs, local packs).
3. **External Runtime Sidecar Plugins:** `~/.local/share/<slug>/plugins/*/pack.toml` (`config.plugins_dir`), synthesized without touching upstream repositories.
4. **Companion Maintenance Engine:** `<umbrella_src_dir>/<slug>-maintenance/pack.toml` when present.

`identity.toml` declares `pack_protocol = "harness-pack/v1"` and `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "<slug>-pack/v1"]`. `PackRegistry` expands every `/v1` entry automatically to accept `/v1.1` packs so brand forks stay backward- and forward-compatible.

Each pack entry in `~/.config/<slug>/packs.lock` carries a `state` field (`"active"` default, `"suspended"`, or `"ignored"`). `PackRegistry` exposes `self.pack_states` and `registry.list_pack_states()`:
* When `include_disabled=False` (normal runtime), packs marked `"suspended"` or `"ignored"` are skipped cleanly with zero `load_errors`.
* When `include_disabled=True` (inspection and maintenance), all discovered packs and sidecar plugins are returned with their current states.

## 2. `pack.toml` Manifest Schema

Place `pack.toml` at the root of every battery, public pack, local pack, companion engine, or sidecar runtime plugin.

```toml
# ~/src/tqr/tqr-packs/public/acme-diagnostics/pack.toml
pack_protocol = "harness-pack/v1.1"
name = "acme-diagnostics"
version = "2.1.0"
tier = "public"                        # "battery" | "public" | "private"
core_api_range = ">=2.0.0,<3.0.0"
entry_module = "harness_pack_acme_diagnostics.plugin:AcmeDiagnosticsPlugin"
ccm_router = "ccm/README.md"
factory_spec = "factory.yaml"
skills_dir = "skills"
rules_dir = "rules"
max_hook_chars = 8000
private_quarantined = false
allow_public_release = true
```

### Core and Safety Fields

| Field | Required | Contract |
| :--- | :--- | :--- |
| `pack_protocol` | Yes | Matches `identity.accepted_protocols` (`harness-pack/v1` or `harness-pack/v1.1`) |
| `name`, `version` | Yes | Lowercase identifier (`^[a-z][a-z0-9_-]{1,63}$`) and SemVer |
| `tier` | Yes | Strictly `"battery"`, `"public"`, or `"private"` |
| `core_api_range`, `entry_module` | Yes | PEP 440 range and importable `@hookimpl` module (`module:Class` supported) |
| `max_hook_chars` | Yes | Integer capped at `1..8000` characters per hook |
| `private_quarantined` | Yes | `true` for private packs, `false` for public packs |
| `allow_public_release` | Yes | Locked `false` on private packs (contradiction raises `ValueError`) |

### PEP 621 Entry-Point Registration (`pyproject.toml`)

```toml
[project]
name = "harness-pack-acme-diagnostics"
version = "2.1.0"
requires-python = ">=3.11"

[project.entry-points."harness.packs.v1"]
acme-diagnostics = "harness_pack_acme_diagnostics.plugin:AcmeDiagnosticsPlugin"
```

## 3. Repo-Native `factory.yaml` (`ofs/v1`)

Every pack repository pairs `pack.toml` with an Open Factory Spec (`apiVersion: ofs/v1`, `kind: SoftwareFactory`) manifest governing automated validation and release gates.

```yaml
apiVersion: ofs/v1
kind: SoftwareFactory
metadata:
  name: acme-diagnostics-line
  mode: repo
  archetype: harness-pack-public
  private_quarantined: false
  allow_public_release: true
  wire_protocol: harness-pack/v1.1
  accepted_protocols:
    - harness-pack/v1
    - harness-pack/v1.1
    - tqr-pack/v1
  andon_quarantine_on_failure: true
  evidence_bundle_required: true
workers:
  - id: spec-author
    role: spec_writer
    write_set: [specs/, docs/]
  - id: builder
    role: implementer
    write_set: [src/, pack.toml]
  - id: verifier
    role: independent_verifier
    write_set: [tests/]
scorers:
  - { id: det-ofs-validate, type: deterministic, command: ofs-validate, order: 1, required: true }
  - { id: det-pytest, type: deterministic, command: pytest, order: 2, required: true }
  - { id: det-publish-audit, type: deterministic, command: publish-audit, order: 3, required: true }
```

## 4. All 24 `HarnessPackSpec` `@hookspec` Contracts

`tqr.sdk.hookspecs.HarnessPackSpec` defines 24 extension points, paired with normalized collectors in `tqr.sdk.bridges` (`PackBridgeHub`). Implement only the hooks your pack requires.

### Runtime Surface Hooks (`1` to `5`, `harness-pack/v1`)

| # | Hook Signature | Return Contract | Core Consumer |
| :-: | :--- | :--- | :--- |
| 1 | `register_cli_commands(self, subparsers)` | `list[str]` registered command names | `tqr.cli.main` |
| 2 | `register_mcp_tools(self)` | `list[dict[str, Any]]` MCP tool specs | `tqr.mcp.server` (`stdio` & `/mcp`) |
| 3 | `register_fastapi_routers(self)` | `list[Any]` routers under `/api/v1/packs/<pack>/*` | `tqr.server.app` |
| 4 | `register_workbench_views(self)` | `list[dict[str, Any]]` Workbench tab descriptors | `tqr.server.workbench_ui` |
| 5 | `register_gate0_rules(self)` | `list[Any]` linear-time Gate-0 rules | `tqr.protocols.gate0` & `tqr-hook` |

### Knowledge, Factory, and Storage Hooks (`6` to `10`, `harness-pack/v1`)

| # | Hook Signature | Return Contract | Core Consumer |
| :-: | :--- | :--- | :--- |
| 6 | `register_host_assets(self)` | `dict[str, Any]` skills, rules, agents, workflows, hooks (`<= 8000c`) | `tqr.installer` & `tqr adapt` |
| 7 | `register_palace_wings(self)` | `list[dict[str, Any]]` wings and 8-field `palace.tunnels/2.0` edges | `PalaceGraph` & `/api/v1/palace/*` |
| 8 | `register_factory_lines(self)` | `list[dict[str, Any]]` OFS `factory.yaml` descriptors | `/api/v1/factory/lines` |
| 9 | `register_workflows(self)` | `list[dict[str, Any]]` MEOW/QLOOM formulas | `/api/v1/workflows` |
| 10 | `register_data_vaults(self)` | `list[dict[str, Any]]` read-only FTS5 or archive vaults | `VaultMountService` (`mode=ro&immutable=1`) |

### Additive `harness-pack/v1.1` Hooks (`11` to `18`)

| # | Hook Signature | Return Contract | Core Consumer |
| :-: | :--- | :--- | :--- |
| 11 | `register_agents(self)` | `list[dict[str, Any]]` custom subagent personas (`AgentPersonaSpec`) | `/api/v1/os/workforce/summary`, `tqr://agents`, `.kilocodemodes` |
| 12 | `register_skill_chains(self)` | `list[dict[str, Any]]` multi-skill chains (`SkillChainSpec`) | `skill_chain_planner`, `tqr://skill-chains` |
| 13 | `register_pretool_middleware(self)` | `list[Any]` PreToolUse middleware specs/callables | `tqr.hooks.middleware` |
| 14 | `register_posttool_verifiers(self)` | `list[Any]` PostToolUse syntax/invariant verifiers | `tqr.hooks.middleware` |
| 15 | `register_security_profiles(self)` | `list[dict[str, Any]]` security posture profiles | Gate-0 & security audits |
| 16 | `register_command_advisor(self)` | `list[dict[str, Any]]` curated CLI recipes & quarantined replacements | `exec_compact_hint` & `tqr advise` |
| 17 | `register_org_topology(self)` | `list[dict[str, Any]]` guild/council/veto role descriptors | Enterprise orchestration |
| 18 | `register_mcp_resources(self)` | `list[dict[str, Any]]` read-only or dynamic MCP resource URIs | `tqr.mcp.server` (`resources/list`, `resources/read`) |

### Additive Platform, Lifecycle & Evolution Hooks (`19` to `24`)

| # | Hook Signature | Return Contract | Core Consumer |
| :-: | :--- | :--- | :--- |
| 19 | `register_context_codecs(self)` | `list[dict[str, Any]]` opaque context codec descriptors | `PackGateway` & `gateway_codecs` |
| 20 | `register_workbench_assets(self)` | `dict[str, Any]` priority CSS & ES6 module scripts | `tqr.server.workbench_ui` |
| 21 | `register_audit_extensions(self)` | `dict[str, Any]` additive `publish-audit` rules | `tqr.lifecycle.publish_audit` |
| 22 | `register_plugin_lifecycle(self)` | `dict[str, Any]` `on_{install,activate,update,deactivate,uninstall}` | `tqr.plugins.manager` |
| 23 | `register_monitored_services(self)` | `list[dict[str, Any]]` service `probe_fn` / `repair_fn` descriptors | `tqr.observability.services` |
| 24 | `register_evolution_policies(self)` | `list[dict[str, Any]]` evolutionary homeostasis policy descriptors | `tqr.evolution.homeostasis` |

## 5. Minimal `harness-pack/v1.1` Pack Adapter

```python
from __future__ import annotations

from typing import Any
from fastapi import APIRouter
from tqr.sdk import hookimpl


class AcmeDiagnosticsPlugin:
    """Minimal harness-pack/v1.1 adapter extending CLI, MCP, HTTP, agents, and CommandAdvisor."""

    @hookimpl
    def register_cli_commands(self, subparsers: Any) -> list[str]:
        parser = subparsers.add_parser("acme-diag", help="Run diagnostics")
        parser.set_defaults(handler=lambda _args: 0)
        return ["acme-diag"]

    @hookimpl
    def register_mcp_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "acme_ping",
                "description": "Check adapter health",
                "handler": lambda _args: {"status": "ok", "pack": "acme-diagnostics"},
            }
        ]

    @hookimpl
    def register_fastapi_routers(self) -> list[Any]:
        router = APIRouter(prefix="/api/v1/packs/acme-diagnostics")

        @router.get("/ping")
        def ping() -> dict[str, str]:
            return {"status": "ok", "pack": "acme-diagnostics"}

        return [router]

    @hookimpl
    def register_command_advisor(self) -> list[dict[str, Any]]:
        return [
            {
                "command_id": "acme-diag-json",
                "command": "tqr acme-diag --json",
                "intent": "Run JSON diagnostic report",
                "quarantined": False,
            }
        ]

    @hookimpl
    def register_agents(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "acme-auditor",
                "role": "Read-only diagnostic auditor",
                "pack": "acme-diagnostics",
                "read_only": True,
            }
        ]
```

## 6. Public Core API Surface for Packs

Packs may import strictly public core APIs rather than private internals:

* `tqr.identity`: `BrandProfile`, `validate_slug()`, `resolve_default_config_dir()`, `load_brand_profile()`.
* `tqr.config`: `TqrConfig`, `load_config()`, `validate_config_dir()`.
* `tqr.sdk`: `hookimpl`, `PackRegistry`, `PackBridgeHub`, `PackGateway`, `TqrClient`, `PackInfo`, `load_pack_manifest()`, and typed `tqr.sdk.schemas`.
* `tqr.protocols.{okf,quipu,qloom,toon,gate0,ofs}`: Frontmatter, QUIPU/2.1 SHA-256 attestations, QLOOM/2.0 Kahn/Bernstein weaves and L4-to-L0 projections, TOON serialization, Gate-0 (`<= 8000c`), and OFS validation.
* `tqr.kernel`, `tqr.vaults`, `tqr.palace`, `tqr.bridges`: Dual-kernel `get_kernel()`, read-only `VaultMountService`, `PalaceGraph`, and `register_sibling_bridge()`.

## When NOT to Build a Full Pack

Contribute directly to `tqr-core` when fixing core identity parsing, Flat-XDG schema loading, `TransactionEngine` atomicity, or dual-kernel primitives. When integrating an independent third-party CLI or Python package without modifying its upstream repository, attach it as a sidecar external runtime plugin via `tqr-maintenance plugins attach <pkg>` instead of building a full pack repo.
