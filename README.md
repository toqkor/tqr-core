# tqr-core

[![Version: 2.5.0](https://img.shields.io/badge/version-2.5.0-blue.svg)](CHANGELOG.md)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Runtime Deps: 1 (pluggy)](https://img.shields.io/badge/dependencies-1%20(pluggy)-10b981.svg)](#quickstart-in-60-seconds)
[![Rust: #![forbid(unsafe_code)]](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe_code)%5D-orange.svg)](#architecture-and-core-primitives)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](pyproject.toml)
[![Types: Mypy Strict](https://img.shields.io/badge/types-mypy%20strict-blue.svg)](pyproject.toml)

**`tqr-core`** delivers a zero-domain, white-label AI agent microkernel built on `pluggy`. It pairs flat XDG configuration, atomic generations, and a pure-safe Rust stdio co-process kernel. The core also mounts read-only FTS5 vaults, Knowledge Palace v2, an observable SQLite OS control plane, and `harness-pack/v1.1`.

---

## The Problem

Monolithic agent workspaces mix private domain logic, credentials, and personal paths inside one repository. Teams struggle to publish reusable core tooling safely under that layout. `tqr-core` keeps domain code outside the core and mounts packs dynamically across `24` `@hookspec` contracts.

---

## Purpose and Target Use Cases (`v2.5.0`)

1. **Zero-Domain Open-Core Separation (`67` Python Modules, `24` `@hookspec` Contracts):** Core holds zero hardcoded plugin literals and requires only `pluggy>=1.5.0`. External `catalog.toml` manifests and `tqr.plugins.manager` mount packs, codecs, and lifecycle hooks dynamically.

2. **Pure-Safe Rust Stdio Co-Process and Python Fallback (`tqr.kernel`):** Crate `tqr_core_rs` builds an `rlib` plus a persistent `tqr-core-rs --serve-stdio` co-process binary with `#![forbid(unsafe_code)]`. It runs `12` primitives with `0` `unsafe` blocks and `0` FFI bindings. Without the binary, `get_kernel()` runs a bit-identical Python `3.11+` stdlib fallback.

3. **15-Event / 18-Capability Lifecycle Hook v2 (`tqr.hooks`):** The hook runner enforces strict `PreToolUse` envelope isolation, declarative rule scoping, and an `8000`-character output ceiling. It spans `15` lifecycle events and `18` built-in capabilities including `flock` write locks and 5-Whys failure streaks.

4. **Bidirectional `agy <-> tqr` Web OS and Read-Only Vaults (`tqr.vaults`, `tqr.palace`, `tqr.server`):** `VaultMountService` opens external SQLite FTS5 corpora strictly via `mode=ro&immutable=1`. `PalaceGraph` runs Personalized PageRank, FSRS v5 scheduling, and federated search. `<bind_host>:8010/os` serves `76` FastAPI routes and `14` Web OS views.

5. **Out-of-Git SQLite WAL Observability and Evolution (`tqr.observability`, `tqr.evolution`):** Core isolates runtime state inside four out-of-git SQLite WAL databases: `logs`, `audit`, `monitoring`, and `evolution`. Operators inspect telemetry, probe services, and run evolutionary homeostasis without polluting Git history.

6. **Composable MCP Server (`20` Core Tools, `13` `tqr://` Resources, `tqr.mcp`):** `tqr-mcp` exposes `20` immutable core tools, `13` read-only `tqr://` resources, and `--profile full|triad|minimal` filtering. `harness_doctor` runs SHA-256 `verify_skills_lock()` tamper checks on projected skill files.

7. **Multi-Machine Profiles and Host Adapters (`tqr.installer`):** `PackRegistry` tracks `active`, `suspended`, and `ignored` states in `packs.lock` across `--profile` modes. `tqr install` and `tqr update` project budget-bounded `agy` plugins, `Kilo AI` configs, and four `0755` shims.

---

## Architecture and Core Primitives

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for trade-off rationale, or [docs/SPECIFICATION.md](docs/SPECIFICATION.md) for normative contracts.

```text
  ~/src/<slug>/<slug>-core/ (Hexagonal Zero-Domain Microkernel, v2.5.0)
        |
        +--> Flat XDG Hub (~/.config/<slug>/) & 4 SQLite WAL DBs (logs, audit, monitoring, evolution)
        |      |-- identity.toml | config.toml | conf.d/*.toml | profiles/*.toml | packs.lock
        |
        +--> Dual-Kernel Runtime (tqr.kernel.get_kernel)
        |      |-- rust/tqr_core_rs (rlib + tqr-core-rs --serve-stdio, 12 primitives, 0 unsafe, 0 FFI)
        |      |-- fallback_py (bit-identical Python 3.11+ stdlib)
        |
        +--> Deterministic Protocols, Vaults & Palace
        |      |-- OKF | QUIPU/2.1 | QLOOM/2.0 | TOON | Gate-0 | VaultMountService (mode=ro&immutable=1)
        |      |-- PalaceGraph v2 (PPR + FSRS v5 + federated_search) | Compute & Container Bridges
        |
        +--> Pack SDK (tqr.sdk: 24 @hookspec + PackGateway + TqrClient + tqr.plugins.manager)
        |      |-- External catalog.toml | Starter Batteries | Public Packs | Sidecar Plugins
        |
        +--> Composable Hosts, Adapters & Atomic Lifecycle
               |-- 76 CLI commands | tqr-mcp (20 core tools + 13 tqr:// resources) | tqr-hook v2
               |-- Bidirectional agy <-> tqr OS (<bind_host>:8010/os, 76 routes, 14 views)
```

### Foundation and Knowledge Primitives

| Primitive | Module Anchor | Responsibility |
| :--- | :--- | :--- |
| **BrandProfile & Flat XDG** | `tqr.identity`, `tqr.config` | Single-slug validation, `conf.d/`, `profiles/`, `migrate_config_schema()`, Draft 2020-12 schema |
| **Pack SDK & Plugin Manager** | `tqr.sdk`, `tqr.plugins.manager` | `HarnessPackSpec` (`24` `@hookspec`), `PackGateway`, `TqrClient`, external `catalog.toml` |
| **Governance & Dual-Kernel** | `tqr.protocols`, `tqr.kernel` | `OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, `Gate-0`, `tqr-core-rs --serve-stdio` (`12` primitives) + stdlib fallback |
| **Vaults, Palace & Bridges** | `tqr.vaults`, `tqr.palace`, `tqr.bridges` | `mode=ro&immutable=1` FTS5 mounts, `palace.tunnels/2.0` (PPR + FSRS v5), Compute/Container bridges |

### Runtime Hosts, Observability, and Lifecycle Primitives

| Primitive | Module Anchor | Responsibility |
| :--- | :--- | :--- |
| **Installer & Updater** | `install.py`, `tqr.installer` | 7-step `tqr install`, transactional `tqr update`, 4 shims, `agy` plugin, `Kilo AI` |
| **Observability & Evolution** | `tqr.observability`, `tqr.evolution` | Out-of-git SQLite WAL DBs (`logs`, `audit`, `monitoring`, `evolution`), self-healing |
| **TransactionEngine & Firewall** | `tqr.lifecycle` | `--dry-run`, `wal.jsonl`, Merkle roots, `os.replace()`, 5-layer `publish-audit --strict` |
| **CLI, MCP, Hook v2 & OS** | `tqr.cli`, `tqr.mcp`, `tqr.hooks`, `tqr.server` | `76` CLI cmds, `20` core tools, `13` `tqr://` resources, `15`-event hook, `76` routes, `14` views |

---

## Quickstart in 60 Seconds

Install `tqr-core` (Python `3.11+`), preview the installer with zero disk writes, then inspect live health and Workbench endpoints.

```bash
# 1. Install in editable mode (add [all] for FastAPI server, JSON Schema, and YAML)
pip install -e ".[all]"

# 2. Preview the 7-step installer with strict zero filesystem writes
python3 install.py --non-interactive --preset recommended --no-modify-path --dry-run

# 3. Inspect health, flat XDG schema, packs, skills-lock.json, and MCP tools
tqr doctor --json
tqr config validate --json
tqr pack list --json
tqr-mcp --profile triad --shortlist --list-tools

# 4. Run the five-layer publication firewall and start the Workbench on port 8010
tqr publish-audit --strict --require-allowlist --require-receipt . --json
tqr serve --port 8010
```

The Workbench binds strictly to `<bind_host>:8010/os` and runs beside legacy services on `<bind_host>:8001` with zero port conflicts.

### Minimal Python and MCP Integration

```python
from tqr.config import load_config
from tqr.sdk.registry import PackRegistry

config = load_config()
registry = PackRegistry.discover(config)
print(config.identity.display_name, len(registry.list_packs()), registry.list_pack_states())
```

Register the composable `stdio` MCP server (`tqr-mcp`) in your coding client:

```json
{
  "mcpServers": {
    "tqr": {
      "command": "tqr-mcp",
      "args": ["--profile", "full"]
    }
  }
}
```

---

## Competitive Comparison Matrix

| Dimension | `tqr-core` (`v2.5.0`) | LangGraph | AutoGen | CrewAI | FastMCP | Semantic Kernel | Ray | `pluggy` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Domain / Plugin Separation** | **Yes** (`24` `@hookspec`s) | Partial | No | Partial | Partial | Partial | N/A | **Yes** |
| **Safe Rust + Python Fallback** | **Yes** (`forbid(unsafe_code)`) | No | No | No | No | No | Partial | No |
| **Flat XDG + Atomic Generations** | **Yes** (`gen-NNNN` + WAL) | No | No | No | No | No | No | No |
| **Native MCP + Resources** | **Yes** (`20` tools, `13` URIs) | Adapter | Adapter | Adapter | **Yes** | Adapter | No | No |
| **Read-Only FTS5 Vaults** | **Yes** (`mode=ro&immutable=1`) | No | No | No | No | No | No | No |

See [Competitive Research](docs/COMPETITIVE_RESEARCH.md) for full profiles and verified 2024–2026 citations.

## When NOT to Use

* **Single-script prototypes or throwaway notebooks:** Skip this hexagonal microkernel when one small script needs no pack boundaries or schema validation.

* **Cloud-hosted multi-tenant SaaS orchestration:** `tqr-core` binds strictly to `<bind_host>:8010/os` and local POSIX generations. Deploy a distributed cluster scheduler for remote multi-tenant workloads.

* **Binary blob or streaming dataset storage:** Local XDG vaults mount read-only SQLite FTS5 indexes and text artifacts. Store gigabyte media or model weights in object storage instead.

## Documentation Navigation

Each document isolates one topic so operators locate tutorials, procedures, specifications, and diagnostics quickly.

### Core Guides and Operations

| Guide | Topic | Scope |
| :--- | :--- | :--- |
| [Quickstart & Onboarding](docs/QUICKSTART_AND_ONBOARDING.md) | Tutorial | Five-minute Linux, WSL2, macOS setup and first pack |
| [Install & Operations Runbook](docs/INSTALL_AND_OPERATIONS.md) | How-To | `tqr install`, `tqr update`, `agy`/`Kilo AI` adapters, Day-2 ops, `gen-NNNN` rollback |
| [Architecture Guide](docs/ARCHITECTURE.md) | Explanation | Hexagonal core, `tqr-core-rs --serve-stdio`, Palace v2, SQLite OS, Rostra ADRs |
| [Competitive Research](docs/COMPETITIVE_RESEARCH.md) | Research | `tqr-core` vs LangGraph, AutoGen, CrewAI, FastMCP, Semantic Kernel, Ray, `pluggy` |
| [Agent Router](AGENTS.md) & [Release Log](CHANGELOG.md) | Reference | Repository invariants and Keep a Changelog `v2.5.0` |

### Normative Specifications and API Contracts

| Reference | Topic | Scope |
| :--- | :--- | :--- |
| [Normative Specification](docs/SPECIFICATION.md) | Spec | `harness-pack/v1.1`, MCP resources, 15-event hook ABI, Merkle FSM |
| [Pack SDK Reference](docs/PACK_SDK_REFERENCE.md) | Reference | `pack.toml`, `factory.yaml`, all 24 `@hookspec` hooks, `PackGateway`, plugin states |
| [Configuration Reference](docs/CONFIGURATION_REFERENCE.md) | Reference | TOML keys, `migrate_config_schema()`, `packs.lock` states, `0600` secrets |
| [CLI, MCP & OS API Reference](docs/CLI_MCP_AND_OS_API_REFERENCE.md) | Reference | `76` CLI cmds, `20` tools + `13` `tqr://` resources, `protojson` hooks, `76` REST routes |

### Security, Diagnostics, Governance, and Examples

| Document | Topic | Scope |
| :--- | :--- | :--- |
| [Security & Publication Firewall](docs/SECURITY_AND_PUBLICATION_FIREWALL.md) | Security | Threat model, Gate-0 rules, 5-layer `publish-audit --require-receipt` |
| [Troubleshooting & Debugging](docs/TROUBLESHOOTING_AND_DEBUGGING.md) | Playbook | WSL2 `/mnt/c`, APFS, `agy`/`Kilo AI`, `skills-lock.json`, `:8010`, WAL fixes |
| [Usage & Examples Cookbook](docs/USAGE_AND_EXAMPLES.md) | Cookbook | End-to-end recipes backed by `examples/01..03_*.py` |
| [Operational Guide](SKILL.md), [Disclosure Policy](SECURITY.md), [Contributor Rules](CONTRIBUTING.md) | Governance | Agent operational manual, disclosure policy, PR rules |

Run zero-mutation Python examples in [Custom Brand Dry-Run](examples/01_custom_brand_dry_run.py), [Minimal Pack Plugin](examples/02_minimal_pack_plugin.py), and [Profile Switch & Doctor](examples/03_profile_switch_and_doctor.py).

---

## License

MIT License. Read [the MIT license terms](LICENSE) and [attribution notices](NOTICE) for full details.
