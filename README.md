# tqr-core

[![Version: 2.2.0](https://img.shields.io/badge/version-2.2.0-blue.svg)](CHANGELOG.md)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Runtime Deps: 1 (pluggy)](https://img.shields.io/badge/dependencies-1%20(pluggy)-10b981.svg)](#quickstart-in-60-seconds)
[![Rust: #![forbid(unsafe_code)]](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe_code)%5D-orange.svg)](#architecture-and-core-primitives)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](pyproject.toml)
[![Types: Mypy Strict](https://img.shields.io/badge/types-mypy%20strict-blue.svg)](pyproject.toml)

*Diataxis register: Explanation and Flagship Entrypoint.*

**`tqr-core`** provides a zero-domain, white-label AI agent microkernel built on `pluggy`, flat single-level XDG configuration, atomic generations, a native Rust `cdylib` / Python dual-kernel, read-only FTS5 vaults, Knowledge Palace v2, a durable SQLite OS control plane, and `harness-pack/v1.1`.

Monolithic agent workspaces tangle private domain logic, credentials, and personal paths inside one repository. Teams therefore struggle to publish reusable core tooling safely. `tqr-core` resolves that conflict cleanly by keeping domain code out of core and mounting packs and sidecar external runtime plugins dynamically across 19 `@hookspec` contracts.

---

## When NOT to Use

* **Single-script prototypes or throwaway notebooks:** Skip this hexagonal microkernel when one small script needs no pack boundaries, schema validation, or multi-environment isolation.

* **Cloud-hosted multi-tenant SaaS orchestration:** `tqr-core` binds strictly to loopback (`<loopback>:8010/os`) and local POSIX generations, so deploy a dedicated distributed scheduler for remote cluster control.

* **Binary blob or streaming dataset storage:** Local XDG vaults mount read-only SQLite FTS5 indexes and text governance artifacts; store gigabyte media or model weights in object storage instead.

---

## Purpose and Target Use Cases (`v2.2.0`)

1. **Zero-Domain Open-Core Separation (`harness-pack/v1.1` & `PackGateway`):** Core holds zero domain logic and requires only `pluggy>=1.5.0`. External packs and sidecar plugins extend CLI commands, MCP tools and resources, FastAPI routes, Workbench tabs, Gate-0 rules, host assets, Knowledge Palace wings, factory lines, workflows, data vaults, subagent personas, skill chains, PreToolUse middleware, PostToolUse verifiers, security profiles, CommandAdvisor guidance, organizational topology, and opaque context codecs (`register_context_codecs`) across 19 `@hookspec` contracts.

2. **Native Rust `cdylib` Speed with Pure-Python Portability (`tqr.kernel`):** Compiled Rust crate `tqr_core_rs` (`["rlib", "cdylib"]`, `#![forbid(unsafe_code)]` in core algorithms, zero external crates, 10 C-ABI exports) loads transparently via PyO3 or `ctypes.CDLL` to accelerate Gate-0 byte scanning, fast search, SHA-256, binary Merkle roots, Kahn DAG sorting, RRF scoring, Palace PageRank, and Pulse rollups. When absent, `get_kernel()` falls back transparently to bit-identical Python `3.11+` stdlib (`python -S`).

3. **15-Event / 18-Capability Lifecycle Hook v2 (`tqr.hooks`):** Enforces strict PreToolUse envelope isolation, declarative pack-rule scoping, and a `<= 8000`-character output ceiling across 15 lifecycle events (`SessionStart` through `SessionEnd`) and 18 built-in capabilities (including 15s TTL `flock` Bernstein write locks, Gate-0 Rule 10 inline `python -c` blocking, polyglot PostToolUse syntax verifiers, 5-Whys failure streak detection, and subagent depth guards).

4. **Bidirectional `agy <-> tqr` Web OS, Read-Only FTS5 Vaults, and Knowledge Palace v2 (`tqr.vaults`, `tqr.palace`, `tqr.server`):** `VaultMountService` opens external SQLite FTS5 corpora strictly via `mode=ro&immutable=1` (`0` WAL/SHM writes); `PalaceGraph` runs deterministic Personalized PageRank, FSRS v5 scheduling, and `corpus_lending` over `palace.tunnels/2.0` edges; and `<loopback>:8010/os` exposes live AGY inspection, Streamable HTTP MCP, RFC 8288/9727 Agent Readiness, SSE Event Spine, hardware-aware compute/container routing, and durable SQLite WAL control-plane state.

5. **Composable MCP Server with 13 Core Tools, 13 `tqr://` Resources, and `skills-lock.json` (`tqr.mcp`):** Exposes 13 immutable core tools (including `compute_route`, `skill_list`, `skill_search`, `skill_show`, and `gateway_codecs`), dynamic pack/plugin tools, 13 read-only `tqr://` resources, `--profile full|triad|minimal` / `--shortlist` token controls, and SHA-256 `verify_skills_lock()` tamper detection wired into `harness_doctor`.

6. **Multi-Machine Profiles, `< 20,000`-Token Skill Budget Projection, and Zero-Warning `agy 1.6.4+` / `Kilo AI` Adapters:** `PackRegistry` discovers `~/.local/share/<slug>/plugins/*/pack.toml` and companion Tier-0 `<slug>-maintenance` with `active | suspended | ignored` lifecycle states in `packs.lock` and enforces `--profile` (`default`, `minimal`, `legacy-ai`, `home-private`, `work-clean`) visibility. `tqr.installer` provides first-class `tqr install` and transactional `tqr update`, projects budget-bounded `agy 1.6.4+` plugin bundles (`plugin.json` `2.2.0`, `assets/logo.svg`, normalized `agents/*.md`, `1` compact L0 `always_on` + `model_decision` `rules/*.md`, `< 20,000`-token projected `skills/*/SKILL.md` with overflow catalog, stdio `mcp_config.json`, root 6-stage `protojson` `hooks.json <= 8,000` chars under `.gemini/config/`), full `Kilo AI` `.kilocode/` + `.kilocodemodes` custom modes, four `0755` shims, and `infrastructure/` Docker/WSL templates.

---

## Architecture and Core Primitives

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for trade-off rationale and Rostra ADRs, or [docs/SPECIFICATION.md](docs/SPECIFICATION.md) for normative contracts.

```text
  ~/src/<slug>/<slug>-core/ (Hexagonal Zero-Domain Microkernel, v2.2.0)
        |
        +--> Flat XDG Hub (~/.config/<slug>/)
        |      |-- identity.toml | config.toml | conf.d/*.toml | profiles/*.toml | packs.lock (active|suspended|ignored)
        |
        +--> Dual-Kernel Runtime (tqr.kernel.get_kernel)
        |      |-- rust/tqr_core_rs (rlib + cdylib, 10 C-ABI exports, 0 crates) <-> fallback_py (python -S)
        |
        +--> Deterministic Protocols, Vaults, Palace & Sibling Bridges
        |      |-- OKF | QUIPU/2.1 | QLOOM/2.0 | TOON | Gate-0 | VaultMountService (mode=ro&immutable=1)
        |      |-- PalaceGraph v2 (PPR + FSRS v5 + corpus_lending) | Compute & Container Bridges
        |
        +--> Pack SDK (tqr.sdk: 19 @hookspec + PackGateway + TqrClient via harness-pack/v1.1)
        |      |-- 12 Starter Batteries | Public Packs | Local Packs | Companion <slug>-maintenance | Sidecar Plugins
        |
        +--> Composable Hosts, Adapters & Atomic Lifecycle
               |-- 70 CLI cmds (incl. install, update, container) | tqr-mcp (13 core tools + 13 tqr:// resources) | tqr-hook v2
               |-- Bidirectional agy <-> tqr OS (<bind_host>:8010/os) | agy 1.6.4+ (<20k budget) & Kilo AI adapters
```

### Foundation and Knowledge Primitives

| Primitive | Module Anchor | Responsibility |
| :--- | :--- | :--- |
| **BrandProfile & Flat XDG** | `tqr.identity`, `tqr.config` | Single-slug validation, `conf.d/`, `profiles/`, `migrate_config_schema()`, Draft 2020-12 schema |
| **Pack SDK v1.1** | `tqr.sdk` | `HarnessPackSpec` (`19` `@hookspec`), `PackGateway`, `TqrClient`, `PackRegistry` (`active\|suspended\|ignored`) |
| **Governance & Dual-Kernel** | `tqr.protocols`, `tqr.kernel` | `OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, `Gate-0`, Rust `cdylib` (`10` C-ABI exports) + stdlib fallback |
| **Vaults, Palace & Bridges** | `tqr.vaults`, `tqr.palace`, `tqr.bridges` | `mode=ro&immutable=1` FTS5 mounts, `palace.tunnels/2.0` (PPR + FSRS v5), Compute/Container & sibling bridges |

### Runtime Hosts, Adapters, and Lifecycle Primitives

| Primitive | Module Anchor | Responsibility |
| :--- | :--- | :--- |
| **Manifest-Driven Installer & Updater** | `install.py`, `tqr.installer` | 7-step `tqr install`, transactional `tqr update`, 4 shims, zero-warning `agy 1.6.4+` plugin, `Kilo AI` |
| **TransactionEngine & Firewall** | `tqr.lifecycle` | `--dry-run`, `wal.jsonl`, Merkle roots, `os.replace()`, 5-layer `publish-audit --strict` |
| **CLI & Hook v2 Runner** | `tqr.cli`, `tqr.hooks` | `70` generic core CLI subcommands plus `15`-event / `18`-capability `tqr-hook` (`agy` `protojson`, `<= 8000` chars) |
| **MCP & Bidirectional OS** | `tqr.mcp`, `tqr.server` | `13` core tools, `13` `tqr://` resources, `skills-lock.json`, `54` core routes (`<loopback>:8010/os`) |

---

## Quickstart in 60 Seconds

Install `tqr-core` (Python `3.11+`), preview the installer with zero disk writes, then inspect live health, resources, and Workbench endpoints.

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

# 4. Run the five-layer publication firewall and start the Workbench on loopback port 8010
tqr publish-audit --strict --require-allowlist --require-receipt . --json
tqr serve --port 8010
```

The Workbench binds strictly to `<loopback>:8010/os`, running side-by-side beside preserved legacy workspaces on `<loopback>:8001` with zero port conflicts.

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

## Documentation Navigation

Each document isolates one Diataxis quadrant so operators locate tutorials, procedures, specifications, and diagnostics quickly.

### Core Guides and Operations

| Guide | Quadrant | Scope |
| :--- | :--- | :--- |
| [Quickstart & Onboarding](docs/QUICKSTART_AND_ONBOARDING.md) | Tutorial | Five-minute Linux, WSL2, macOS setup and first pack |
| [Install & Operations Runbook](docs/INSTALL_AND_OPERATIONS.md) | How-To | `tqr install`, `tqr update`, zero-warning `agy 1.6.4+`/`Kilo AI` adapters, Day-2 ops, `gen-NNNN` rollback |
| [Architecture Guide](docs/ARCHITECTURE.md) | Explanation | Hexagonal core, Rust `cdylib`, Palace v2, SQLite OS, Rostra ADRs |
| [Agent Router](AGENTS.md) & [Release Log](CHANGELOG.md) | Reference | Repository invariants and Keep a Changelog `v2.2.0` |

### Normative Specifications and API Contracts

| Reference | Quadrant | Scope |
| :--- | :--- | :--- |
| [Normative Specification](docs/SPECIFICATION.md) | Spec | `harness-pack/v1.1`, MCP resources, 15-event hook ABI, Merkle FSM |
| [Pack SDK Reference](docs/PACK_SDK_REFERENCE.md) | Reference | `pack.toml`, `factory.yaml`, all 19 `@hookspec` hooks, `PackGateway`, plugin states |
| [Configuration Reference](docs/CONFIGURATION_REFERENCE.md) | Reference | TOML keys, `migrate_config_schema()`, `packs.lock` states, `0600` secrets |
| [CLI, MCP & OS API Reference](docs/CLI_MCP_AND_OS_API_REFERENCE.md) | Reference | `70` CLI cmds, `13` tools + `13` `tqr://` resources, `protojson` hooks, `54` REST routes |

### Security, Diagnostics, Governance, and Examples

| Document | Quadrant | Scope |
| :--- | :--- | :--- |
| [Security & Publication Firewall](docs/SECURITY_AND_PUBLICATION_FIREWALL.md) | Security | Threat model, Gate-0 rules, 5-layer `publish-audit --require-receipt` |
| [Troubleshooting & Debugging](docs/TROUBLESHOOTING_AND_DEBUGGING.md) | Playbook | WSL2 `/mnt/c`, APFS, `agy`/`Kilo AI`, `skills-lock.json`, `:8010`, WAL fixes |
| [Usage & Examples Cookbook](docs/USAGE_AND_EXAMPLES.md) | Cookbook | End-to-end recipes backed by `examples/01..03_*.py` |
| [Operational Guide](SKILL.md), [Disclosure Policy](SECURITY.md), [Contributor Rules](CONTRIBUTING.md) | Governance | Agent operational manual, disclosure policy, PR rules |

Runnable zero-mutation Python examples live in [Custom Brand Dry-Run](examples/01_custom_brand_dry_run.py), [Minimal Pack Plugin](examples/02_minimal_pack_plugin.py), and [Profile Switch & Doctor](examples/03_profile_switch_and_doctor.py).

---

## License

MIT License. Read [the MIT license terms](LICENSE) and [attribution notices](NOTICE) for full details.
