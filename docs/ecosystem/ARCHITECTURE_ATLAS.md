# TQR Public Ecosystem Architecture Atlas

TQR separates a zero-plugin-knowledge AI agent microkernel from starter batteries, public domain packs, and local runtime state. The ecosystem spans `26` clean-room Git repositories locally and four flat single-level XDG directories. Those repositories map to the 4-repo split-visibility topology under `https://github.com/toqkor` ([GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md)): `tqr-core` and `tqr-packs` publish as `--public` MIT, while `tqr-genesis` and `tqr-maintenance` publish as `--private`. Every external module attaches through the `harness-pack/v1.1` wire protocol (`24` `pluggy` `@hookspec` contracts). That boundary enforces `Plugin -> Core` inversion of control, bio-cybernetic homeostasis, dual Rust/Python parity, atomic rollbacks, and a five-layer firewall.

## Architectural Invariants

| Invariant | Enforcement Mechanism | Scope |
| :--- | :--- | :--- |
| Zero plugin knowledge in core | AST static tests (`test_plugin_manager_architecture.py`), `ConformanceBench v2` | `tqr-core/src/tqr/` (`0` hardcoded battery or pack names) |
| Inversion of control (`Plugin -> Core`) | `HarnessPackSpec` (`24` `@hookspec` contracts, namespace `harness_pack_v1`) | All batteries, public packs, and opaque local extensions |
| Single-slug white-label portability | `BrandProfile` (`identity.toml`) + Flat Single-Level XDG paths | Linux, WSL2, macOS (`0` `/<slug>/<slug>` nesting) |
| Dual-kernel bit-level parity | `tqr_core_rs` (crate-wide `#![forbid(unsafe_code)]` + `--serve-stdio`) <-> `fallback_py.py` | `12` algorithmic primitives across native binary RPC and `python -S` |
| Bounded host IDE overhead | `AGY_RULES_TOKEN_BUDGET = 20000`, `MAX_HOOK_OUTPUT_CHARS = 8000` | `6` host IDE adapters and `tqr-hook` v2 runner |
| Read-only external storage safety | SQLite URI `mode=ro&immutable=1` + `LegacyImmutabilityError` guard | `VaultMountService` and `TransactionEngine` |
| Atomic state transitions | POSIX flock, hash-chained `wal.jsonl`, binary Merkle `gen-NNNN`, `os.replace()` | Installer, updater, Plugin Manager, maintenance healer |
| Independent verification separation | `author != verifier` enforcement across `OKF`, `evals_governance`, and councils | SDD factory conveyor and enterprise governance |
| Zero-leakage public egress | 5-layer `publish_audit.py` + monotonic `register_audit_extensions` | All `26` public repositories and portable bundles |
| Bio-cybernetic shock damping | Mutation Shock Governor, pairwise epistasis matrix, 5-gate quorum | `tqr/evolution/`, `plugins/manager.py`, `evolution.sqlite3` |

## Atlas Contents

1. [Macro Public Architecture](#1-macro-public-architecture)
2. [Zero-Plugin-Knowledge Microkernel Internals](#2-zero-plugin-knowledge-microkernel-internals)
3. [24-Hookspec Extension Bus](#3-24-hookspec-extension-bus)
4. [Core Plugin Manager Lifecycle and Rollback](#4-core-plugin-manager-lifecycle-and-rollback)
5. [Dual-Kernel Pure-Safe Rust Stdio RPC and Pure-Python Parity](#5-dual-kernel-pure-safe-rust-stdio-rpc-and-pure-python-parity)
6. [Lifecycle Hook v2 Pipeline](#6-lifecycle-hook-v2-pipeline)
7. [Composite Public Subsystem 1: Extensible Web OS Shell](#7-composite-public-subsystem-1-extensible-web-os-shell)
8. [Composite Public Subsystem 2: Multi-IDE Host Projection and MCP Federation](#8-composite-public-subsystem-2-multi-ide-host-projection-and-mcp-federation)
9. [Composite Public Subsystem 3: Knowledge Triad and Read-Only Vaults](#9-composite-public-subsystem-3-knowledge-triad-and-read-only-vaults)
10. [Composite Public Subsystem 4: SDD Software Factory and Multi-Agent Governance](#10-composite-public-subsystem-4-sdd-software-factory-and-multi-agent-governance)
11. [Composite Public Subsystem 5: Evolutionary Immunity and 5-Layer Publication Firewall](#11-composite-public-subsystem-5-evolutionary-immunity-and-5-layer-publication-firewall)
12. [Composite Public Subsystem 6: 3-Layer Verification Pyramid](#12-composite-public-subsystem-6-3-layer-verification-pyramid)
13. [Clean-Room Repository Reference Matrix (26 Clean-Room Repos and `toqkor` GitHub Visibility)](#13-clean-room-repository-reference-matrix-26-clean-room-repos-and-toqkor-github-visibility)
14. [Composite Public Subsystem 7: Observability, Hash-Chained Audit, and 6-State Service Supervisor](#14-composite-public-subsystem-7-observability-hash-chained-audit-and-6-state-service-supervisor)
15. [Composite Public Subsystem 8: Bio-Cybernetic Evolution, Homeostasis, Genetics, Ethology, and Mechanical Shock Damping](#15-composite-public-subsystem-8-bio-cybernetic-evolution-homeostasis-genetics-ethology-and-mechanical-shock-damping)

---

## 1. Macro Public Architecture

TQR organizes source repositories inside a plain parent umbrella workspace (`$SRC_ROOT/tqr/`, intentionally outside Git) while keeping every child repository on an independent clean-genesis commit graph. Clean-room repositories span three architectural tiers: `3` Tier-0 engines (`tqr-core` public, `tqr-genesis` and `tqr-maintenance` private), `12` Tier-1 starter batteries, and `11` Tier-2 public domain packs (`toqkor/tqr-packs`). Runtime state projects into four flat single-level XDG directories and `0755` user shims. Machine-local private extensions stay local (`0` remotes) behind an opaque `packs.lock` boundary with zero presence in public source trees or catalogs ([GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md)).

```mermaid
flowchart TD
    subgraph umbrella["Plain Umbrella Workspace ($SRC_ROOT/tqr - Outside Git)"]
        subgraph tier0["Tier-0 Clean-Room Engines (3 Repos: tqr-core Public, tqr-genesis & tqr-maintenance Private)"]
            core["tqr-core (Zero-Plugin Microkernel + Pure-Safe Rust | GitHub Public)"]
            genesis["tqr-genesis (Bare-Stdlib Genome Compiler + ConformanceBench v2 | GitHub Private)"]
            maint["tqr-maintenance (Intake + Drift/Heal + SemVer + Clean Export | GitHub Private)"]
        end

        subgraph tier1["Tier-1 Starter Batteries (12 Repos -> toqkor/tqr-packs Public)"]
            catalog["tqr-packs/catalog.toml (Declarative Registry + Presets)"]
            batteries["12 Starter Batteries (tqr-packs/batteries/battery-*)"]
            catalog --> batteries
        end

        subgraph tier2["Tier-2 Public Domain Packs (11 Repos -> toqkor/tqr-packs Public)"]
            fleet["tqr-packs/packs-public-fleet.factory.yaml (ofs/v1)"]
            pubpacks["11 Public Domain Packs (tqr-packs/public/*)"]
            fleet --> pubpacks
        end
    end

    subgraph local_ext["Opaque Local Extension Boundary (Machine-Local Only)"]
        priv_boundary["Quarantined Local Extensions (tier=private, allow_public_release=false, 0 Remotes)"]
        profile_gate["Profile Quarantine Gate (Blocked under minimal and work-clean)"]
        priv_boundary --> profile_gate
    end

    subgraph xdg["Flat Single-Level XDG Runtime Planes (Single-Slug BrandProfile)"]
        cfg["XDG_CONFIG_HOME/tqr (identity.toml, config.toml, packs.lock, conf.d, profiles, secrets 0600)"]
        data["XDG_DATA_HOME/tqr (installed-packs, plugins, skills, skills-lock.json, host-adapters, indexes, vaults)"]
        state["XDG_STATE_HOME/tqr (current -> generations/gen-NNNN, control_plane.sqlite3, wal.jsonl, backups, hooks)"]
        cache["XDG_CACHE_HOME/tqr (native/tqr-core-rs, wheels, rebuildable caches)"]
        shims["~/.local/bin Shims (tqr, tqr-mcp, tqr-hook, tqr-maintenance)"]
    end

    batteries -->|"harness-pack/v1.1 @hookimpl"| core
    pubpacks -->|"harness-pack/v1.1 @hookimpl"| core
    maint -->|"harness-pack/v1.1 @hookimpl"| core
    profile_gate -.->|"Opaque Runtime Discovery Only (packs.lock)"| core
    genesis -->|"Read-Only AST Genome Lock + Conformance Gate"| core

    core --> cfg
    core --> data
    core --> state
    core --> cache
    core --> shims
    maint --> state
    maint --> data
```

**Boundary contract highlights:**
- **Externalized Catalog Discovery:** `tqr-core` reads starter battery presets (`minimal`, `recommended`, `full-generic`) and plugin metadata from `tqr-packs/catalog.toml` at runtime. Core embeds zero battery names in source code.
- **Flat Single-Level XDG Storage:** Every runtime root maps to one slug segment (`XDG_*_HOME/<slug>`) derived from `identity.toml`. That flat layout eliminates double-nested paths and keeps white-label forks (`--slug atlas`) self-contained.
- **Opaque Local Boundary:** Quarantined local extensions attach solely via `packs.lock` and dynamic `pluggy` hooks on the operator's host. Under `work-clean` or `minimal` profiles, `PackRegistry` and `PluginManager` refuse to load or activate any quarantined plugin.

---

## 2. Zero-Plugin-Knowledge Microkernel Internals

The `tqr-core/src/tqr/` package holds `67` core Python modules (`66` `.py` files plus `py.typed`) across `13` domain-agnostic subsystems. It pairs with the pure-safe Rust crate `rust/tqr_core_rs/` (`lib.rs`, `algorithms.rs`, `main.rs`, crate-wide `#![forbid(unsafe_code)]`). Core boots cleanly with zero plugins installed. It provides diagnostics, config validation, protocols, atomic generations, and the Plugin Manager. Core also hosts the Observability Supervisor, Evolution Governor, MCP server, hook runner, and Web OS shell.

```mermaid
flowchart TD
    subgraph entry["Core Entrypoints and Control Plane"]
        s10["10. Unified CLI (cli/: main, commands_core, commands_extended - 4 modules, 76 commands)"]
        s9["9. MCP Federation (mcp/: server - 2 modules, 20 tools, 13 tqr:// resources)"]
        s8["8. Lifecycle Hooks v2 (hooks/: runner, middleware, prevention_triad - 4 modules)"]
        s11a["11a. Web OS Server (server/: app 76 routes, workbench_ui 14 views, storage_sqlite, agy_bridge, readiness - 6 modules)"]
    end

    subgraph orchestration["Plugin, SDK, Lifecycle, Observability, and Evolution"]
        s2["2. HarnessPack SDK (sdk/: hookspecs 24, pack_manifest, registry, bridges, schemas, client - 7 modules)"]
        s3["3. Core Plugin Manager (plugins/: manager + Shock Governor - 2 modules)"]
        s6["6. Lifecycle and Firewall (lifecycle/: transactions, generations, publish_audit, relocate_rebrand - 5 modules)"]
        s7["7. Installer and Host Projection (installer/: preflight, presets, planner, updater, wizard - 6 modules)"]
        s12["12. Observability and Healing (observability/: store, services, formatter, exporter - 5 modules)"]
        s13["13. Bio-Cybernetic Evolution (evolution/: genetics, homeostasis, evolution.sqlite3 - 3 modules)"]
    end

    subgraph foundation["Foundational Kernel, Protocols, Knowledge, and Bridges"]
        s1["1. Identity and Config (root: __init__, identity, config + py.typed - 4 files)"]
        s4["4. Dual-Kernel and FSME (kernel/: rust_bridge, fallback_py, fast_search, fsm_pdd - 5 modules)"]
        rs["Rust Crate tqr_core_rs (lib.rs, algorithms.rs, main.rs - 12 stdio RPC opcodes)"]
        s5["5. Core Protocols (protocols/: gate0, ofs, okf, qloom, quipu, toon - 7 modules)"]
        s11b["11b. Palace, Vaults, Bridges (palace/graph, vaults/service, bridges/compute+siblings - 7 modules)"]
    end

    s10 --> s2
    s10 --> s3
    s10 --> s6
    s10 --> s7
    s10 --> s12
    s10 --> s13
    s9 --> s2
    s9 --> s3
    s9 --> s11b
    s9 --> s12
    s9 --> s13
    s8 --> s2
    s8 --> s5
    s8 --> s12
    s11a --> s2
    s11a --> s3
    s11a --> s11b
    s11a --> s12
    s11a --> s13

    s3 --> s2
    s3 --> s6
    s3 --> s7
    s3 --> s12
    s3 --> s13
    s12 --> s2
    s12 --> s6
    s13 --> s2
    s13 --> s6
    s13 --> s12
    s7 --> s6
    s6 --> s1
    s2 --> s1
    s5 --> s4
    s6 --> s4
    s11b --> s4
    s11b --> s5
    s4 <--> rs
```

| # | Subsystem | Directory | Files | Primary Responsibilities |
| :-: | :--- | :--- | :-: | :--- |
| 1 | Identity & Config | `tqr/` (root) | `3` `.py` + `py.typed` | `BrandProfile`, flat XDG path resolution, `config.schema.json` validation, 5 runtime profiles |
| 2 | HarnessPack SDK | `tqr/sdk/` | `7` `.py` | `24` `@hookspec` contracts, `PackRegistry`, `PackBridgeHub`, opaque `PackGateway`, `TqrClient` |
| 3 | Core Plugin Manager | `tqr/plugins/` | `2` `.py` | Catalog discovery, 4-source staging, 5-step pre-flight, Shock Governor, atomic rollback |
| 4 | Dual-Kernel & FSME | `tqr/kernel/` + `rust/` | `5` `.py` + `3` `.rs` | `12` Rust/Python parity algorithms, `--serve-stdio` pipe bridge, path-jailed search, FSME/PDD models |
| 5 | Core Protocols | `tqr/protocols/` | `7` `.py` | `Gate-0`, `OFS/v1`, `OKF v0.2/v0.3`, `QLOOM/2.0`, `QUIPU/2.1`, `TOON` |
| 6 | Lifecycle & Firewall | `tqr/lifecycle/` | `5` `.py` | `TransactionEngine`, hash-chained `WAL`, `gen-NNNN` Merkle snapshots, `publish_audit.py`, `rebrand` |
| 7 | Installer & Projection | `tqr/installer/` | `6` `.py` | Platform pre-flight, dynamic preset loader, 6-IDE `adapt_workspace`, `updater`, interactive wizard |
| 8 | Lifecycle Hooks v2 | `tqr/hooks/` | `4` `.py` | 15 canonical + 6 host IDE `protojson` events, 18 middlewares, `prevention_triad`, `<= 8,000`-char cap |
| 9 | MCP Server | `tqr/mcp/` | `2` `.py` | JSON-RPC 2.0 (`2025-03-26`), `20` core tools (`obs_monitor`, `evo_governor`), `13` `tqr://` resources |
| 10 | Unified CLI | `tqr/cli/` | `4` `.py` | `76` core commands (`logs`, `services`, `audit-log`, `heal`, `evolve`), dynamic pack commands |
| 11 | Server, Palace, Vaults, Bridges | `tqr/{server,palace,vaults,bridges}/` | `13` `.py` | Loopback FastAPI (`76` routes), Zero-CDN Workbench (`14` views), SQLite WAL, `PalaceGraph`, RO vaults |
| 12 | Observability & Healing | `tqr/observability/` | `5` `.py` | `3` WAL stores (`logs`, `audit`, `monitoring`), 6-state Supervisor, ANSI formatter, 8-format exporter |
| 13 | Bio-Cybernetic Evolution | `tqr/evolution/` | `3` `.py` | Genotype AST diff, Fisher-Kimura shock governor, epistasis matrix, homeostasis, `evolution.sqlite3` |

---

## 3. 24-Hookspec Extension Bus

All runtime extensibility flows through `HarnessPackSpec` (`tqr/sdk/hookspecs.py`, namespace `harness_pack_v1`). Core creates a `pluggy.PluginManager` and falls back to `_FallbackPluginManager` under bare `python -S` stdlib mode. `PackRegistry` discovers enabled plugins via `harness.packs.v1` entrypoints and `pack.toml` manifests, then aggregates hook outputs through `PackBridgeHub` and `PackGateway`. Plugins import or duck-type `@hookimpl`; core never imports any plugin package.

```mermaid
flowchart LR
    subgraph plugins["External Plugins (Plugin -> Core Inversion of Control)"]
        bat["Tier-1 Starter Batteries (@hookimpl)"]
        pub["Tier-2 Public Domain Packs (@hookimpl)"]
        loc["Opaque Local Plugins (@hookimpl via packs.lock)"]
    end

    subgraph bus["24-Hookspec Bus (HarnessPackSpec / harness_pack_v1)"]
        reg["PackRegistry (pluggy PluginManager + Stdlib Fallback)"]

        subgraph actions["Actions and Runtime Surfaces (15 Hookspecs)"]
            h_surf["CLI + MCP Tools/Resources + FastAPI Routers + Workbench Views + Host Assets"]
            h_know["Palace Wings + Factory Lines + Workflows + Data Vaults + Context Codecs"]
            h_org["Agents + Skill Chains + Org Topology + Monitored Services"]
        end

        subgraph filters["Policy, Verification, Evolution, and Theme Filters (8 Hookspecs)"]
            h_sec["register_gate0_rules + register_pretool_middleware + register_posttool_verifiers + register_security_profiles + register_command_advisor"]
            h_ext["register_workbench_assets (CSS/ES6 Priority) + register_audit_extensions (Monotonic Firewall) + register_evolution_policies (Homeostasis)"]
        end

        subgraph life["Lifecycle Callbacks (1 Hookspec, 5 Events)"]
            h_lc["register_plugin_lifecycle (on_install, on_activate, on_update, on_deactivate, on_uninstall)"]
        end
    end

    subgraph consumers["Core Microkernel Consumers (Zero Static Plugin Imports)"]
        hub["PackBridgeHub and Opaque PackGateway"]
        c_cli["CLI + MCP Server + FastAPI/Workbench"]
        c_hook["Hook v2 Pipeline + publish_audit.py + ServiceSupervisor + EvolutionHomeostasis"]
        c_pm["Core Plugin Manager (manager.py)"]
    end

    bat --> reg
    pub --> reg
    loc --> reg

    reg --> h_surf
    reg --> h_know
    reg --> h_org
    reg --> h_sec
    reg --> h_ext
    reg --> h_lc

    h_surf --> hub
    h_know --> hub
    h_org --> hub
    h_sec --> hub
    h_ext --> hub
    h_lc --> c_pm

    hub --> c_cli
    hub --> c_hook
```

```mermaid
classDiagram
    class HarnessPackSpec {
        +str HOOKSPEC_NAMESPACE
        +register_cli_commands(subparsers)
        +register_mcp_tools()
        +register_fastapi_routers()
        +register_workbench_views()
        +register_gate0_rules()
        +register_host_assets()
        +register_palace_wings()
        +register_factory_lines()
        +register_workflows()
        +register_data_vaults()
        +register_agents()
        +register_skill_chains()
        +register_pretool_middleware()
        +register_posttool_verifiers()
        +register_security_profiles()
        +register_command_advisor()
        +register_org_topology()
        +register_mcp_resources()
        +register_context_codecs()
        +register_workbench_assets()
        +register_audit_extensions()
        +register_plugin_lifecycle()
        +register_monitored_services()
        +register_evolution_policies()
    }

    class PackInfo {
        +str name
        +str version
        +str tier
        +str protocol
        +str entry_module
        +bool private_quarantined
        +bool allow_public_release
        +int max_hook_chars
    }

    class PackRegistry {
        +PluginManager pm
        +discover(config, verify_lock, include_disabled) PackRegistry
        +register_plugin(plugin, pack_info)
        +list_packs() list
        +get_pack(name) PackInfo
    }

    class PackBridgeHub {
        +PackRegistry registry
        +mcp_tools() list
        +workbench_assets() list
        +audit_extensions() list
        +plugin_lifecycle() list
        +monitored_services() list
        +evolution_policies() list
        +context_codecs() list
        +summary() dict
    }

    class PackGateway {
        +PackRegistry registry
        +list_codecs() list
        +encode(codec_id, payload)
        +decode(codec_id, payload)
        +verify(codec_id, payload)
        +normalize(codec_id, payload)
        +snapshot() dict
    }

    class ExternalPlugin {
        +str name
        +str version
        +str pack_protocol
        +register_workbench_assets()
        +register_audit_extensions()
        +register_plugin_lifecycle()
        +register_monitored_services()
        +register_evolution_policies()
    }

    PackRegistry --> HarnessPackSpec : registers spec
    PackRegistry o-- PackInfo : tracks manifests
    PackBridgeHub --> PackRegistry : aggregates 24 hooks
    PackGateway --> PackBridgeHub : opaque codec seam
    ExternalPlugin ..> HarnessPackSpec : implements @hookimpl
```

---

## 4. Core Plugin Manager Lifecycle and Rollback

`tqr/plugins/manager.py` executes every plugin install, activate, deactivate, update, and uninstall operation through a pure-stdlib transactional pipeline. Sources resolve across four transports: `catalog.toml` slugs, local directories, verified `.tar.gz`/`.tgz`/`.whl`/`.zip` archives, and Git sparse-checkout repositories. Archive extraction blocks symlinks and path traversal, while Git cloning uses `list[str]` argv without shell expansion. Before mutating disk, every staged artifact clears five pre-flight checks. After committing `gen-NNNN`, any error inside a lifecycle callback or `adapt_workspace()` triggers automatic rollback to the prior generation and `packs.lock`.

```mermaid
stateDiagram-v2
    [*] --> CatalogOrExternal : catalog.toml / Local Dir / Archive / Git Sparse
    CatalogOrExternal --> Staged : Stage in TempDir + SHA-256 Digest Check
    Staged --> Rejected : 5-Step Pre-Flight Fails (Schema, SemVer, Deps, AST/8k, Profile)
    Rejected --> [*]

    Staged --> Committed : TransactionEngine (WAL + Merkle gen-NNNN + packs.lock)
    Committed --> Active : on_install + on_activate + adapt_workspace OK
    Committed --> Suspended : activate=false + adapt_workspace OK
    Committed --> RolledBack : Lifecycle Hook or adapt_workspace Fails
    RolledBack --> [*] : _restore_post_commit_rollback restores prev gen-NNNN

    Active --> Suspended : deactivate_plugin (on_deactivate + gen-NNNN)
    Suspended --> Active : activate_plugin (on_activate + gen-NNNN)
    Suspended --> Ignored : packs.lock state=ignored
    Ignored --> Active : activate_plugin

    Active --> Updating : update_plugin (New Stage + Pre-Flight)
    Updating --> Active : on_update + Atomic current Flip + adapt_workspace OK
    Updating --> RolledBack : Pre-Flight or Post-Commit Failure

    Active --> Uninstalled : uninstall_plugin (on_uninstall + gen-NNNN)
    Suspended --> Uninstalled : uninstall_plugin (optional purge_state)
    Uninstalled --> [*]
```

```mermaid
sequenceDiagram
    participant Op as Operator (CLI / MCP / OS API)
    participant PM as PluginManager (manager.py)
    participant Src as SourceResolver (4 Transports)
    participant Pre as PreflightGate (5 Steps)
    participant Tx as TransactionEngine (WAL + gen-NNNN)
    participant Hook as PluginLifecycle (Isolated Registry)
    participant Adapt as adapt_workspace (Host Projection)

    Op->>PM: install_plugin(source, ref, sha256, activate)
    PM->>Src: _resolve_and_stage_source(catalog / dir / archive / git sparse)
    Src-->>PM: staged_dir + source_uri + install_mode (managed or linked)

    PM->>Pre: preflight_verify_plugin(config, staged_dir)
    Note over Pre: 1. pack.toml schema + protocol | 2. requires_core SemVer | 3. depends_on | 4. AST/CWE-78/BiDi + <=8000c | 5. work-clean guard
    Pre-->>PM: PackInfo + 0 preflight errors

    PM->>PM: Compute manifest_sha256 + Snapshot prev_generation, packs.lock, config.toml
    PM->>Tx: execute(ExecutionPlan: current symlink + packs.lock + battery config)
    Tx->>Tx: Append hash-chained wal.jsonl + Compute Merkle root + Flip current -> gen-NNNN
    Tx-->>PM: committed=true, generation=gen-NNNN, merkle_root

    PM->>Hook: _invoke_plugin_lifecycle_hook(on_install, on_activate)
    PM->>Adapt: adapt_workspace(fresh_config, fresh_registry)

    alt Lifecycle hook and adapt_workspace succeed
        Adapt-->>PM: committed=true (skills-lock.json + host adapters updated)
        PM-->>Op: ok=true, generation=gen-NNNN, merkle_root
    else Post-commit hook or adapt_workspace raises error
        PM->>Tx: _restore_post_commit_rollback(prev_generation, prev_lock, prev_cfg)
        Tx-->>PM: Previous gen-NNNN and packs.lock restored
        PM-->>Op: ok=false, rolled_back=true, error detail
    end
```

---

## 5. Dual-Kernel Pure-Safe Rust Stdio RPC and Pure-Python Parity

Performance-critical scanning, cryptographic hashing, graph traversal, and telemetry rollups execute inside the zero-dependency, pure-safe Rust crate `tqr-core/rust/tqr_core_rs/` (`rlib` plus `[[bin]] tqr-core-rs`). All three Rust modules (`lib.rs`, `algorithms.rs`, `main.rs`) enforce `#![forbid(unsafe_code)]` with `0` `cdylib`, `0` `unsafe` tokens, and `0` C-ABI/FFI symbols. At runtime, `tqr.kernel.get_kernel()` selects `_StdioPipeRustBackend` (`tqr-core-rs --serve-stdio`, `ABI_VERSION = 2`, `PROTOCOL_VERSION = 1`, `MAX_FRAME_BYTES = 64 MiB`). When `TQR_FORCE_PY_KERNEL=1` or no binary exists, it falls back transparently to `FallbackPythonKernel` (`fallback_py.py`).

```mermaid
flowchart LR
    subgraph callers["Core Microkernel Callers"]
        c_proto["Protocols (QUIPU, QLOOM, Gate-0)"]
        c_pal["Knowledge Palace (PPR, FSRS, Subset, RRF)"]
        c_srv["Server Pulse Telemetry and PII Redaction"]
        c_srch["fast_search.py (Path-Jailed rg / rga / Byte Search)"]
    end

    subgraph selector["Dual-Kernel Selector (tqr/kernel/rust_bridge.py)"]
        gk["get_kernel() + find_rust_binary_path()"]
        adapter["RustKernelAdapter (Unified KernelBackend Protocol)"]
        stdio_be["_StdioPipeRustBackend (tqr-core-rs --serve-stdio, ABI v2 / Proto v1)"]
    end

    subgraph rust_crate["Pure-Safe Rust Binary (rust/tqr_core_rs/ - 0 External Crates, 0 unsafe)"]
        mainrs["main.rs (Stdio Binary Framing Server + Opcodes 0..12)"]
        algo["algorithms.rs (#![forbid(unsafe_code)] - 12 Pure-Safe Primitives)"]
        mainrs --> algo
    end

    subgraph py_fallback["Pure-Python Stdlib Parity (python -S Compatible)"]
        fb["FallbackPythonKernel (fallback_py.py - 12 Matching Primitives)"]
        rg_wrap["bounded_fast_search / bounded_rga_search (validate_search_root + shell=False)"]
    end

    c_proto --> gk
    c_pal --> gk
    c_srv --> gk
    c_srch --> rg_wrap
    rg_wrap -->|"rg/rga absent or fallback"| gk

    gk -->|"1. tqr-core-rs binary or hook"| adapter
    adapter --> stdio_be
    stdio_be <-->|"Status 0 / 1 / 2 + 4B LE Frames"| mainrs
    gk -->|"2. Stdlib Fallback"| fb
    stdio_be -.->|"Graceful Process Fallback"| fb
```

| Primitive | Stdio RPC Opcode (`main.rs`) | Pure-Python Counterpart | Purpose |
| :--- | :--- | :--- | :--- |
| Handshake | Opcode `0` (`_OP_HANDSHAKE`) | Native Python dispatch | Verifies `ABI_VERSION = 2` and `PROTOCOL_VERSION = 1` |
| Multi-Pattern Byte Scan | Opcode `1` (`scan_bytes`) | `scan_bytes_py` | Deterministic `(pattern_idx, byte_offset, line_no)` scanning |
| SHA-256 Digest | Opcode `2` (`sha256_hex`) | `sha256_hex_py` | FIPS 180-4 64-char hex hashing for QUIPU and manifests |
| Binary Merkle Root | Opcode `3` (`merkle_root`) | `merkle_root_py` | Generation integrity tree (`gen-NNNN/manifest.json`) |
| Kahn Topological Sort | Opcode `4` (`kahn_toposort`) | `kahn_toposort_py` | Lexicographically deterministic QLOOM wave ordering and cycle rejection |
| Reciprocal Rank Fusion | Opcode `5` (`rrf_score`) | `rrf_score_py` | Cross-corpus ranking fusion sorted by `(-score, doc_id)` |
| Bounded Fast Search | Opcode `6` (`fast_search_bytes`) | `fast_search_bytes_py` | Case-sensitive/insensitive bounded `(offset, line)` search fallback |
| Palace PageRank | Opcode `7` (`palace_ppr`) | `palace_ppr_py` | Weighted Personalized PageRank over dynamic Palace tunnels |
| Pulse Telemetry Rollup | Opcode `8` (`pulse_rollup`) | `pulse_rollup_py` | Computes `(total, rps, p50, p95, p99, errors)` latency windows |
| Palace Subset Select | Opcode `9` (`palace_subset`) | `palace_subset_py` | Bounded `(max_items, max_cost)` context item selection |
| FSRS v5 Scheduler | Opcode `10` (`palace_fsrs`) | `palace_fsrs_py` | Deterministic 19-weight spaced-repetition review scheduling |
| PII Redaction | Opcode `11` (`redact_pii`) | `redact_pii_py` | Masks emails, secret tokens, and IPv4 literals in telemetry/text |
| Symbol Extraction | Opcode `12` (`symbol_extract`) | `symbol_extract_py` | Extracts `(kind, name, line_no)` declarations from source bytes |

### Batch Stdio RPC Accelerators (`Opcodes 13..17`)

To amortize the `~0.11 ms` per-frame stdio pipe round-trip across whole-directory and multi-record workloads without expanding the `12`-primitive `KernelBackend` export surface, `rust/tqr_core_rs/src/lib.rs:dispatch_inner` delegates Opcodes `13..17` via single-line arms to `pub mod` submodules inside `algorithms.rs`. Every helper in `rust_bridge.py` (`try_rust_*`) returns `None` when `TQR_FORCE_PY_KERNEL=1` or the native binary is absent, falling back transparently to bit-exact Python stdlib paths.

| Accelerator | Stdio RPC Opcode | Rust Submodule (`algorithms.rs`) | Python Bridge Helper (`rust_bridge.py`) | Workload Accelerated |
| :--- | :--- | :--- | :--- | :--- |
| Transactional File + WAL Batch | Opcode `13` | `tx_batch::apply_tx_batch_rpc` | `try_rust_apply_tx_batch` | Atomic `adapt_workspace` / `update` file writes, unchanged skips, and hash-chained `wal.jsonl` flush in 1 frame |
| Publish-Audit Firewall Scan | Opcode `14` | `audit_scan::publish_audit_scan_rpc` | `try_rust_publish_audit_scan` | Whole-repo Layer 2/3/5 scanning (secrets, entropy, Cyrillic, memoized SHA-256 token/path digests, Markdown hygiene, `.py` pre-filter) |
| Gate-0 Batch Scanner | Opcode `15` | `gate0_batch::gate0_scan_batch_rpc` | `try_rust_gate0_scan_batch` | Multi-file BiDi, secret, loopback/RFC1918, CWE-78, and CWE-79 scanning (`gate0.scan_files_batch`) |
| Streaming WAL Chain Verifier | Opcode `16` | `wal_verify::verify_wal_chain_rpc` | `try_rust_verify_wal_chain` | O(1)-RAM `64 KiB` streaming `wal.jsonl` hash-chain verification with seamless Python resume (`mode == 1`) on non-canonical lines |
| Batch SHA-256 & Pack Collector | Opcode `17` | `asset_scan::batch_hash_and_collect_rpc` | `try_rust_batch_hash_and_collect` | Submode `1`: root-jailed SHA-256 verification (`verify_skills_lock`, `verify_generation_merkle`); Submode `2`: multi-pack directory walk (`adapt_workspace`) |

### Measured Before vs. After Performance Benchmarks

Verified across both Rust active (`TQR_FORCE_PY_KERNEL=0`) and Python stdlib fallback (`TQR_FORCE_PY_KERNEL=1`) with 100% bit-exact parity across all 15 live workflows and synthetic Opcode 14..17 edge cases (baselines from profiled pre-optimization runs; post-optimization numbers are unprofiled wall-clock medians):

| Workflow / CLI Command | Baseline (ms) | After Rust (ms) | Speedup (Rust) | After Py Fallback (ms) | Speedup (Py) | Rust vs Py |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `get_kernel()` cached call | `1.7008` | `0.0040` | **425.2x** | `0.0007` | 2429.7x | 0.2x |
| `publish_audit_umbrella` (2,458 files) | `69982.40` | `6395.53` | **10.9x** | `37617.95` | 1.9x | **5.9x** |
| `publish_audit_tqr_core` (240 files) | `11459.59` | `1358.01` | **8.4x** | `3466.79` | 3.3x | **2.6x** |
| `evolution_homeostasis` (cold / warm) | `14880.10` | `2444.25 / 1155.89` | **6.1x / 12.9x** | `8993.08 / 5255.48` | 1.7x / 2.8x | **3.7x / 4.5x** |
| `pack_registry_discover` (66 packs) | `2720.89` | `706.24` | **3.9x** | `732.18` | 3.7x | 1.0x |
| `gate0_scan_tqr_core` (141 files + dyn rules) | `1712.52` | `432.51` | **4.0x** | `2389.14` | 0.7x | **5.5x** |
| `gate0_scan_files_batch_core` (141 files, Op 15) | `n/a` | `33.76` | `n/a` | `1300.47` | `n/a` | **38.5x** |
| `quipu_verify_chain_200` (200 records) | `343.00` | `1.24` | **277.1x** | `4.57` | 75.1x | **3.7x** |
| `verify_wal_chain_live` (29 MB / 60,073 lines) | `1563.43` | `184.61` | **8.5x** | `2449.83` | 0.6x | **13.3x** |
| `adapt_workspace_dry_run` (1,373 actions) | `1421.20` | `150.30` | **9.5x** | `144.11` | 9.9x | 1.0x |
| `qloom_bernstein_150` (150 tasks) | `2760.00` | `67.42` | **40.9x** | `206.76` | 13.3x | **3.1x** |
| `list_generations_live` (50 gens, `verify=True` / `False`) | `419.16` | `63.19 / 3.30` | **6.6x / 127.0x** | `140.40 / 10.19` | 3.0x / 41.1x | **2.2x / 3.1x** |
| `verify_skills_lock_live` (290 skills) | `68.26` | `12.91` | **5.3x** | `56.72` | 1.2x | **4.4x** |
| `validate_config_dir` (cold / warm) | `137.24` | `3.82 / 2.69` | **35.9x / 51.0x** | `3.23 / 2.45` | 42.5x / 56.0x | 0.8x |
| `palace_ppr_traverse` (Opcode 7) | `1.44` | `0.31` | **4.6x** | `2.03` | 0.7x | **6.5x** |
| `tqr --version` (CLI wall-clock) | `~1850.0` | `253.2` | **~7.3x** | `n/a` | `n/a` | `n/a` |
| `tqr update --dry-run --json` (CLI wall-clock) | `n/a` | `273.6` | fast-path | `n/a` | `n/a` | `n/a` |
| `tqr update --apply --with-live-hosts --json` (pre-Op13 -> Op13 -> Op13..17) | `250000.0 -> 5870.0` | `4504.6 min / 4762.2 med` | **55.5x total (1.23x vs Op13)** | `n/a` | `n/a` | `n/a` |

### 5 Distilled Dual-Kernel Performance Laws

1. **Batch-Over-Pipe Threshold:** A single stdio pipe round-trip costs `~0.11 ms`, making scalar per-item IPC slower than C-backed Python stdlib (`hashlib.sha256` is `~114x` faster than scalar Op 2 IPC at 64 bytes). Reserve Rust stdio RPCs for whole-directory, multi-file, or multi-record batches (Opcodes `13..17`) and heavy CPU kernels (PPR, PII redaction).
2. **`get_kernel()` Zero-I/O Lookup:** Memoize `sys.modules.get("tqr_core_rs")`, negative `ImportError` snapshots per `tuple(sys.path)`, and resolved stdio backend keys per `(pid, TQR_RUST_BIN_PATH, TQR_RUST_LIB_PATH, TQR_CACHE_DIR, XDG_CACHE_HOME)` when default finders are unpatched, cutting cached selector latency from `1.70 ms` to `0.004 ms` (`425x`).
3. **Deferred Pack Discovery on Built-in CLI Commands (`LazyPackRegistry`):** For `--version` and built-in `CORE_COMMANDS` (excluding root `-h`/`--help`), `cli/main.py:main()` installs `LazyPackRegistry` to skip eager `register_cli_commands` and trigger entry-point/directory discovery only on first attribute or method access, while keeping direct `build_parser()` calls 100% unchanged.
4. **Re-Entrancy Guards and Directory-Fingerprint Genotype Caching:** Guard `evaluate_homeostasis()` with a thread-local re-entrancy latch to stop recursive `check_all_services()` self-probes, and cache `extract_pack_genotype()` / `extract_core_genotype()` AST scans by `(resolved_dir, max_mtime_ns, file_count, total_size)`.
5. **O(NM) Path Indexing and O(1)-RAM Streaming WAL Verification:** Pre-normalize `WeaveTask` read/write sets once with exact and ancestor hash indexes in `check_bernstein_disjoint()` (`40.9x` speedup), pre-resolve `legacy_guard_paths` with parent realpath memoization, batch commit-tail WAL records into a single `fsync`, and stream `wal.jsonl` in `64 KiB` chunks rather than loading multi-megabyte files into RAM.

---

## 6. Lifecycle Hook v2 Pipeline

The `tqr-hook` binary (`tqr/hooks/runner.py` and `middleware.py`) handles `15` canonical lifecycle events (`LIFECYCLE_EVENTS`). It also handles `6` strict host IDE `protojson` events (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`). Incoming payloads pass through host-envelope stripping so file paths and host metadata never cause false positives. Scoped payloads then traverse `18` built-in zero-domain middlewares plus dynamic pack rules. Strict serialization enforces the `<= 8,000`-character output ceiling (`MAX_HOOK_OUTPUT_CHARS`).

```mermaid
sequenceDiagram
    participant IDE as Host IDE / CLI (6 ProtoJSON or 15 Canonical Events)
    participant Run as Hook Runner (tqr/hooks/runner.py)
    participant Scope as Envelope Scoper (middleware.py)
    participant MW as 18-Capability Middleware Pipeline
    participant Pack as Dynamic Pack Extensions (PackBridgeHub)
    participant State as Ephemeral State (XDG_STATE_HOME/tqr/hooks/ 0600)
    participant Cap as Budget Serializer (<= 8,000 chars)

    IDE->>Run: stdin JSON event (toolCall / lastUserInput / conversationId)
    Run->>Scope: Strip host envelope fields and file-location keys
    Scope->>MW: Execute scoped event capabilities (18 built-in middlewares)
    Note over MW: Siglum router, Skill chains, Compute advisor, Exec compact, python -c guard, 48KB read window, Flash downshift, 15s Bernstein lock, Colab guard, Gate-0, Polyglot verifiers, 3-strike 5-Whys, Kaizen recovery, Task/Idle gates, Depth <= 2, PreCompact, Stop latch
    MW->>Pack: Query register_gate0_rules, pretool_middleware, posttool_verifiers, security_profiles, command_advisor
    Pack-->>MW: Scoped violations and advisories
    MW->>State: Persist atomic 0600 strike counters, write latches, and recovery cards
    MW-->>Run: MiddlewareResult (violations, advisories, triggered capabilities)

    Run->>Cap: Format strict protojson (zero extra keys) or legacy HookResult
    Note over Cap: Sub-caps -- SessionStart <= 600c, PreInvocation <= 1200c, PostInvocation <= 1200c, Recovery <= 1000c, Hard Ceiling <= 8000c
    Run->>State: Append telemetry.jsonl (event, tool, blocked, elapsed_ms, output_chars)
    Cap-->>IDE: Bounded JSON response (allow / deny / overwrite / injectSteps / continue)
```

**Built-in 18 Middleware Capabilities (`HOOK_V2_CAPABILITIES`):**
1. **Prompt & Planning (1--3):** `jit_siglum_router`, `skill_chain_planner`, `quota_compute_advisor`.
2. **Pre-Tool Execution Guards (4--10):** `exec_compact_hint`, `inline_python_c_guard`, `read_file_window_guard` (`> 48 KB` auto-window `1..120`), `flash_subagent_downshift`, `bernstein_write_lock` (`15s` TTL POSIX flock), `sandbox_colab_guard`, `gate0_and_pack_rules`.
3. **Post-Tool Verification & Recovery (11--13):** `polyglot_posttool_verifiers` (Python/JSON/TOML/YAML syntax and size checks), `failure_streak_5whys` (`3`-strike circuit breaker), `kaizen_recovery_hint` (deduplicated Advisor + `git_cortex` + Kaizen vault card).
4. **Swarm, Compaction & Completion Latches (14--18):** `task_completed_gate`, `teammate_idle_gate`, `subagent_depth_guard` (`MAX_SUBAGENT_DEPTH = 2`), `precompact_checkpoint`, `stop_unverified_latch` (single-shot test reminder after tracked code edits).

---

## 7. Composite Public Subsystem 1: Extensible Web OS Shell

The Web OS control plane (`tqr/server/app.py` and `workbench_ui.py`) binds exclusively to loopback (`<bind_host>:8010/os`) with zero external CDNs. It enforces WCAG 2.2 AA markup, DOM XSS escaping, and CSRF/Origin plus capability-token checks on mutating POST routes. Core renders `14` built-in views, including `#view=plugins`, `#view=observability`, `#view=evolution`, and the Boundary Inspector drawer. Starter batteries and packs dynamically inject CSS tokens, ES6 modules, extra tabs, and `/api/v1/packs/<pack>/*` FastAPI routers.

```mermaid
flowchart TD
    subgraph host["Loopback FastAPI Control Plane (tqr/server/app.py - 76 Core Routes)"]
        guard["Loopback Host Guard + CSRF/Origin + Capability Token Check"]
        core_api["Core APIs (/api/v1/plugins*, /observability/*, /services*, /evolution/*, /os/*, /agy/*, /palace/*, /vaults/*)"]
        wellknown["Discovery (/.well-known/agent.json, api-catalog, mcp/server-card.json, /api/v1/openapi.json)"]
        sse["SSE Event Spine (/api/v1/events/stream) + SQLite WAL (control_plane.sqlite3)"]
    end

    subgraph shell["Zero-CDN Core Web Shell (tqr/server/workbench_ui.py)"]
        core_views["Core Views (14 Built-in Tabs incl. #view=plugins, #view=observability, #view=evolution, #forge/repos)"]
        boundary["Quarantine and Egress Boundary Inspector (#os-quarantine-pill + Drawer)"]
        asset_gate["_validate_pack_asset_url() (Active-Pack Only, Zero CDN, Zero Traversal, Priority Queue)"]
        priv_markers["Opaque Local-Private Surface Markers (private-studios Ring + #os-priv-ribbon)"]
    end

    subgraph ext_ui["Dynamic UI, Theme, and View Plugins (Pluggy Hookspecs)"]
        dash["battery-os-dashboard (register_workbench_assets: os-tokens.css + os-studio.js + Observability/Evolution Renderers)"]
        ehub["battery-enterprise-hub (register_workbench_views: enterprise-hub Tab + 6-Pod Workforce + Governance Routes)"]
        maint_ui["tqr-maintenance (#tqr-maintenance Control Center View + Drift/Intake Routes)"]
        local_ui["Any Locally Active Quarantined Plugin (private_quarantined=true)"]
    end

    guard --> core_api
    guard --> shell
    core_api --> sse
    core_api --> core_views
    wellknown --> guard

    dash -->|"CSS + ES6 Module Enqueue (ETag + nosniff)"| asset_gate
    dash -->|"3 Read-Only Telemetry/Conveyor/Kanban Views"| core_views
    ehub -->|"enterprise-hub (order=30) + Board/Workforce Views"| core_views
    maint_ui -->|"Maintenance Tab"| core_views
    local_ui -.->|"Dynamic Classification Only (0 Hardcoded Names)"| priv_markers
    priv_markers --> boundary
    asset_gate --> core_views
```

**Security and isolation mechanics in the Web OS shell:**
- **Strict Pack Asset Jail:** `_validate_pack_asset_url()` permits only relative paths matching `^/api/v1/packs/<active_pack>/[A-Za-z0-9._/@-]+$`. External origins, `javascript:`, `data:`, `..` segments, and inactive pack URLs drop silently. Inside `battery-os-dashboard`, `load_static_asset()` further blocks symlinks and enforces `X-Content-Type-Options: nosniff` with SHA-256 `ETag` caching.
- **Zero-Hardcoding Boundary Inspector:** Any local plugin declaring `private_quarantined = true` or `tier = "private"` enters the generic `private-studios` sidebar ring. `workbench_ui.py` renders the amber `#os-priv-ribbon` egress banner and lists active boundaries in the inspector drawer with zero private names in core.

---

## 8. Composite Public Subsystem 2: Multi-IDE Host Projection and MCP Federation

`adapt_workspace()` (`tqr/installer/planner.py`) compiles active skills, rules, agents, workflows, and hooks for `6` host IDEs. Every host bundle stays below a strict `20,000`-token startup budget. In parallel, `McpServer` (`tqr/mcp/server.py`, protocol `2025-03-26`) federates `20` core tools, `13` `tqr://` resources, and pack tools over `stdio` (`tqr-mcp`) and HTTP (`POST /mcp`).

```mermaid
flowchart LR
    subgraph sources["Active Packs and Flat-XDG Assets"]
        reg_assets["Active Pack Assets (register_host_assets, register_agents, register_mcp_tools, register_mcp_resources)"]
        xdg_data["XDG_DATA_HOME/tqr (skills/, rules/, workflows/, host-adapters/)"]
    end

    subgraph compiler["Host Projection Compiler (installer/planner.py)"]
        budget["20,000-Token Budget Gate (AGY_RULES_TOKEN_BUDGET + AGY_CUSTOMIZATION_INDEX_TOKEN_BUDGET)"]
        overflow["skills_overflow_catalog.json (Spillover Catalog for Excess Skills)"]
        lock["skills-lock.json (Constant-Time SHA-256 Verification via verify_skills_lock)"]
    end

    subgraph ides["6 Supported Host IDE Adapters (HOST_ADAPTER_SPEC)"]
        ide1["antigravity (.gemini/config/{mcp_config,hooks}.json)"]
        ide2["claude-code (.claude/{settings,hooks}.json)"]
        ide3["cursor (.cursor/{mcp,hooks}.json)"]
        ide4["windsurf (.codeium/windsurf/{mcp_config,hooks}.json)"]
        ide5["codex (.codex/{mcp,hooks}.json)"]
        ide6["kilo (.kilocode/{mcp,hooks}.json + .kilocodemodes)"]
    end

    subgraph mcp["MCP Federation Server (tqr/mcp/server.py - JSON-RPC 2.0)"]
        profiles["Tool Profiles (full: 20+packs | triad: 14+triad | minimal: 4 | shortlist: 10)"]
        core_tools["20 Core MCP Tools (harness_*, plugin_manage, obs_monitor, evo_governor, gate0/quipu/qloom, skill_*, vault/palace/rg/rga)"]
        core_res["13 Core tqr:// Resources (identity, config, packs, generations, palace/*, vaults, agents, hooks, factory/lines)"]
        dyn_mcp["Dynamic Pack Tools and Resources"]
    end

    reg_assets --> budget
    budget -->|"< 20k Tokens"| xdg_data
    budget -->|"Overflow Spill"| overflow
    xdg_data --> lock

    xdg_data --> ide1
    xdg_data --> ide2
    xdg_data --> ide3
    xdg_data --> ide4
    xdg_data --> ide5
    xdg_data --> ide6

    ide1 <-->|"stdio (tqr-mcp) or HTTP POST /mcp"| profiles
    ide2 <--> profiles
    ide3 <--> profiles
    ide4 <--> profiles
    ide5 <--> profiles
    ide6 <--> profiles

    profiles --> core_tools
    profiles --> core_res
    profiles --> dyn_mcp
    overflow -.->|"100% On-Demand Recall via skill_list / skill_search / skill_show"| core_tools
```

**Core MCP Inventory (`20` tools + `13` `tqr://` resources):**
- **System, Plugins & Governance (`8`):** `harness_status`, `harness_doctor`, `config_inspect`, `packs_list`, `plugin_manage`, `batteries_list`, `obs_monitor`, `evo_governor`.
- **Protocols, Compute & Codecs (`5`):** `gate0_check`, `quipu_verify`, `qloom_verify`, `compute_route`, `gateway_codecs`.
- **Skills, Vaults, Palace & Search (`7`):** `skill_list`, `skill_search`, `skill_show`, `vault_search`, `palace_search`, `rg_search`, `rga_search`.
- **Core `tqr://` Resources (`13`):** `tqr://identity`, `tqr://config`, `tqr://packs`, `tqr://batteries`, `tqr://generations`, `tqr://palace/wings`, `tqr://palace/tunnels`, `tqr://vaults`, `tqr://agents`, `tqr://skill-chains`, `tqr://hooks`, `tqr://factory/lines`, `tqr://maintenance/status`.

---

## 9. Composite Public Subsystem 3: Knowledge Triad and Read-Only Vaults

TQR grounds agent reasoning in four deterministic stdlib protocols (`OKF`, `QUIPU v2.1`, `QLOOM v2.0`, `TOON`) plus an opaque `PackGateway` codec seam. `PalaceGraph` (`palace.tunnels/2.0`) links dynamic memory wings, while `VaultMountService` mounts immutable read-only SQLite FTS5 vaults. Every vault connection enforces `file:<path>?mode=ro&immutable=1`, preventing WAL/SHM sidecar writes or accidental corruption of cold or preserved legacy corpora.

```mermaid
flowchart TD
    subgraph triad["Knowledge Triad and Compact Wire Protocols (tqr/protocols/)"]
        okf["OKF v0.2/v0.3 (Frontmatter, Freshness, Cascade Context Maps, author != verifier)"]
        quipu["QUIPU v2.1 (Typed Ledgers, QuipuAttestation SHA-256, Hash-Chained Receipts)"]
        qloom["QLOOM v2.0 (6-Plane State Packets, Kahn Waves, Bernstein Disjointness)"]
        toon["TOON (Lossless Token-Oriented Object Notation for Compact LLM Exchange)"]
    end

    subgraph gateway["Opaque Codec Seam (tqr/sdk/bridges.py)"]
        pg["PackGateway (register_context_codecs -> encode / decode / verify / normalize)"]
    end

    subgraph palace["Knowledge Palace v2 (tqr/palace/graph.py - palace.tunnels/2.0)"]
        wings["Dynamic Wings and Bidirectional 8-Field Tunnels (register_palace_wings)"]
        ppr["ppr_traverse (Weighted Personalized PageRank via palace_ppr)"]
        fsrs["fsrs_schedule (FSRS v5 19-Weight Review Scheduler via palace_fsrs)"]
        fed["FederatedPalaceSearch (RRF Fusion Across up to 6 FTS5 Corpora + corpus_lending)"]
        wings --> ppr
        wings --> fsrs
        wings --> fed
    end

    subgraph vaults["Read-Only Vault Service (tqr/vaults/service.py)"]
        vms["VaultMountService (build_readonly_sqlite_uri -> mode=ro&immutable=1)"]
        fts["sanitize_fts5_query() + Bounded FTS5 MATCH"]
        vms --> fts
    end

    subgraph stores["Immutable and Standalone Local Stores"]
        xdg_idx["Standalone XDG FTS5 Indexes (XDG_DATA_HOME/tqr/indexes/*.sqlite3)"]
        pack_v["Pack Data Vaults (register_data_vaults -> XDG_DATA_HOME/tqr/vaults/)"]
        kaizen_v["Kaizen Experience Vault (XDG_DATA_HOME/tqr/vaults/kaizen/)"]
    end

    okf --> wings
    quipu --> pg
    qloom --> pg
    toon --> pg
    pg --> fed
    fed --> vms
    fts --> xdg_idx
    fts --> pack_v
    fts --> kaizen_v
```

---

## 10. Composite Public Subsystem 4: SDD Software Factory and Multi-Agent Governance

TQR composes starter batteries and public domain packs into a seven-stage Open Factory Spec (`ofs/v1`) delivery conveyor governed by `packs-public-fleet.factory.yaml`. Each stage isolates agent context (`max_tokens: 64000`) and enforces Bernstein-disjoint parallel write sets (`QLOOM/2.0`). Holdout evaluation and council sign-offs mandate `author != verifier` separation, while any deterministic scorer failure trips an immediate Andon quarantine halt.

```mermaid
flowchart LR
    subgraph s1["1. Intake and Spec"]
        st1["Intake (battery-sdd + public/artifacts)"]
        st2["Spec and Decision (battery-sdd + public/decision_making: Dung/TOPSIS/VIKOR + Door Policy)"]
        st1 --> st2
    end

    subgraph s2["2. Wave Planning and Build"]
        st3["QLOOM Wave (battery-factory-flows + battery-multi-agent + public/software_factory)"]
        st4["Implement (battery-coding-tdd + public/coding AST/CRAP + public/commands 17-Rule Shell Guard)"]
        st3 --> st4
    end

    subgraph s3["3. Independent Verification and Publication"]
        st5["Holdout QA (public/quality SPC/FMEA + public/science Popper/E-Values + public/evals_governance)"]
        st6["Doc Publish (battery-doc-publishing + public/eloquence + public/linguistics ASD-STE100)"]
        st7["Release Gate (public/software_factory 4-Surface Egress + battery-enterprise-hub 6-Pod Governance)"]
        st5 --> st6 --> st7
    end

    subgraph gov["Cross-Cutting Governance and Immunity"]
        av["author != verifier Gate (Builder != Verifier, READ_ONLY QA/Security/Legal Veto Pods)"]
        andon["Andon Quarantine Halt (Failing Deterministic Scorer Blocks Promotion)"]
        org["battery-enterprise-hub (12 Divisions, 6 Pods, 156-Agent Capacity, Span-of-Control <= 7)"]
    end

    st2 --> st3
    st4 --> st5
    av --> st5
    av --> st7
    org --> st3
    org --> st7
    st5 -.->|"Scorer Failure"| andon
    andon -.->|"Quarantine Feedback"| st4
```

**Public pack composition across the conveyor:**
- **Specification & Planning:** `battery-sdd` supplies ISO-29148 EARS criteria and 5-layer rationale. `public/artifacts` seals SHA-256 evidence bundles, and `public/decision_making` runs Dung, TOPSIS/VIKOR, and `ONE_WAY_DOOR` classification.
- **Wave & Conveyor Execution:** `battery-factory-flows` drives `ofs/v1` pipelines, `battery-multi-agent` enforces Bernstein-disjoint swarms, and `public/software_factory` runs the 7-stage conveyor, Orbit drift, Elastic Pods, and 4-surface egress gate.
- **Coding Craft & Shell Safety:** `battery-coding-tdd` enforces plan-gated Classic TDD. `public/coding` analyzes Python/Rust AST complexity and CRAP risk, while `public/commands` enforces a 17-pattern Gate-0 shell quarantine.
- **Quality & Scientific Verification:** `public/quality` computes SPC, FMEA, MSA, Kingman flow, and ISO 9001 guards. `public/science` checks Popperian refutation, E-values, and TOST, while `public/evals_governance` guards sealed holdouts.
- **Prose & Enterprise Governance:** `public/eloquence` and `public/linguistics` enforce Diataxis, anti-slop, and ASD-STE100 rules. `battery-enterprise-hub` runs the 6-Pod 156-agent workforce hub, 7-law Org FSM, and board/council/inbox governance.

---

## 11. Composite Public Subsystem 5: Evolutionary Immunity and 5-Layer Publication Firewall

Three synchronized immunity engines protect long-term ecosystem evolution: transactional recovery in `tqr-core`, bare-stdlib genome locks in `tqr-genesis`, and drift/heal plus export controls in `tqr-maintenance`. Every outbound public release and portable bundle passes through the five-layer, monotonically extensible `publish_audit.py` firewall.

```mermaid
flowchart TD
    subgraph runtime_imm["Runtime Recovery (tqr-core/lifecycle)"]
        tx["TransactionEngine (.tx.lock + ExecutionPlan + Dry-Run Parity)"]
        wal["Hash-Chained wal.jsonl + Binary SHA-256 Merkle gen-NNNN"]
        rb["Atomic os.replace() Flip + rollback_generation() + LegacyImmutabilityError"]
        tx --> wal --> rb
    end

    subgraph gen_imm["Spec-as-Source Lock (tqr-genesis - 0 Third-Party Deps)"]
        comp["compile_genome.py (CORE_ALLOWLIST -> 5 AST genome/*.json Lockfiles + --check)"]
        bench["ConformanceBench v2 (verify_conformance.py: Suites A, B, C in python -S and Full)"]
        comp --> bench
    end

    subgraph maint_imm["Day-2 Governance (tqr-maintenance)"]
        dh["drift / heal (Multi-Vector Drift Detection + Transactional Self-Healing)"]
        sem["semver / release-plan (Contract Diffing + Kahn RC-First Release Waves)"]
        exp["github-export --owner toqkor (tqr-core & tqr-packs Public; tqr-genesis & tqr-maintenance Private) + export-portable"]
        dh --> sem --> exp
    end

    subgraph fw["5-Layer Extensible Publication Firewall (publish_audit.py)"]
        l1["Layer 1: Allowlist Gate (PUBLISH_ALLOWLIST.toml + Validated Binary Extensions)"]
        l2["Layer 2: Secrets, Entropy, Symlinks, Binaries (SEC-001..007, SEC-ENTROPY, SYMLINK-001, BIN-001)"]
        l3["Layer 3: Zero Cyrillic + Quarantine Lock + Opaque SHA-256 Token/Path Digests + Dynamic Private Fleet"]
        l4["Layer 4: Clean-Room AST Gate (0 /private/ Assets, 0 Static Pack Imports, Clean pyproject.toml)"]
        l5["Layer 5: Docs Hygiene and Receipt (0 Raw Script Tags, PUBLISH_RECEIPT.json PASS, Eloquence >= 80)"]
        ext["Monotonic Additive Extensions (register_audit_extensions + config [publish_audit] - Never Weakens Core)"]
        l1 --> l2 --> l3 --> l4 --> l5
        ext --> l2
        ext --> l3
    end

    clear["Public Release Clearance (PASS, 0 Findings)"]
    block["Fail-Closed Quarantine Block (Exit Non-Zero)"]

    rb --> dh
    bench --> l1
    exp --> l1
    l5 -->|"All 5 Layers PASS"| clear
    l5 -->|"Any Error Finding"| block
```

---

## 12. Composite Public Subsystem 6: 3-Layer Verification Pyramid

Verification stacks three independent layers so unit regressions, pack integration mismatches, and cross-ecosystem composition drift surface deterministically before any release tag is cut.

```mermaid
flowchart TD
    subgraph l3["Layer 3: Multi-Regime Runtime Composition Matrix and Umbrella CI Gate"]
        ci["ci/run_ci_drift_gate.py (4 Fail-Closed Read-Only Stages)"]
        regimes["Runtime Regimes: Bare 0-Plugin (python -S & Full) | Presets (minimal/recommended/full-generic) | 26-Repo Public Fleet | White-Label (--slug atlas) | Profile Quarantine (work-clean)"]
        cbench["Dual-Mode ConformanceBench v2 (100% Pass in python -S and Full Runtimes)"]
        ci --> regimes
        ci --> cbench
    end

    subgraph l2["Layer 2: Per-Pack Isolated and Live Core-Integration Suites"]
        pub_int["11 Public Domain Packs: tests/test_core_integration.py (Real install -> activate -> adapt -> CLI/MCP/Hooks -> update -> uninstall vs Bare tqr-core)"]
        bat_tests["12 Starter Batteries: tests/test_battery.py (+ Studio and v2.3.0 Suites)"]
        pack_unit["11 Public Domain Packs: tests/test_pack.py + test_v230*.py"]
    end

    subgraph l1["Layer 1: Core Microkernel Unit, Static, and Rust Foundation (> 95% Core Coverage)"]
        py_unit["tqr-core/tests/ (11 Test Suites: SDK, Plugin Manager, Lifecycle, Hooks v2, Envelope Scoping, MCP, Vaults/Palace, OS, Rust Parity)"]
        rs_unit["Rust cargo test (tqr_core_rs NIST SHA-256, Merkle, Kahn, RRF, PPR, FSRS, FFI Roundtrip)"]
        static_q["Static Quality Gates (mypy --strict, ruff check, AST Zero-Hardcoded-Battery Gate)"]
    end

    l1 --> l2 --> l3
```

**Verification matrix targets:**
- **Layer 1 (`tqr-core` foundation):** `11` pytest/unittest suites target `> 95%` line coverage on `tqr-core/src/tqr/`. Static checks enforce `mypy --strict`, `ruff`, AST zero-hardcoded-pack rules, and Rust `cargo test` vectors.
- **Layer 2 (per-pack suites):** `45` pack test modules cover all `12` starter batteries and `11` public domain packs. Eleven live `tests/test_core_integration.py` suites mount each public pack onto a fresh bare `tqr-core` workspace.
- **Layer 3 (multi-regime composition):** `ci/run_ci_drift_gate.py` verifies `0` genome drift (`5/5` lockfiles) and `100.0%` dual-mode `ConformanceBench v2`. It enforces `26/26` strict public `publish-audit` passes and local private quarantine blocks.

---

## 13. Clean-Room Repository Reference Matrix (26 Clean-Room Repos and `toqkor` GitHub Visibility)

All `26` clean-room repositories under `$SRC_ROOT/tqr/` ship active `v2.3.0`..`v2.5.0` releases aligned with `WORKSPACE.toml` and `catalog.toml`, conform to `ofs/v1`, and pass `publish-audit` locally. On `https://github.com/toqkor` ([GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md)), `tqr-core` and `tqr-packs` (`12` batteries + `11` public packs) publish `--public` (`MIT`). `tqr-genesis` and `tqr-maintenance` publish `--private`, and all `10` `tqr-packs/private/*` packs stay strictly local (`0` remotes).

### 13.1 Tier-0 Clean-Room Engines (3 Repos)

| # | Repository | Relative Path | Version | GitHub Visibility (`toqkor`) | Primary Role and Key Contracts |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `tqr-core` | `tqr-core/` | `2.5.0` | **Public** (`--public`, `MIT`) | Microkernel (`67` modules), pure-safe Rust (`12` stdio RPC opcodes), `24` `@hookspec`, Plugin Manager, Observability, Evolution, 96 GB Blackwell compute routing, `76` CLI, `20` MCP, `76` routes |
| 2 | `tqr-genesis` | `tqr-genesis/` | `2.5.0` | **Private** (`--private`) | Bare-stdlib (`0` deps) Spec-as-Source kit: `compile_genome.py`, `5` AST lockfiles, `--compile-pack`, dual-mode `ConformanceBench v2` (`Suites A/B/C`) |
| 3 | `tqr-maintenance` | `tqr-maintenance/` | `2.5.0` | **Private** (`--private`) | Day-2 plugin: intake router, 8-vector drift/heal, SemVer co-evolution waves, `service:evolution-homeostasis`, `github-export --owner toqkor`, `export-portable`, external plugins |

### 13.2 Tier-1 Starter Batteries (12 Repos, `tqr-packs/batteries/` -> `toqkor/tqr-packs` Public)

| # | Battery Name | Relative Path | Presets | Primary Capabilities |
| :-: | :--- | :--- | :--- | :--- |
| 4 | `battery-coding-tdd` | `tqr-packs/batteries/battery-coding-tdd` | `recommended`, `full-generic` | Plan-gated Classic TDD, AST quality checks, and defensive Python/Rust craft |
| 5 | `battery-doc-publishing` | `tqr-packs/batteries/battery-doc-publishing` | `full-generic` | Diataxis register classifier, dialectical ADR rubric checker, ASD-STE100 linter, publication workflow |
| 6 | `battery-enterprise-hub` | `tqr-packs/batteries/battery-enterprise-hub` | `full-generic` | Optional `enterprise-hub` Workbench tab, 6-Pod 156-agent workforce hub (`68` personas), 7-law Org FSM, board/council/inbox/treasury FastAPI routes |
| 7 | `battery-factory-flows` | `tqr-packs/batteries/battery-factory-flows` | `full-generic` | Domain-agnostic `ofs/v1` validator, factory line builder, and MEOW/QLOOM `harness_pack_conveyor` flow |
| 8 | `battery-gate0-security` | `tqr-packs/batteries/battery-gate0-security` | `minimal`, `recommended`, `full-generic` | Gate-0 pre-flight security invariants, `<= 8,000`-char hook guard, and secret hygiene rules |
| 9 | `battery-genesis-sdk` | `tqr-packs/batteries/battery-genesis-sdk` | `full-generic` | `harness-pack/v1.1` manifest scaffolder and clean-room conformance pre-check helper |
| 10 | `battery-mcp-server` | `tqr-packs/batteries/battery-mcp-server` | `recommended`, `full-generic` | JSON-RPC 2.0 MCP toolpack diagnostics, tool-schema validator, and namespace collision checker |
| 11 | `battery-multi-agent` | `tqr-packs/batteries/battery-multi-agent` | `full-generic` | Bernstein-disjoint subagent orchestration and `author != verifier` enforcement gates |
| 12 | `battery-os-dashboard` | `tqr-packs/batteries/battery-os-dashboard` | `full-generic` | Dynamic `register_workbench_assets()` theme (`os-tokens.css` + `os-studio.js`), telemetry, Conveyor/Kanban, `#view=observability`, and `#view=evolution` Studio renderers |
| 13 | `battery-quality-science` | `tqr-packs/batteries/battery-quality-science` | `full-generic` | Empirical verification, SPC/FMEA/ISO quality primitives, and evaluation rubrics |
| 14 | `battery-sdd` | `tqr-packs/batteries/battery-sdd` | `minimal`, `recommended`, `full-generic` | Spec-Driven Development templates, ISO-29148 EARS acceptance criteria, and 5-layer rationale |
| 15 | `battery-triad-protocols` | `tqr-packs/batteries/battery-triad-protocols` | `recommended`, `full-generic` | `QUIPU/2.1` cryptographic receipts, `QLOOM/2.0` Bernstein weave checks, and pluggable ContextCodec gateway |

### 13.3 Tier-2 Public Domain Packs (11 Repos, `tqr-packs/public/` -> `toqkor/tqr-packs` Public)

| # | Domain Pack | Relative Path | Core Integration Suite | Primary Domain Capabilities |
| :-: | :--- | :--- | :---: | :--- |
| 16 | `artifacts` | `tqr-packs/public/artifacts` | `tests/test_core_integration.py` | SDD epic trackers, spec/plan/walkthrough evidence bundle validator, and SHA-256 artifact ledger indexer |
| 17 | `coding` | `tqr-packs/public/coding` | `tests/test_core_integration.py` | Python and Rust AST complexity and CRAP risk analyzer, clean-code CS lexicon CLI, refactoring safety checker |
| 18 | `commands` | `tqr-packs/public/commands` | `tests/test_core_integration.py` | Curated deterministic CLI and MCP command atlas, prefix-matchable command checker, 17-pattern Gate-0 shell quarantine |
| 19 | `decision_making` | `tqr-packs/public/decision_making` | `tests/test_core_integration.py` | Deterministic Dung grounded argumentation solver, TOPSIS/VIKOR MCDA matrix scorer, `ONE_WAY_DOOR` vs `TWO_WAY_DOOR` classifier |
| 20 | `eloquence` | `tqr-packs/public/eloquence` | `tests/test_core_integration.py` | Diataxis register classifier, Williams cohesion and passive-voice detector, 21-category anti-AI-slop linter, ASD-STE100 scorer, QUIPU receipts |
| 21 | `evals_governance` | `tqr-packs/public/evals_governance` | `tests/test_core_integration.py` | Sealed holdout eval SHA-256 integrity verifier, canary drift monitor, Goodhart proxy-gaming and AI risk-tier rubric evaluator (`author != verifier`) |
| 22 | `linguistics` | `tqr-packs/public/linguistics` | `tests/test_core_integration.py` | English Controlled Natural Language (CNL/ASD-STE100) checker, deterministic orthography/typography engine, Markov terminology-drift detector |
| 23 | `okf` | `tqr-packs/public/okf` | `tests/test_core_integration.py` | `OKF v0.2/v0.3` frontmatter and Cascade Context Map validator with dynamic Palace wing and cross-pack tunnel aggregation |
| 24 | `quality` | `tqr-packs/public/quality` | `tests/test_core_integration.py` | Deterministic SPC, FMEA Action Priority, AIAG MSA, CoQ PAF, Kingman flow metrics, and ISO 9001:2015+Amd 1:2024 edition guards |
| 25 | `science` | `tqr-packs/public/science` | `tests/test_core_integration.py` | Popperian `SCI-R001` checks, VanderWeele E-values, TOST, `evolution_models.py`, and `science:fisher-may-ashby` (`register_evolution_policies`) |
| 26 | `software_factory` | `tqr-packs/public/software_factory` | `tests/test_core_integration.py` | 7-stage `ofs/v1` conveyor, fail-closed 4-surface egress gate, Forge staging validator, Orbit drift analyzer, Portfolio scorer, Prototype router, Elastic Pod DAG coordinator |

**Clean-Room & GitHub Public Fleet Count:** Local count equals `26` Clean-Room Repositories: `3` Tier-0 Engines, `12` Tier-1 Starter Batteries, and `11` Tier-2 Public Domain Packs. GitHub hosts `4` Split-Visibility Repositories under `https://github.com/toqkor` (`tqr-core` and `tqr-packs` `--public` MIT; `tqr-genesis` and `tqr-maintenance` `--private`). All `10` `tqr-packs/private/*` repositories stay strictly local-only (`0` remotes). See [GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md).

---

## 14. Composite Public Subsystem 7: Observability, Hash-Chained Audit, and 6-State Service Supervisor

The pure-stdlib `tqr/observability/` subsystem provides local runtime visibility, tamper-evident auditing, and transactional self-healing with zero hardcoded plugin names. It stores structured telemetry in three `0700` out-of-git SQLite WAL databases under `XDG_STATE_HOME/tqr/observability/` alongside a fourth database (`evolution.sqlite3`, Section 15). It redacts secrets before every write. Plugins contribute custom probes and repair strategies dynamically through the 23rd `@hookspec` contract, `register_monitored_services()`.

### 14.1 Three-Database WAL Storage, Exporter, and Four-Surface Delivery

```mermaid
flowchart TD
    subgraph producers["Fail-Open Runtime Event Producers"]
        p_http["FastAPI Request Middleware (duration_ms, trace_id, status)"]
        p_mcp["MCP Server tools/call (obs_monitor + pack tools)"]
        p_hook["Lifecycle Hooks v2 (runner.py telemetry)"]
        p_tx["TransactionEngine and PluginManager (commits, rollbacks, lifecycle)"]
        p_sup["ServiceSupervisor (core:*, plugin:NAME, host:ADAPTER, register_monitored_services)"]
    end

    subgraph redaction["Pre-Write Redaction and Storage Plane (0700 XDG_STATE_HOME/tqr/observability)"]
        redact["redact_sensitive_text / mapping (Masks ghp_*, sk-*, AKIA*, token=, password= -> REDACTED)"]
        db_logs["logs.sqlite3 (WAL + log_entries + log_entries_fts FTS5 Triggers + prune_logs)"]
        db_audit["audit.sqlite3 (WAL + audit_chain: QUIPU GENESIS_PREV_HASH + SHA-256 verify_audit_chain)"]
        db_mon["monitoring.sqlite3 (WAL + service_snapshots + metrics_timeseries + heal_history)"]
        redact --> db_logs
        redact --> db_audit
        redact --> db_mon
    end

    subgraph renderers["ANSI Colorful Formatter and 8-Format Safe Exporter"]
        fmt["formatter.py (ANSI Level Badges, Latency Heat-Coloring, NO_COLOR Support)"]
        exp["exporter.py (json, jsonl, csv Formula-Guard, tsv, txt, ansi, md, Zero-CDN html Escape)"]
    end

    subgraph surfaces["Four Unified Control Surfaces"]
        s_cli["CLI (tqr logs, services, audit-log, heal, doctor --services --repair)"]
        s_mcp["MCP Server (obs_monitor Tool, 11 Chars <= 16)"]
        s_api["FastAPI Control Plane (9 Routes: /api/v1/observability/* + SSE + /api/v1/services*)"]
        s_web["Web OS #view=observability (Core Fallback + battery-os-dashboard Priority-10 Studio)"]
    end

    p_http --> redact
    p_mcp --> redact
    p_hook --> redact
    p_tx --> redact
    p_sup --> redact

    db_logs --> fmt
    db_logs --> exp
    db_audit --> exp
    db_mon --> fmt
    db_mon --> exp

    fmt --> s_cli
    exp --> s_cli
    exp --> s_mcp
    exp --> s_api
    s_api --> s_web
```

### 14.2 Six-State Service Supervisor and Transactional Self-Healing Flow

`ServiceSupervisor` (`tqr/observability/services.py`) classifies every core service, plugin, and host adapter into six canonical states. Core monitors cover `config-xdg`, `generations-wal`, `os-server`, `mcp-server`, `hook-runner`, `dual-kernel`, and `sqlite-stores`. Dynamic monitors attach via `register_monitored_services()`, such as `service:ecosystem-drift` in `tqr-maintenance`. Probe exceptions isolate cleanly to `broken` so a faulty plugin never crashes core diagnostics. Repairs default to `dry_run=True`. Live repairs snapshot a pre-heal generation and roll back to `gen-NNNN` if verification fails.

```mermaid
stateDiagram-v2
    [*] --> available : Catalog Entry or Uninitialized Store
    available --> enabled : Plugin Installed or Service Registered
    enabled --> active : Probe Passes (healthy=true)
    active --> active : Routine Check Passes
    active --> deactivated : Disabled in packs.lock or Filtered by work-clean Profile
    deactivated --> enabled : Plugin Activated or Profile Switched

    active --> broken : Probe Fails, SHA-256 Drift, Corrupt SQLite, or Exception
    enabled --> broken : Missing Path, Broken Symlink, or Dependency Error
    available --> broken : Corrupt Manifest or Unreadable Resource

    broken --> repairing : tqr doctor --repair / POST /api/v1/services/repair (dry_run=false)
    state repairing {
        [*] --> preview : Dry-Run Plan Check
        preview --> snapshot : Pre-Heal gen-NNNN Checkpoint
        snapshot --> execute : Core Repair or Plugin repair_fn(dry_run=false)
        execute --> verify : Post-Repair Probe + Audit Chain Record
    }

    repairing --> repaired : Verification Passes (HEAL Log + audit_chain + heal_history)
    repaired --> active : Next Supervisor Sweep Confirms Healthy
    repairing --> rollback : Post-Repair Check Fails
    rollback --> broken : Restore Prior gen-NNNN (rolled_back=true)
```

### 14.3 Observability Contracts and Surface Summary

| Layer | Component | Exact Contract |
| :--- | :--- | :--- |
| **Log Store** | `logs.sqlite3` | SQLite WAL, `log_entries` FTS5 triggers, and `prune_logs` retention |
| **Audit Ledger** | `audit.sqlite3` | `audit_chain` with `QUIPU` SHA-256 links verified by `verify_audit_chain()` |
| **Monitoring Store** | `monitoring.sqlite3` | `service_snapshots`, `metrics_timeseries`, `heal_history`; `contextlib.closing` ensures zero warnings |
| **6 Service States** | `SERVICE_STATES` | `active`, `enabled`, `available`, `deactivated`, `broken`, `repaired` |
| **8 Export Formats** | `exporter.py` | `json`, `jsonl`, `csv` (formula guard), `tsv`, `txt`, `ansi`, `md`, `html` |
| **23rd `@hookspec`** | `register_monitored_services()` | Returns `service_id`, `kind`, `source`, `repairable`, `probe_fn`, `repair_fn` |
| **4 Surfaces** | CLI, MCP, REST, Web OS | `4` CLI commands, `obs_monitor` MCP tool, `9` REST routes, `#view=observability` |

---

## 15. Composite Public Subsystem 8: Bio-Cybernetic Evolution, Homeostasis, Genetics, Ethology, and Mechanical Shock Damping

The pure-stdlib `tqr/evolution/` subsystem treats a multi-pack AI microkernel as a regulated biological holobiont rather than a brittle monolith. It draws directly on evolutionary genetics, developmental biology, ethology, and control engineering. Key scientific foundations come from Charles Darwin, Ronald Fisher, Motoo Kimura, Sewall Wright, Conrad Waddington, Nikolaas Tinbergen, Konrad Lorenz, Chris Barnard, and Robert Hinde. Control and systems laws come from John Maynard Smith, Robert May, W. Ross Ashby, Ludwig von Bertalanffy, W. Edwards Deming, Genichi Taguchi, Nassim Taleb, and NASA Systems Engineering. Together, `tqr/evolution/genetics.py`, `tqr/evolution/homeostasis.py`, and the `plugins/manager.py` Shock Governor prevent sharp component mutations from unbalancing the ecosystem.

### 15.1 Genotype, Waddington Canalization, Phenotype, and Fisher-Kimura Mutation Shock Governor

Every component expresses a measurable genotype (`genome/*.json`, `<pack>/genesis/*.json`, and AST signatures) that maps to runtime phenotypic surfaces. Before any live install or update mutates disk, `extract_pack_genotype()` and `classify_mutation()` compare ancestral and candidate genotypes. Using Fisher's Geometric Model (`fisher_adaptation_probability`), Kimura's neutral drift lens, and Waddington's developmental canalization, the governor scores pleiotropy and shock radius. Abrupt breaking changes (`DELETERIOUS_SALTATION`) trip `EVOLUTION_SALTATION_BLOCKED` before generation commit. The governor emits a three-stage `EXPAND_ADDITIVE -> MIGRATE_SYMBIONTS -> CONTRACT_LEGACY` canalization recipe, while `tqr-maintenance` schedules topological co-evolution waves through `plan_coevolution_waves()`.

```mermaid
flowchart TD
    subgraph geno["Ancestral vs Candidate Genotype Extraction (tqr/evolution/genetics.py)"]
        anc["Ancestral Genotype (genome/*.json + {pack}/genesis/*.json + Active AST)"]
        cand["Candidate Genotype (Staged Pack AST + pack.toml + Hook Surface)"]
        ext["extract_pack_genotype() + extract_core_genotype() -> GenotypeSnapshot (SHA-256)"]
        anc --> ext
        cand --> ext
    end

    subgraph model["Fisher-Kimura-Waddington Mutation Classifier"]
        diff["classify_mutation() (Function Args, Hookimpls, CLI, MCP, Routes, Views, Protocol, Hook Cap)"]
        fisher["Fisher Geometric Model: P_adapt = 0.5 * erfc((r * sqrt(n)) / (2 * d))"]
        canal["Waddington Canalization Score (Defaulted Kwargs + Fallback Parity + <= 8000c Cap)"]
        ext --> diff
        diff --> fisher
        diff --> canal
    end

    subgraph classes["Four Evolutionary Mutation Classes"]
        c_neu["NEUTRAL (0 Breaking, 0 Additive, shock = 0.0 -> Fast Pass)"]
        c_add["ADAPTIVE_ADDITIVE (0 Breaking, Additive Alleles, shock <= 0.25 -> Allow)"]
        c_ple["PLEIOTROPIC_SHIFT (0 Breaking, Multi-Surface Hub, 0.15 < shock <= 0.25 -> Caution)"]
        c_sal["DELETERIOUS_SALTATION (Breaking Alleles, Protocol Downgrade, > 8000c, or shock > 0.25)"]
    end

    subgraph gov["Shock Governor and Atomic Rollback (plugins/manager.py + tqr-maintenance)"]
        gate["Shock Governor Gate (EVOLUTION_SALTATION_BLOCKED / EVOLUTION_EPISTASIS_BLOCKED)"]
        recipe["3-Stage Canalization Recipe (EXPAND_ADDITIVE -> MIGRATE_SYMBIONTS -> CONTRACT_LEGACY)"]
        waves["tqr-maintenance: plan_coevolution_waves() (Kahn Topological Staged Rollout)"]
        commit["Commit gen-NNNN + EvolutionStore.record_lineage() (evolution.sqlite3)"]
        rollback["Atomic Rollback to Prior gen-NNNN (Zero Destabilizing Drift)"]
    end

    fisher --> c_neu
    fisher --> c_add
    canal --> c_ple
    canal --> c_sal

    c_neu --> commit
    c_add --> commit
    c_ple --> gate
    c_sal --> gate

    gate -->|"Allowed (0 Lethal, Safe Shock)"| commit
    gate -->|"Blocked (Fail-Closed)"| recipe
    recipe --> waves
    gate -->|"Post-Commit Fault"| rollback
```

### 15.2 Holobiont Symbiosis, Pairwise Epistasis Matrix, Ethological Castes, and Worker Policing

`tqr-core` infers eusocial castes strictly from structural `PackInfo` metadata (`tier`, declared hooks, and capabilities) with zero hardcoded plugin names. Five public structural castes form the holobiont: `kernel_queen`, `infrastructure_worker`, `forager_specialist`, `immune_guardian`, and `external_sidecar`. Before activation, `analyze_epistasis()` checks every unordered symbiont pair (`E_ij`) for CLI, MCP tool, URI, and view-priority collisions or missing dependencies. Worker policing rejects any attempt to hijack reserved `CORE_COMMANDS`, `CORE_TOOL_NAMES`, or `CORE_RESOURCE_URIS` unconditionally, even under `--force`. Ritualized priority signaling (Maynard Smith), stigmergic logs, five-gate quorum sensing, and Tinbergen's four questions keep multi-pack behavior transparent.

```mermaid
flowchart LR
    subgraph castes["Structural Holobiont Castes (Zero Hardcoded Names)"]
        queen["kernel_queen (tqr-core Microkernel Host)"]
        worker["infrastructure_worker (Starter Batteries and UI/Observability Assets)"]
        forager["forager_specialist (Public Domain Packs: science, coding, quality, okf)"]
        guardian["immune_guardian (Gate-0 Rules, Security Profiles, Audit Extensions)"]
        scout["external_sidecar (External OSS Sidecar Bridges)"]
    end

    subgraph epi["Pairwise Epistasis Matrix E_ij and Worker Policing"]
        pair["Pairwise Matrix E_ij (CLI_COLLISION, MCP_TOOL_COLLISION, MCP_URI_COLLISION, VIEW_PRIORITY_TIE, DEPENDENCY_MISSING)"]
        police["Worker Policing (Reject CORE_COMMANDS, CORE_TOOL_NAMES, CORE_RESOURCE_URIS Hijacks + <= 48c Tools + <= 8000c Hooks)"]
        signal["Maynard Smith Ritualized Signaling (priority: -10 Fallback < 10 Battery < 50 Local Overlay + /api/v1/packs/{pack}/*)"]
        sym["Symbiosis Classification (MUTUALISTIC | COMMENSAL | PARASITIC_OR_PATHOGENIC)"]
    end

    subgraph etho["Stigmergy, 5-Gate Quorum Sensing, and Tinbergen 4Q"]
        stig["Stigmergic Traces (wal.jsonl, packs.lock, audit.sqlite3, evolution.sqlite3)"]
        quorum["5-Gate Quorum Sensing (Core Healthy + Audit Verified + 0 Lethal Epistasis + Ashby >= 1 + May Stable)"]
        tinb["Tinbergen 4 Questions: inspect_tinbergen(target) -> mechanism, ontogeny, adaptive_value, phylogeny"]
    end

    queen --> police
    worker --> pair
    forager --> pair
    guardian --> police
    scout --> pair

    pair --> sym
    police --> sym
    signal --> pair

    sym --> stig
    stig --> quorum
    quorum --> tinb
```

### 15.3 Cybernetic Homeostasis, Mechanical Shock Damping, and 4-Surface Governance

`evaluate_homeostasis()` turns ecological and control theory into deterministic runtime telemetry stored in `evolution.sqlite3` under `0700 XDG_STATE_HOME/tqr/observability/`. It evaluates six physiological setpoints with Taguchi quadratic loss (`L(y) = k * (y - m)^2`) to classify `HOMEOSTATIC`, `ALLOSTATIC_STRESS`, or `DISEQUILIBRIUM`. It verifies Ashby's Law of Requisite Variety (`V(Regulator) >= V(Disturbances)`) and Robert May's complexity-stability bound (`s * sqrt(N * C) < d`) enforced by namespace isolation. Deming's variation discipline distinguishes common-cause noise from special-cause shocks, preventing reactive over-tuning. Through the 24th `@hookspec`, `register_evolution_policies()`, `public/science` plugs in the quantitative `science:fisher-may-ashby` policy while all four surfaces expose live inspection and 8-format exports.

```mermaid
flowchart TD
    subgraph sensors["Disturbances and 6 Physiological Setpoints"]
        sp["Setpoints: service_health_ratio, audit_chain_integrity, epistatic_conflicts, hook_budget_ratio, tool_name_compliance, generation_merkle_ok"]
        deming["Deming Variation Discipline (Separate Common-Cause Drift from Special-Cause Shock)"]
        sp --> deming
    end

    subgraph cyber["Cybernetic Regulators (tqr/evolution/homeostasis.py)"]
        taguchi["Taguchi Quadratic Loss: L(y) = k * (y - m)^2 -> taguchi_robustness_score (0..100) + homeostasis_index"]
        ashby["Ashby Requisite Variety: V(Regulator) >= V(Disturbances) (ashby_ratio, variety_sufficient)"]
        may["Robert May Stability Bound: s * sqrt(N * C) < d via Modular Namespace Isolation (damping_margin)"]
        states["Homeostasis States: HOMEOSTATIC (>= 0.85, 0 Lethal) | ALLOSTATIC_STRESS (>= 0.60) | DISEQUILIBRIUM"]
    end

    subgraph hook24["24th @hookspec: register_evolution_policies()"]
        pol["PackBridgeHub.evolution_policies() (Crash-Isolated Policy Execution)"]
        sci["public/science: science:fisher-may-ashby (evolution_models.py: Fisher, Epistasis, ESS, May, Ashby)"]
        maint_mon["tqr-maintenance: service:evolution-homeostasis (register_monitored_services -> heal_ecosystem)"]
        sci --> pol
    end

    subgraph ledger["4 Local SQLite WAL DBs (0700 XDG_STATE_HOME/tqr/observability/: logs, audit, monitoring, evolution.sqlite3)"]
        db_evo["EvolutionStore: genotype_lineage | homeostasis_snapshots | epistasis_events (contextlib.closing + Redaction)"]
        exp8["8-Format Safe Exporter (json, jsonl, csv Formula-Guard, tsv, txt, ansi, md, Zero-CDN html)"]
        db_evo --> exp8
    end

    subgraph surfaces["Four Unified Evolution Control Surfaces"]
        cli["CLI: tqr evolve (status, simulate, epistasis, tinbergen, lineage, export)"]
        mcp["MCP: evo_governor (20th Core Tool, 12 Chars <= 16, Full + Triad Profiles)"]
        api["FastAPI: 6 Core Routes (/api/v1/evolution/{status,epistasis,tinbergen/{target},lineage,simulate,export})"]
        web["Web OS: #view=evolution (14th Core View + battery-os-dashboard Priority-10 Studio Renderer)"]
    end

    deming --> taguchi
    deming --> ashby
    deming --> may

    taguchi --> states
    ashby --> states
    may --> states
    pol --> states

    states --> db_evo
    states --> maint_mon
    exp8 --> cli
    exp8 --> mcp
    exp8 --> api
    api --> web
```

### 15.4 Bio-Cybernetic Contracts and Surface Summary

| Layer | Component | Exact Contract |
| :--- | :--- | :--- |
| **Genetics Engine** | `tqr/evolution/genetics.py` | `GenotypeSnapshot`, `extract_pack_genotype`, `fisher_adaptation_probability`, `classify_mutation`, `analyze_epistasis` |
| **Homeostasis Engine** | `tqr/evolution/homeostasis.py` | `EvolutionStore`, `infer_symbiont_caste`, `evaluate_homeostasis`, `inspect_tinbergen`, `simulate_candidate_evolution` |
| **4th WAL Store** | `evolution.sqlite3` | `genotype_lineage`, `homeostasis_snapshots`, `epistasis_events` under `0700 XDG_STATE_HOME/tqr/observability/` |
| **Shock Governor** | `tqr/plugins/manager.py` | Blocks `EVOLUTION_EPISTASIS_BLOCKED` unconditionally and `EVOLUTION_SALTATION_BLOCKED` unless forced, with canalization recipes |
| **24th `@hookspec`** | `register_evolution_policies()` | Returns `policy_id`, `label`, `discipline`, `source`, and crash-isolated `evaluate_fn(context)` |
| **Science Models** | `public/science/evolution_models.py` | Fisher, epistasis, Maynard Smith ESS, May, Ashby, `science:fisher-may-ashby`, `science-evolve`, `science_evolution_model` |
| **Co-Evolution Waves** | `tqr-maintenance` | `plan_coevolution_waves()` 3-phase expand-migrate-contract waves plus `service:evolution-homeostasis` monitor |
| **4 Control Surfaces** | CLI, MCP, REST, Web OS | `tqr evolve` (`76` CLI), `evo_governor` (`20` MCP), `6` routes (`76` REST), `#view=evolution` (`14` views) |
