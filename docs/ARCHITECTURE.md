# `tqr-core` Architecture (`v2.5.0`)

`tqr-core` isolates generic agent orchestration inside a hexagonal `pluggy` microkernel so starter batteries, domain packs, companion maintenance engines, and external runtime plugins evolve independently without contaminating core releases.

Monolithic AI agent repositories mix core runtime code, private data connectors, and machine-specific paths in one history. Publishing open-core primitives therefore becomes slow and risky. `tqr-core v2.5.0` eliminates that coupling through seven architectural pillars: a hexagonal 24-`@hookspec` microkernel (`67` Python/`py.typed` files) with `PackGateway`, a pure-safe Rust `tqr-core-rs` (`--serve-stdio`) / Python dual-kernel, flat single-level XDG roots, read-only FTS5 vaults, Knowledge Palace v2, a bidirectional `agy <-> tqr` SQLite OS control plane, and atomic generation lifecycles.

## 1. Hexagonal `pluggy` Microkernel (`harness-pack/v1.1`)

Core owns domain-agnostic mechanics and defines strict ports, while external batteries, domain packs, companion Tier-0 `<slug>-maintenance`, and sidecar external plugins implement adapters. Core never imports any external domain package statically.

`PackRegistry.discover()` locates plugins at startup from four ordered sources: PEP 621 entry points (`harness.packs.v1` and `<slug>.packs.v1`), `config.packs_search_paths`, runtime sidecar plugins in `~/.local/share/<slug>/plugins/*/pack.toml`, and companion `<umbrella_src_dir>/<slug>-maintenance/pack.toml`. Every adapter attaches through `HarnessPackSpec` (`HOOKSPEC_NAMESPACE = "harness_pack_v1"`, 24 `@hookspec` contracts). Per-pack `state = "active" | "suspended" | "ignored"` entries in `packs.lock` control runtime activation cleanly with zero load errors when paused or muted.

For fast CLI startup on `--version` and built-in `CORE_COMMANDS` (excluding root `-h`/`--help`), `tqr.cli.main:main()` instantiates `LazyPackRegistry` (`tqr.sdk.registry`), deferring entry-point and directory pack discovery plus `register_cli_commands` until the command handler first accesses registry state, while preserving eager `PackRegistry.discover()` when `build_parser()` is called directly or when invoking pack-provided subcommands. Heavy submodule imports inside `commands_core.py` and `commands_extended.py` load lazily on demand with module `__getattr__` compatibility fallbacks.

```mermaid
flowchart LR
  subgraph Umbrella["Source Umbrella Workspace"]
    Core["{slug}-core/\nMicrokernel + tqr-core-rs"]
    Maint["{slug}-maintenance/\nTier-0 Intake, Drift, SemVer, Plugins"]
    Batteries["{slug}-packs/batteries/\n12 Starter Batteries"]
    Packs["{slug}-packs/{public,private}/\nFederated & Local Packs"]
  end

  subgraph FlatXDG["Flat Single-Level XDG Runtime"]
    Cfg["~/.config/{slug}/\nidentity.toml + config.toml + packs.lock + profiles/"]
    Data["~/.local/share/{slug}/\nplugins/ + skills-lock.json + host-adapters/ + vaults/"]
    State["~/.local/state/{slug}/\ncurrent -> gen-NNNN + control_plane.sqlite3 + wal.jsonl"]
  end

  Core -->|"24 @hookspec (harness-pack/v1.1)"| Batteries
  Core -->|"24 @hookspec (harness-pack/v1.1)"| Packs
  Core -->|"24 @hookspec (Tier-0 engine)"| Maint
  Core -->|"reads config & pack states"| Cfg
  Core -->|"mounts sidecar plugins & FTS5 vaults"| Data
  Core -->|"persists SQLite WAL & generations"| State
```

This separation keeps `tqr-core` bootable with zero packs installed (`python -S` safe). Adding a battery, domain pack, or sidecar external plugin extends CLI commands, MCP tools and `tqr://` resources, FastAPI routes, Workbench tabs, Gate-0 rules, PreToolUse/PostToolUse hooks, subagent personas, skill chains, Knowledge Palace wings, and data vaults immediately.

## 2. Dual-Kernel Pure-Safe Rust (`tqr-core-rs`) and Pure-Python Runtime

Performance-sensitive primitives live behind one narrow interface (`tqr.kernel.get_kernel()`). `rust/tqr_core_rs` builds an `rlib` plus pure-safe standalone binary `tqr-core-rs` (`--serve-stdio`) with zero external crates, crate-wide `#![forbid(unsafe_code)]`, `0` C-ABI/FFI exports, and `0` `ctypes` in Python.

Twelve pure-safe Rust primitives (`scan_bytes`, `sha256_hex`, `merkle_root`, `kahn_toposort`, `rrf_score`, `fast_search_bytes`, `palace_ppr`, `pulse_rollup`, `palace_subset`, `palace_fsrs`, `redact_pii`, `symbol_extract`) execute over a deterministic length-prefixed `--serve-stdio` pipe protocol (`PROTOCOL_VERSION = 1`, `ABI_VERSION = 2`). Five batch stdio RPC accelerators (`Opcodes 13..17`: `apply_tx_batch_rpc`, `publish_audit_scan_rpc`, `gate0_scan_batch_rpc`, `verify_wal_chain_rpc`, `batch_hash_and_collect_rpc`) delegate via single-line `dispatch_inner` arms to submodules in `algorithms.rs`, amortizing pipe round-trip latency across whole-repo audits, batch Gate-0 scans, `64 KiB` streaming `wal.jsonl` verification, root-jailed SHA-256 lock checks, and multi-pack directory walks while keeping the `12`-primitive `KernelBackend` export contract invariant.

`rust_bridge.py` discovers `tqr-core-rs` automatically (checking `TQR_RUST_BIN_PATH`, `<SLUG>_CACHE_DIR/native`, `~/.cache/tqr/native`, `~/.local/bin`, `/usr/local/bin`, and `rust/tqr_core_rs/target/`) and caches `sys.modules` lookups, negative `sys.path` import snapshots, and `(pid, env)` resolved stdio backends so warm `get_kernel()` calls execute in `~0.004 ms` (`425x` faster). When absent or when `TQR_FORCE_PY_KERNEL=1`, `get_kernel()` and all `try_rust_*` batch helpers fall back transparently to `FallbackPythonKernel` and pure-Python `3.11+` stdlib implementations with 100% bit-identical outputs.

## 3. Read-Only FTS5 Vaults, Knowledge Palace v2, and Sibling Bridges

* **Read-Only `VaultMountService` (`tqr.vaults.service`):** Materializes pack vault mounts and read-only SQLite index links dynamically from `register_data_vaults()`, `conf.d/vaults.toml`, and `TQR_LEGACY_ROOT`. Every query opens strictly via SQLite URI `mode=ro&immutable=1`, guaranteeing zero WAL/SHM sidecars or writes to source databases while auto-discovering FTS5 virtual tables (`bm25` + exact/prefix fallback) and returning clean empty results when standalone.
* **Knowledge Palace v2 (`tqr.palace.graph`):** Aggregates 8-field `palace.tunnels/2.0` descriptors across active packs, normalizes wing aliases (`-` <-> `_`), deduplicates bidirectional tunnels by `id`, resolves `node_a`/`node_b` anchors on disk, runs deterministic Personalized PageRank (`ppr_traverse`), computes FSRS v5 spaced-repetition intervals (`fsrs_schedule`), and bridges cross-wing `corpus_lending` FTS5 searches.
* **Optional Sibling Bridges (`tqr.bridges.siblings`):** Probes 10 optional companion engines via `importlib.util.find_spec` (`quipu`, `qloom`, `rostra`, `qualitas`, `orthography`, `eloquence_engine`, `git_cortex`, `roster_engine`, `pause_effect`, `statefuzz`), accepts runtime registrations via `register_sibling_bridge()`, and degrades cleanly to pure-stdlib fallbacks under `python -S`.

## 4. White-Label `BrandProfile`, Flat Single-Level XDG, and Evolvable Protocol

Every brand-coupled identifier derives from one immutable `BrandProfile` loaded from `~/.config/<slug>/identity.toml` (defaults: `slug = "tqr"`, `display_name = "TQR"`, CLI shims `tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance`, and environment prefix `TQR`). Slug validation enforces `^[a-z][a-z0-9-]{1,23}$` for macOS APFS safety.

`identity.toml` separates brand identity from wire compatibility via `pack_protocol = "harness-pack/v1"` and `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "<slug>-pack/v1"]`. `PackRegistry` expands `/v1` aliases automatically to accept `/v1.1`, so brand forks (`atlas`, `aegis`) mount both `v1` and `v1.1` packs verbatim. `wizard.py` upgrades older `config.toml` documents cleanly through `migrate_config_schema()` and discovers fleets dynamically from `WORKSPACE.toml` and fleet manifests.

## 5. Durable SQLite OS Control Plane, Hook v2, and Host Adapters

`tqr.server.app.create_app()` serves `76` unique core routes (`91` route handlers, `14` core Workbench views, `0` domain routes) on `<loopback>:8010/os`, persisting Kaizen ADRs, Forge orgs/repos, Factory work-orders, Andon holds, Enterprise issues, hash-chained Enterprise ledger records, and EventSpine events inside `<state_dir>/control_plane.sqlite3` (WAL mode, CSRF-protected on mutating POST routes). `/api/v1/os/workforce/summary` populates agent pods dynamically from `PackBridgeHub.agents()`, `/api/v1/os/maintenance/summary` reports ecosystem readiness, and companion `tqr-maintenance` mounts `<loopback>:8010/os#tqr-maintenance` dynamically via `register_workbench_views()`.

`tqr-hook` v2 evaluates `15` lifecycle events across `18` middleware capabilities within `<= 8000` characters (`{}` on clean allow). `tqr adapt` projects non-destructive bundles to six host IDEs, including the native `agy` plugin bundle (with `hooks.json` directly at the plugin root plus `merge_agy_entries_json()` span-merging) and full `Kilo AI` `.kilocode/` plus `.kilocodemodes` custom modes, while sealing `skills-lock.json` SHA-256 digests verified by `harness_doctor`.

## 6. Transactional Generations and Zero-Leakage Firewall

`TransactionEngine` enforces `--dry-run` parity across every mutating command, stages updates into `~/.local/state/<slug>/generations/tmp-gen-NNNN/`, appends hash-chained `wal.jsonl` entries, verifies binary SHA-256 Merkle roots, commits `current -> generations/gen-NNNN` via POSIX `os.replace()`, and supports Merkle-verified `rollback_generation()`.

Before public commits, `tqr publish-audit --strict --require-allowlist --require-receipt` runs five fail-closed layers: allowlist membership (`PUBLISH_ALLOWLIST.toml`), credential entropy checks, opaque SHA-256 private-identifier digests + dynamic private-fleet scanning + zero Cyrillic, clean-room AST static import blocking, and documentation XSS + `PUBLISH_RECEIPT.json` verification.

## 7. Rostra Dialectical ADR Summary

| ID | Decision and Door Type | Winning Option | Rationale / Margin |
| :--- | :--- | :--- | :--- |
| `TD-1` | Core decoupling (`TWO_WAY_DOOR`) | Microkernel + Git Packs | TOPSIS `0.726` vs `0.274` |
| `TD-2` | Public Git history (`ONE_WAY_DOOR`) | Clean-Genesis Allowlist | TOPSIS `1.000` vs `0.000` |
| `TD-3` | Directory topology (`TWO_WAY_DOOR`) | Umbrella Src + Flat XDG | Ratified `2026-12-24` |
| `TD-4` | State switching (`TWO_WAY_DOOR`) | Atomic `gen-NNNN` + SQLite WAL | Merkle rollback + restart durability |
| `TD-5` | Pack automation (`TWO_WAY_DOOR`) | Repo-Native `factory.yaml` + `tqr-maintenance` | Private quarantine + 8-vector drift |
| `TD-6` | OS Workbench & Plugins (`TWO_WAY_DOOR`) | Modular Pack Routers + Sidecar External Plugins | Zero upstream coupling + `/api/v1/packs/*` isolation |

## 8. Benchmarks & FMEA Controls

- **Warm `get_kernel()` lookup:** `~0.004 ms` (`425x` faster than uncached discovery) via `(pid, env)` resolved stdio backend caching.
- **Zero-domain core:** `67` Python modules, `0` hardcoded plugin literals, `99.16%` unit statement coverage, `24` `@hookspec` contracts, `12` Rust primitives + `5` batch RPC accelerators (`Opcodes 13..17`), `#![forbid(unsafe_code)]`, `0` C-ABI/FFI exports.
- **Failure Mode & Effects Analysis (FMEA) Summary:**

| Failure Mode | Potential Effect | Control / Mitigation |
| :--- | :--- | :--- |
| Rust binary missing or `TQR_FORCE_PY_KERNEL=1` | Runtime crash or degraded path | Transparent `FallbackPythonKernel` with bit-identical stdlib outputs |
| Partial install / failed upgrade | Broken runtime state | Staging in `tmp-gen-NNNN/`, Merkle root check, atomic `os.replace()`, `rollback_generation()` |
| Writable handle on external FTS5 vault | Source DB corruption or WAL/SHM sidecars | Strictly `mode=ro&immutable=1` SQLite URI |
| Private identifier or secret leak in public commit | Confidential data exposure | 5-layer `publish-audit --strict --require-allowlist --require-receipt` |
| Oversized hook output flooding agent context | Context exhaustion | Hard `8000`-character output ceiling in `tqr-hook` v2 |

See [Competitive Research](COMPETITIVE_RESEARCH.md) for how `tqr-core` compares to LangGraph, AutoGen, CrewAI, FastMCP, Semantic Kernel, Ray, and `pluggy`.

## When NOT to Use This Architecture

Avoid splitting a codebase into a hexagonal microkernel and external packs when one developer maintains a small private utility with no public distribution target, no privacy boundary, and no multi-host IDE integration requirement.

## 9. Sub-Component Interaction Matrix

| Subsystem | Module Anchor | Consumes | Produces |
| :--- | :--- | :--- | :--- |
| Identity | `tqr.identity.BrandProfile` | `identity.toml` | Validated slug, env prefix, shim names |
| Configuration | `tqr.config.load_config` | `config.toml`, `conf.d/*.toml`, `profiles/*.toml` | Immutable flat-XDG runtime config |
| Plugin Registry | `tqr.sdk.registry.PackRegistry` | Entry points, `packs.lock`, `catalog.toml` | Ordered `active`/`suspended`/`ignored` packs |
| Hook Engine | `tqr.hooks.runner` | 15 lifecycle events, `PreToolUse` envelopes | Bounded `<= 8000c` decision JSON |
| Dual Kernel | `tqr.kernel.get_kernel` | `tqr-core-rs --serve-stdio` or `FallbackPythonKernel` | Bit-identical 12 primitives + 5 batch RPCs |
| Vault Mounts | `tqr.vaults.service.VaultMountService` | `conf.d/vaults.toml`, `TQR_LEGACY_ROOT` | Read-only `mode=ro&immutable=1` FTS5 queries |
| Palace Graph | `tqr.palace.graph.PalaceGraph` | `palace.tunnels/2.0` descriptors | PPR traversal, FSRS v5 schedules |
| Control Plane | `tqr.server.app.create_app` | `control_plane.sqlite3` (WAL) | 76 FastAPI routes, 14 Workbench OS views |
| Lifecycle | `tqr.lifecycle.transactions.TransactionEngine` | Staged `tmp-gen-NNNN/`, `wal.jsonl` | Merkle-verified atomic `os.replace()` |
| Firewall | `tqr.lifecycle.publish_audit` | `PUBLISH_ALLOWLIST.toml`, `PUBLISH_RECEIPT.json` | 5-layer fail-closed release audit |
