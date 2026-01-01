---
type: How-To
title: "TQR Plugin Microkernel, Observability, Self-Healing and Bio-Cybernetic Evolution Guide"
description: "Operational reference for TQR v2.3.0 covering the plugin microkernel, external catalog, 4-DB WAL observability, 6-state self-healing, bio-cybernetic homeostasis, and 3-layer verification."
tags: [tqr, plugins, observability, auditing, self-healing, evolution, homeostasis, v2.3.0]
status: stable
generated: { by: "agent:coordinator", at: "2026-12-27T10:26:00Z" }
verified: []
stale_after: "2027-06-27"
ccm_layer: umbrella-docs
tqr_version: "2.3.0"
---

# TQR Plugin Microkernel, Observability, Self-Healing and Bio-Cybernetic Evolution Guide

*Diataxis register: How-To Operational Manual and Reference (`v2.3.0`).*

Complex agent platforms break when plugins couple to core internals, faults hide inside unindexed logs, or abrupt edits destabilize neighboring components. TQR `v2.3.0` prevents all three failure modes mechanically. The core provides a zero-plugin-knowledge microkernel (`67` modules, `24` `@hookspec` contracts). Four out-of-git SQLite WAL databases live under `0700 ~/.local/state/<slug>/observability/`. A 6-state service supervisor heals faults transactionally, and a bio-cybernetic governor damps risky mutations.

---

## 1. Zero-Plugin-Knowledge Microkernel and Core Plugin Manager

`tqr-core` imports zero pack modules and hardcodes zero battery or domain plugin names (`core_zero_hardcoded_plugins = true` in `tqr-genesis`). Every starter battery and public domain pack registers dynamically through the external declarative catalog [catalog.toml](../tqr-packs/catalog.toml) and `harness-pack/v1.1` (`24` `@hookspec` extension points).

### 1.1 Plugin Discovery, Assets, Firewall Extensions and Lifecycle Hooks

Four additive microkernel hooks separate core mechanics from plugin assets and policies:

| Hook Contract (`HarnessPackSpec`) | Purpose | Core Consumer |
| :--- | :--- | :--- |
| `register_workbench_assets()` | Enqueues CSS and ES6 modules under `/api/v1/packs/<pack>/*` by numeric `priority` | `tqr.server.workbench_ui` |
| `register_audit_extensions()` | Adds plugin-owned binary extensions or SHA-256 disallow digests without weakening core | `tqr.lifecycle.publish_audit` |
| `register_plugin_lifecycle()` | Runs `on_install`, `on_activate`, `on_update`, `on_deactivate`, and `on_uninstall` | `tqr.plugins.manager` |
| `register_monitored_services()` | Declares plugin health probes and dry-run or live repair handlers dynamically | `tqr.observability.services` |

Operators can also declare additive audit rules in `~/.config/<slug>/config.toml` under `[publish_audit]`. Per-repository allowlists support `[allowlist.extensions]` inside `PUBLISH_ALLOWLIST.toml`. Core binary blocks remain non-removable.

### 1.2 Managing Plugins Across CLI, MCP, REST and Web OS

The pure-stdlib plugin manager (`tqr.plugins.manager`) installs plugins from four sources. Supported inputs include catalog slugs, local directories (`--link` or managed copies), verified archives (`.tar.gz`, `.tgz`, `.whl`, `.zip`), and Git URLs. Each install or update runs a 5-step preflight check and evaluates the evolutionary shock governor. It then commits an atomic generation (`gen-NNNN`) and rolls back automatically if a hook or host sync fails.

```bash
# Search the external catalog and inspect installed plugins
tqr plugin catalog --json
tqr plugin search science --json
tqr plugin list --json

# Preview and execute transactional install, update, toggle, and uninstall
tqr plugin install battery-os-dashboard --dry-run --json
tqr plugin install battery-os-dashboard --json
tqr plugin update battery-os-dashboard --json
tqr plugin deactivate battery-os-dashboard --json
tqr plugin activate battery-os-dashboard --json
tqr plugin uninstall battery-os-dashboard --json
```

The identical lifecycle runs through MCP tool `plugin_manage`, REST routes `/api/v1/plugins/*`, and Web OS tab `<bind_host>:8010/os#view=plugins`.

---

## 2. Fast Logging, Hash-Chained Auditing, 6-State Supervision and Self-Healing

The pure-stdlib observability package (`tqr.observability`: `store.py`, `services.py`, `formatter.py`, `exporter.py`) stores runtime telemetry outside Git. All files live under `0700 ~/.local/state/<slug>/observability/`. Every database opens in WAL mode and closes each SQLite connection cleanly through `contextlib.closing`.

### 2.1 Four Local Out-of-Git SQLite WAL Databases

| Database File (`0700 state/observability/`) | Tables and Indexes | Core Guarantees |
| :--- | :--- | :--- |
| `logs.sqlite3` | `log_entries`, `log_entries_fts` (FTS5 + triggers) | Fast full-text search, `[REDACTED]` masking, `prune_logs()` retention |
| `audit.sqlite3` | `audit_chain` (QUIPU SHA-256 `prev_hash`, `record_hash`) | Tamper-evident ledger verified by `verify_audit_chain()` |
| `monitoring.sqlite3` | `service_snapshots`, `metrics_timeseries`, `heal_history` | 6-state service history and transactional repair receipts |
| `evolution.sqlite3` | `genotype_lineage`, `homeostasis_snapshots`, `epistasis_events` | Phylogenetic tree, homeostasis log, and damped shock records |

```mermaid
flowchart TD
  Sources["Runtime Producers (HTTP, MCP, Hooks, PluginManager, ServiceSupervisor)"] --> Mask["Pre-Write Secret Redactor (Tokens and Keys -> REDACTED)"]
  Mask --> LogsDB["logs.sqlite3 (WAL + FTS5 Search)"]
  Mask --> AuditDB["audit.sqlite3 (QUIPU SHA-256 Hash Chain)"]
  Mask --> MonDB["monitoring.sqlite3 (6-State Snapshots + Heal History)"]
  LogsDB --> Fmt["formatter.py (NO_COLOR ANSI Badges and Latency Heatmap)"]
  LogsDB --> Exp["exporter.py (8 Formats: json, jsonl, csv, tsv, txt, ansi, md, html)"]
  AuditDB --> Exp
  MonDB --> Exp
  Fmt --> CLI["CLI (tqr logs, services, audit-log, heal, doctor)"]
  Exp --> API["FastAPI + SSE (/api/v1/observability/*, /api/v1/services/*)"]
  Exp --> MCP["MCP Tool (obs_monitor)"]
  API --> Web["Web OS Studio (#view=observability)"]
```

### 2.2 Six-State Service Supervision and Transactional Self-Healing

`ServiceSupervisor` probes seven core services (`core:config-xdg`, `core:generations-wal`, `core:os-server`, `core:mcp-server`, `core:hook-runner`, `core:dual-kernel`, `core:sqlite-stores`). It also inspects every installed plugin (`plugin:<name>`) and all six host IDE adapters (`host:<adapter>`). Plugins register custom daemon or database probes dynamically through the 23rd hookspec `register_monitored_services()`.

Every monitored service reports one of six canonical states:

1. **`active`:** Installed, enabled, and passing its live probe.
2. **`enabled`:** Configured and active in `packs.lock`, waiting for on-demand execution.
3. **`available`:** Discoverable in `catalog.toml` or uninitialized on disk.
4. **`deactivated`:** Explicitly suspended in `packs.lock` or excluded by a profile such as `work-clean`.
5. **`broken`:** Failed probe, corrupted database, SHA-256 mismatch, or missing symlink.
6. **`repaired`:** Recovered by transactional self-healing and verified healthy post-repair.

```mermaid
stateDiagram-v2
  [*] --> available : "Catalog entry or uninitialized store"
  available --> enabled : "Plugin installed or service registered"
  enabled --> active : "Live probe passes"
  active --> deactivated : "Deactivated in packs.lock or profile filter"
  deactivated --> enabled : "Re-activated"
  active --> broken : "Probe failure, drift, or corrupt state"
  enabled --> broken : "Missing symlink or probe exception"
  broken --> repaired : "Transactional repair + post-check PASS"
  repaired --> active : "Next monitoring check confirms health"
  broken --> broken : "Post-check FAIL -> automatic generation rollback"
```

### 2.3 CLI, Colorful Monitoring and 8-Format Log Export

All repair operations default to `dry_run = true`. Live repairs snapshot the active generation (`gen-NNNN`) first. If post-repair probes fail, the supervisor rolls back automatically.

```bash
# Inspect all monitored services and run deep doctor
tqr doctor --services --json
tqr services status --json
tqr services check --json

# Preview and run transactional self-healing
tqr heal --dry-run --json
tqr doctor --services --repair --dry-run --json
tqr services repair --apply --json

# Inspect colorful logs (honors NO_COLOR), search via FTS5, and verify the SHA-256 audit chain
tqr logs tail --limit 40 --color
tqr logs search "repair" --level HEAL --json
tqr logs stats --json
tqr audit-log verify --json

# Export logs or audit records in any of 8 supported formats
tqr logs export --format csv --output /tmp/tqr-logs.csv
tqr logs export --format html --output /tmp/tqr-logs.html
tqr audit-log export --format jsonl --output /tmp/tqr-audit.jsonl
```

CSV and TSV exports neutralize formula prefixes (`=`, `+`, `-`, `@`). HTML exports escape every field with `html.escape()` and load zero external CDN scripts. Live streaming and one-click exports run at `<bind_host>:8010/os#view=observability` and through MCP tool `obs_monitor`.

---

## 3. Bio-Cybernetic Evolution, Homeostasis and Mechanical Shock Damping

Abrupt breaking edits in one component can destabilize coupled plugins across an ecosystem. TQR `v2.3.0` embeds deterministic models from genetics, biology, ethology, and systems cybernetics directly into `tqr.evolution` (`genetics.py`, `homeostasis.py`). Companion integrations run in `tqr.plugins.manager`, `tqr-packs/public/science` (`evolution_models.py`), and `tqr-maintenance` (`plan_coevolution_waves()`).

### 3.1 Four Scientific Pillars Implemented as Deterministic Gates

| Discipline | Implemented Mechanism | Runtime Protection |
| :--- | :--- | :--- |
| **Genetics** | `GenotypeSnapshot`, Fisher Geometric Model, Kimura Neutral Theory, Waddington Canalization | Classifies `NEUTRAL`, `ADAPTIVE_ADDITIVE`, `PLEIOTROPIC_SHIFT`, or `DELETERIOUS_SALTATION` and blocks breaking saltations |
| **Biology** | Holobiont ecology (`MUTUALISTIC`, `COMMENSAL`, `PARASITIC_OR_PATHOGENIC`), Taguchi setpoints, `Homeostasis Index` | Keeps token load, hook caps, audit integrity, and service health inside safe bounds |
| **Ethology** | Structural castes (`kernel_queen`, `infrastructure_worker`, `forager_specialist`, `immune_guardian`), Worker Policing, Tinbergen 4Q | Blocks core command, tool, or `tqr://` URI hijacks unconditionally and orders UI overlays by `priority` |
| **Cybernetics** | Ashby Requisite Variety, Robert May stability (`s * sqrt(N * C) < d`), Deming variation, co-evolution waves | Matches regulator variety to plugin variety and converts breaking updates into 3-phase gradual waves |

```mermaid
flowchart TD
  Anc["Ancestral Genotype (Installed AST + genesis/*.json)"] --> Diff["classify_mutation() + analyze_epistasis()"]
  Cand["Candidate Genotype (Staged Pack AST + pack.toml)"] --> Diff
  Diff --> Epi{"Synthetic-Lethal Epistasis or Core Hijack?"}
  Epi -->|"Yes"| BlockEpi["FAIL CLOSED: EVOLUTION_EPISTASIS_BLOCKED (Even with --force)"]
  Epi -->|"No"| Salt{"DELETERIOUS_SALTATION without --force?"}
  Salt -->|"Yes"| BlockSalt["FAIL CLOSED: EVOLUTION_SALTATION_BLOCKED + Canalization Recipes"]
  Salt -->|"No"| Commit["Commit gen-NNNN + Record Genotype Lineage in evolution.sqlite3"]
  BlockSalt --> CoEvo["tqr-maintenance: plan_coevolution_waves() (Phase 1 Expand -> Phase 2 Migrate -> Phase 3 Contract)"]
```

### 3.2 Operating the Evolution Governor and Scientific Models

Domain packs extend homeostasis checks dynamically through the 24th hookspec `register_evolution_policies()`. The public `science` pack registers `science:fisher-may-ashby` and exposes quantitative calculators. Available tools cover Fisher adaptation, epistasis landscapes, Maynard Smith signaling games, Robert May stability, Ashby variety, and read-only corpus lookup.

```bash
# Inspect live homeostasis, Ashby variety, May stability, castes, and quorum
tqr evolve status --json

# Run pairwise epistasis and worker-policing checks across all active symbionts
tqr evolve epistasis --json

# Inspect Tinbergen's 4 Questions (mechanism, ontogeny, adaptive_value, phylogeny)
tqr evolve tinbergen core --json
tqr evolve tinbergen science --json

# Simulate a candidate plugin update non-destructively before installing
tqr evolve simulate ./my-candidate-pack --max-shock 0.25 --json

# Review phylogenetic lineage and export an evolutionary report (8 formats)
tqr evolve lineage --limit 25 --json
tqr evolve export --format md --output /tmp/tqr-evolution.md

# Run quantitative evolutionary models from the public science pack
tqr science-evolve --model fisher --json
tqr science-evolve --model may --json
```

The identical telemetry and interactive mutation simulator run at `<bind_host>:8010/os#view=evolution`. REST endpoints serve `/api/v1/evolution/{status,epistasis,tinbergen/{target},lineage,simulate,export}`. MCP exposes `evo_governor` in both `full` and `triad` profiles.

---

## 4. Three-Layer Testing Pyramid and 4-Regime Runtime Ecosystem Matrix

TQR verifies both standalone zero-plugin core execution and full multi-plugin composition across three complementary testing layers:

1. **Layer 1 (Unit, Rust and ConformanceBench v2):** `tqr-core/tests/` verifies the full core unit suite alongside `cargo test` for `12` pure-safe Rust algorithms and `12` `--serve-stdio` RPC opcodes (crate-wide `#![forbid(unsafe_code)]`). `tqr-genesis` runs dual-mode `ConformanceBench v2` (`100.0%`, including `A8_evolutionary_homeostasis_and_shock_governor`).
2. **Layer 2 (Per-Pack Core Integration):** Every battery and domain pack ships `tests/test_core_integration.py`. Each suite verifies `install_plugin`, dynamic CLI/MCP/Hook/FastAPI wiring, clean `uninstall_plugin`, and strict firewall checks against `tqr-core`.
3. **Layer 3 (4-Regime Runtime Ecosystem Matrix):** `ci/run_ecosystem_matrix_gate.py` executes `tests_runtime/test_full_runtime_ecosystem.py` across four isolated regimes:
   - **Regime 0:** Bare `tqr-core` with `0` plugins (`76` CLI, `20` MCP, `76` REST routes, `14` views, `HOMEOSTATIC`).
   - **Regime 1:** Single-plugin isolation across every plugin one by one (`install -> inspect -> deactivate`).
   - **Regime 2:** Full public OSS fleet under `work-clean` (`0` private packs, `0` epistatic collisions, `science:fisher-may-ashby` active).
   - **Regime 3:** Full local runtime composition plus synthetic mutant fault injection. Abrupt saltations (`EVOLUTION_SALTATION_BLOCKED`) and core hijacks (`EVOLUTION_EPISTASIS_BLOCKED`) fail closed without harming active plugins.

```bash
# Run the 36-repo CI Drift Gate and ConformanceBench v2
python3 ci/run_ci_drift_gate.py --json

# Run the 4-Regime Runtime Ecosystem Matrix (add --check-live-daemons when :8010 runs)
python3 ci/run_ecosystem_matrix_gate.py --json
```

---

## Related Documentation

* [ARCHITECTURE_ATLAS.md](ARCHITECTURE_ATLAS.md): Full clean-room visual architecture atlas with `19` Mermaid diagrams.
* [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md): Front-door intake, 8-vector drift healing, SemVer radar, and portable or flagship exports.
* [TROUBLESHOOTING_AND_DEBUGGING.md](TROUBLESHOOTING_AND_DEBUGGING.md): Diagnostic playbooks for services, WAL recovery, hooks, and shock blocks.
* [ci/README.md](../ci/README.md): CI Drift Gate and 4-Regime Ecosystem Matrix Gate usage.
