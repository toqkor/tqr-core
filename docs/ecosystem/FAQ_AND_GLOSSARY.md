# Frequently Asked Questions and Ecosystem Glossary

*Diataxis register: Reference and Explanation.*

This guide answers recurring architectural questions about the 36-repo TQR `v2.3.0` umbrella ecosystem and defines every normative term used across core, genesis, maintenance, batteries, domain packs, external runtime plugins, observability, bio-cybernetic evolution, CI, and vaults.

Shared terminology prevents drift across 36 independent repositories. When two packs reuse the same phrase for different mechanisms, automation gates fail. Use these canonical definitions across code, manifests, and documentation.

---

## Part 1: Frequently Asked Questions

### 1. Why does `~/src/tqr/` stay outside Git?

Omitting a parent `.git` directory lets all 36 child repositories (`tqr-core/`, `tqr-genesis/`, `tqr-maintenance/`, 12 starter batteries, 11 public packs, and 10 private packs) keep independent clean-genesis commit histories. Operators still avoid flat sibling clutter inside `~/src/` because [WORKSPACE.toml](../WORKSPACE.toml), `docs/`, `ci/`, and `tests_runtime/` organize the entire workspace.

### 2. Why use flat single-level XDG (`~/.config/tqr/`) instead of nested folders?

Double-nested brand folders add typing friction and break standard XDG tooling without adding real isolation. Flat directories (`~/.config/<slug>/`, `~/.local/share/<slug>/`, `~/.local/state/<slug>/`, `~/.cache/<slug>/`) stay concise and predictable across Linux, WSL2, and macOS.

### 3. How do I add a new skill, rule, agent, hook, or standalone OSS package without breaking boundaries?

Use `tqr-maintenance intake` for ecosystem artifacts (`paper`, `skill`, `rule`, `agent`, `hook`, `workflow`, `pack`, `tunnel`, `fts5-corpus`, `secret-ref`) and `tqr-maintenance plugins attach <pkg_or_repo>` for any standalone external OSS package or local Git repository. Follow [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for the exact routing matrices.

### 4. Does TQR modify or delete legacy `~/.ai` workspaces?

No. `preserve_legacy_ai = true` and `legacy_ai_read_only_guard = true` lock `~/.ai` read-only across every command. `VaultMountService` opens legacy SQLite indexes strictly with `mode=ro&immutable=1` (`0` WAL/SHM sidecars), modular TQR serves `<loopback>:8010/os`, legacy tooling continues on `<loopback>:8001`, and Kaizen experience cards persist cleanly inside `~/.local/share/tqr/vaults/kaizen/`.

### 5. Can teams fork TQR under another brand while loading public packs?

Yes. Run `install.py --mode independent-fork --slug atlas` (or `tqr rebrand --to atlas --dry-run`). Your fork derives `~/src/atlas/`, `~/.config/atlas/`, dedicated binaries, and `ATLAS_*` variables while keeping `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "atlas-pack/v1"]` for 100% pack compatibility.

### 6. How do `tqr-genesis`, `tqr-maintenance`, shims, and the CI Drift Gate fit together?

[tqr-genesis v2.3.0](../tqr-genesis/README.md) locks `tqr-core` contracts with zero third-party dependencies ([Specification](../tqr-genesis/docs/SPECIFICATION.md), [ConformanceBench v2](../tqr-genesis/docs/CLI_AND_BENCHMARK_REFERENCE.md)). `tqr-maintenance v2.3.0` monitors 8 drift vectors, heals transactionally, plans SemVer and 3-phase co-evolution waves, builds portable/flagship exports, and manages runtime plugins. Four `0755` shims sit at `~/.local/bin/{tqr,tqr-mcp,tqr-hook,tqr-maintenance}`, while [ci/README.md](../ci/README.md) (`ci/run_ci_drift_gate.py` and `ci/run_ecosystem_matrix_gate.py`) verifies zero drift, dual-mode conformance, 36-repo firewall boundaries, and 4-regime runtime homeostasis read-only.

### 7. How do external runtime plugins work without modifying upstream repos?

`tqr-maintenance plugins attach` introspects an installed Python distribution or local Git repo read-only, runs Gate-0 injection and secret screening, and synthesizes a sidecar `harness-pack/v1.1` plugin under `~/.local/share/<slug>/plugins/<plugin_id>/` containing `pack.toml`, typed MCP/CLI/CommandAdvisor adapters, and a progressive-disclosure `SKILL.md`. Toggle plugins anytime with `suspend`, `resume`, `ignore`, `unignore`, `upgrade`, or `remove`.

### 8. How does `tqr publish-audit` block private identifiers without leaking them?

`tqr.lifecycle.publish_audit` matches prohibited terms and personal paths using opaque SHA-256 digests (`PROHIBITED_TOKEN_DIGESTS` and `PROHIBITED_PATH_DIGESTS`) alongside dynamic loading of local `packs-private-fleet.factory.yaml`. Public source files therefore hold zero plaintext private identifiers.

---

## Part 2: Canonical Ecosystem Glossary

### Architecture and Topology Terms

| Term | Canonical Definition |
| :--- | :--- |
| **Atomic Generation (`gen-NNNN`)** | Immutable state snapshot flipped via single POSIX `os.replace()` symlink swap |
| **BrandProfile** | Immutable identity from `identity.toml` deriving slug, binaries, env prefix, protocols |
| **Clean-Genesis History** | Fresh single-commit public repo emitted strictly after `publish-audit --strict` clears |
| **Control Plane SQLite** | Durable WAL database at `~/.local/state/<slug>/control_plane.sqlite3` persisting OS state across restarts |

Three additional architecture terms define runtime acceleration, XDG layout, and read-only vaults.

| Term | Canonical Definition |
| :--- | :--- |
| **Dual-Kernel (`tqr-core-rs`)** | Runtime dispatch pairing pure-safe Rust (`tqr-core-rs --serve-stdio`: crate-wide `#![forbid(unsafe_code)]`, `0` `unsafe`/FFI) with pure-Python stdlib |
| **Flat Single-Level XDG** | Unnested `~/.config/<slug>/`, `~/.local/{bin,share,state}/<slug>/`, and `~/.cache/<slug>/` roots |
| **VaultMountService** | Read-only SQLite/FTS5 index mounter opening every query with `mode=ro&immutable=1` (`0` source writes) |

### Protocol, SDK, Knowledge, and Maintenance Terms

| Term | Canonical Definition |
| :--- | :--- |
| **Andon Quarantine** | Fail-closed factory halt triggered whenever any deterministic scorer fails |
| **ConformanceBench v2** | Tri-mode suite (`100.0%` stdlib & full Python) verifying core, synthetic pack, custom slug |
| **`harness-pack/v1.1`** | Brand-neutral wire protocol extending `v1` from 10 to `24` `@hookspec` contracts (`harness.packs.v1`) |
| **Knowledge Palace v2** | Dynamic cross-wing graph (`palace.tunnels/2.0`, 109 tunnels) with Personalized PageRank, FSRS v5, and `corpus_lending` |

Four operational terms govern workflows, lockfiles, and day-2 maintenance.

| Term | Canonical Definition |
| :--- | :--- |
| **Open Factory Spec (`ofs/v1`)** | Declarative `factory.yaml` specifying workers, stages, runners, scorers, and quarantine locks (`36` manifests) |
| **`packs.lock` States** | Per-pack runtime states (`active`, `suspended`, `ignored`) enforced by `PackRegistry` with SHA-256 verification |
| **Sidecar Runtime Plugin** | Generated `harness-pack/v1.1` adapter in `~/.local/share/<slug>/plugins/<id>/` wrapping any external repo or package |
| **`skills-lock.json`** | SHA-256 integrity manifest verified by `verify_skills_lock()` and `harness_doctor` to catch tampered skills |

### Security, CI, and Lifecycle Terms

| Term | Canonical Definition |
| :--- | :--- |
| **CI Drift Gate (`ci/`)** | Four-stage read-only runner (`ci/run_ci_drift_gate.py`) guarding genome, conformance, and 36-repo egress |
| **4-Regime Runtime Ecosystem Matrix** | `ci/run_ecosystem_matrix_gate.py` verifying bare core, `1-by-1` single-plugin isolation, `work-clean` public fleet, and full local runtime with mutant fault injection |
| **Core Plugin Manager (`catalog.toml`)** | Pure-stdlib transactional lifecycle (`tqr.plugins.manager`: install, activate, deactivate, update, uninstall, rollback) over external declarative catalog |
| **ObservabilityStore & ServiceSupervisor** | Out-of-git 4-DB SQLite WAL suite (`logs`, `audit`, `monitoring`, `evolution`) with FTS5 search, QUIPU hash chain, 6-state probing, transactional self-healing, and 8-format export |
| **Bio-Cybernetic Homeostasis & Shock Governor** | Deterministic genetics/ethology/cybernetics gate (`tqr.evolution`: Fisher geometric model, Waddington canalization, Epistasis Matrix, Worker Policing, Tinbergen 4Q, Ashby/May/Taguchi) blocking abrupt breaking saltations and core hijacks |
| **Portable Agent-Pack Bundle** | Anonymized 100%-ASCII `.tar.gz` bundle emitted by `tqr export portable` for cross-machine and Kilo AI portability |
| **Gate-0 & `tqr-hook` v2** | Linear-time scanner plus `MAX_HOOK_OUTPUT_CHARS = 8000` ceiling across 15 events and 18 middleware capabilities |
| **`publish-audit`** | Five-layer firewall verifying allowlists, secrets, SHA-256 digests, zero Cyrillic, clean boot, and receipts |
| **SemVer Impact Radar** | `tqr-maintenance semver` AST/hookspec/CLI/MCP/REST contract differ classifying `NONE \| PATCH \| MINOR_ADDITIVE \| MAJOR_BREAKING` |
| **TransactionEngine & WAL** | Staged engine writing hash-chained `wal.jsonl`, binary Merkle roots, and atomic rollback receipts |

---

## When NOT to Coin Custom Aliases

Do not invent local synonyms for `BrandProfile`, `harness-pack/v1.1`, `gen-NNNN`, `packs.lock`, `skills-lock.json`, `ConformanceBench v2`, or `publish-audit`. Consistent vocabulary keeps cross-repo search, diagnostics, and onboarding reliable for humans and agents alike.
