# TQR Ecosystem Overview

The TQR ecosystem separates generic AI agent orchestration from domain knowledge and machine-local runtime state. It uses an umbrella workspace of 37 independent Git repositories and four flat single-level XDG directories.

Monolithic agent workspaces fail whenever teams try to publish reusable engineering primitives. Proprietary domain rules, personal directory paths, and credentials accumulate inside the same commit history as core parsers.

TQR eliminates that coupling mechanically. `tqr-core` owns the zero-plugin-knowledge microkernel (`67` modules, `0` hardcoded plugin literals), `tqr-genesis` locks clean-room specs, and `tqr-maintenance` automates day-2 evolution and external plugin onboarding. External packs attach dynamically over `harness-pack/v1.1` across `24` `@hookspec` contracts (`register_context_codecs`, `register_workbench_assets`, `register_audit_extensions`, `register_plugin_lifecycle`, `register_monitored_services`, and `register_evolution_policies`).

---

## 1. Why an Umbrella Workspace Outside Git

Dropping thirty-plus repositories directly inside `~/src/` creates flat sibling clutter. Conversely, merging every engine and private domain into one Git monorepo binds public releases to confidential history and widens every security incident.

TQR chooses a plain **Source Umbrella Workspace** (`~/src/<slug>/`, default `~/src/tqr/`):

* **No Parent `.git` Directory:** `~/src/tqr/` holds `WORKSPACE.toml`, `README.md`, `docs/`, `ci/`, and `tests_runtime/` outside Git. Each of the 37 child repositories maintains an independent clean-genesis commit graph.
* **Strict Visibility Separation (`https://github.com/toqkor`):** Under the 3-tier topology ([GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md)), `tqr-core/` and `tqr-packs/` (`12` starter batteries, `10` public packs, and [catalog.toml](../tqr-packs/catalog.toml)) ship as `--public` MIT GitHub repositories. `tqr-genesis/` and `tqr-maintenance/` ship as `--private` GitHub repositories while passing clean-room `publish-audit --strict` locally. All `12` quarantined private packs (`tqr-packs/private/`) stay strictly local-only with `0` remotes.
* **Flat Single-Level XDG Runtime:** Configuration, shared runtime assets, transactional state, and caches stay flat at `~/.config/<slug>/`, `~/.local/share/<slug>/`, `~/.local/state/<slug>/`, and `~/.cache/<slug>/`. Named `profiles/*.toml` files (`default`, `home-private`, `work-clean`, `minimal`, `legacy-ai`) isolate operating modes without double-nested folders.

---

## 2. Five Ecosystem Tiers and Completed Waves (`0..16`)

Every component occupies one explicit tier with enforceable publication and storage boundaries.

| Tier | Path Pattern | Scope (`v2.6.0` Active) | Publication Policy |
| :--- | :--- | :--- | :--- |
| **Tier 0: Core Engine** | `$SRC_ROOT/<slug>-core/` | Microkernel (`67` modules), pure-safe Rust (`tqr-core-rs --serve-stdio`, `0` `cdylib`/`C-ABI`/`unsafe`), `24` `@hookspec`, `76` CLI, `20` MCP, `76` OS routes, `14` views, `TQR_SESSION_SCOPE`, observability & evolution | Public: `toqkor/tqr-core` (`--public`, `MIT`) |
| **Tier 0: Genesis Kit** | `$SRC_ROOT/<slug>-genesis/` | Bare-stdlib Spec-as-Source kit (`ConformanceBench v2` `100.0%` incl. `A8`, 5 AST lockfiles) | Private: `toqkor/tqr-genesis` (`--private`, `0` drift) |
| **Tier 0: Maintenance** | `$SRC_ROOT/<slug>-maintenance/` | Intake router, 8-vector drift/heal, SemVer & co-evolution waves, `tqr-agy`, `maint_prompt_compile`, `github-export`, portable export, external plugins | Private: `toqkor/tqr-maintenance` (`--private`) |

Starter batteries, domain packs, and machine-local runtime planes complete the five-tier model.

| Tier | Path Pattern | Scope (`v2.6.0` Active) | Publication Policy |
| :--- | :--- | :--- | :--- |
| **Tier 2: Batteries** | `$SRC_ROOT/<slug>-packs/batteries/` | 12 `battery-*` modules (all `v2.6.0`), 118 agents, zero binary fonts | Public: `toqkor/tqr-packs` (`--public`, `MIT`) |
| **Tier 1: Public Packs** | `$SRC_ROOT/<slug>-packs/public/` | 10 public domain packs (all `v2.6.0`, incl. `coding` & `science`) | Public: `toqkor/tqr-packs` (`--public`, `MIT`) |
| **Tier 1: Private Packs** | `$SRC_ROOT/<slug>-packs/private/` | 12 quarantined private domain packs (local-only, `allow_public_release: false`) | Local-Only (`0` remotes, `packs.lock`) |
| **Runtime & Plugins** | `~/.local/{bin,share,state}/<slug>/` | 5 shims (`tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance`, `tqr-agy`), `installed-packs/`, sidecar `plugins/`, `skills-lock.json`, `control_plane.sqlite3`, 4 `observability/*.sqlite3`, `vaults/kaizen/` | Machine-local (never committed) |

Sixteen Bernstein-disjoint delivery waves reached `v2.3.0`, followed by `v2.4.0` governance upgrades on `battery-enterprise-hub`, `battery-multi-agent`, and `battery-genesis-sdk`:

* **Waves `0..8` (`v2.0.0` baseline):** Sealed legacy backup, bootstrapped Flat-XDG `gen-0001`, and shipped zero-domain `tqr-core` and bare-stdlib `tqr-genesis`. Built 12 batteries, 10 public packs, and quarantined private packs, activated shims and `<loopback>:8010/os`, landed the CI Drift Gate, and decoupled `vaults/kaizen/`.
* **Waves `9..12` (`v2.1.0`..`v2.2.0`):** Compiled pure-safe Rust dual-kernel (`12` algorithms, upgraded in `v2.3.0` to `#![forbid(unsafe_code)]` + `tqr-core-rs --serve-stdio` with zero `cdylib`/`C-ABI`) and expanded `HarnessPackSpec` with `register_context_codecs`. Shipped `tqr-hook` v2, read-only FTS5 `VaultMountService`, Knowledge Palace v2, `tqr-maintenance`, sidecar plugins, native `agy` plugin bundles, and `Kilo AI` adapters.
* **Waves `13..14` (`v2.3.0` microkernel & portable/hybrid OS):** Removed all hardcoded plugin names and binary fonts from `tqr-core`. Added external `tqr-packs/catalog.toml`, pure-stdlib `tqr.plugins.manager`, `register_workbench_assets`, `register_audit_extensions`, `register_plugin_lifecycle`, and `tqr export portable`.
* **Waves `15..16` (`v2.3.0` observability, evolution & 3-layer testing):** Shipped `tqr.observability` (`logs.sqlite3` FTS5, `audit.sqlite3` QUIPU chain, `monitoring.sqlite3`, 6-state `ServiceSupervisor`, ANSI + 8-format exporter, `register_monitored_services`). Shipped `tqr.evolution` (`evolution.sqlite3`, Shock Governor, Epistasis Matrix, Worker Policing, Tinbergen 4Q, homeostasis, `register_evolution_policies`, `public/science/evolution_models.py`, `plan_coevolution_waves`), `99.16%` core unit coverage, `33/33` integration tests, and `run_ecosystem_matrix_gate.py`.
* **`v2.4.0` Governance Batteries:** Upgraded `battery-enterprise-hub` (Outcome-First Job Catalog, SIPOC playbooks, board governance view), `battery-multi-agent` (Bernstein-disjoint orchestration, Conway handoff auditing, `author != verifier` gates), and `battery-genesis-sdk` (`harness-pack/v1.1` scaffolder and conformance pre-check helper).

---

## 3. White-Label `BrandProfile` and Evolvable `harness-pack/v1.1`

Forking an AI framework breaks community plugins whenever package names or environment prefixes stay hardcoded. TQR decouples brand identity from wire compatibility with two contracts:

1. **Single-Slug `BrandProfile` (`identity.toml`):** One lowercase slug (`^[a-z][a-z0-9-]{1,23}$`) derives `display_name`, CLI binaries (`tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance`), environment prefix (`TQR_*`), and flat XDG directories.
2. **Forward-Compatible Wire Protocol:** `identity.toml` declares `pack_protocol = "harness-pack/v1"` plus `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "<slug>-pack/v1"]`, and `PackRegistry` expands `/v1` aliases automatically to accept `/v1.1` packs. Unmodified `v1` and `v1.1` packs therefore load cleanly across white-label forks (`atlas`, `aegis`) without rewrites.

---

## 4. Hexagonal Microkernel, Dual-Kernel, and 24 `@hookspec` Contracts

`tqr-core` runs a hexagonal zero-plugin-knowledge `pluggy` microkernel (`HOOKSPEC_NAMESPACE = "harness_pack_v1"`). Core owns domain-agnostic protocols (`OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, `Gate-0`), opaque `PackGateway` codec routing, `tqr.plugins.manager`, the 7-step installer, and atomic generations.

Core also exposes `76` CLI commands, `20` MCP tools (`<= 16` chars, incl. `obs_monitor` and `evo_governor`), `13` `tqr://` resources, and `6`-event `protojson` hooks (`<= 8000` chars). It adds standalone read-only FTS5 vaults, Knowledge Palace v2, `tqr compute` / `tqr container`, `tqr.observability`, `tqr.evolution`, and the SQLite OS Workbench on `<loopback>:8010/os` (`76` routes, `14` views).

Packs and external runtime plugins attach across `24` `@hookspec` contracts: the 10 `v1` hooks, 8 `v1.1` hooks, `register_context_codecs`, 3 modular microkernel hooks (`register_workbench_assets`, `register_audit_extensions`, `register_plugin_lifecycle`), `register_monitored_services`, and `register_evolution_policies`. Hot primitives run in pure-safe Rust (`tqr-core-rs --serve-stdio` with crate-wide `#![forbid(unsafe_code)]`, `12` algorithms, `12` RPC opcodes, `0` `cdylib`, `0` `C-ABI`, `0` `unsafe`, `0` FFI). `tqr.kernel.get_kernel()` falls back transparently to pure Python `3.11+` stdlib (`python -S`).

---

## 5. Self-Hosting Factory (`ofs/v1`), Maintenance Engine, and Firewall

Repo-native Open Factory Spec (`ofs/v1`) manifests pair with declarative MEOW workflows inside `~/.local/share/tqr/workflows/`. Any failing deterministic scorer trips an Andon quarantine halt immediately.

At the umbrella boundary, `ci/run_ci_drift_gate.py` ([ci/README.md](../ci/README.md)) verifies four stages read-only: zero `tqr-genesis` genome drift (`5/5`), `100.0%` dual-mode `ConformanceBench v2`, `27/27` clean-room `publish-audit --strict --require-allowlist --require-receipt` passes, and `10/10` private hard blocks via opaque SHA-256 digests. The 4-regime runtime check `ci/run_ecosystem_matrix_gate.py` complements it.

Read these companion guides for full operational details:

* [GitHub Publication Topology](GITHUB_PUBLICATION_TOPOLOGY.md)
* [Architecture Atlas](ARCHITECTURE_ATLAS.md)
* [Observability, Self-Healing, and Evolution Guide](OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md)
* [Ecosystem Maintenance and Evolution Guide](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md)
* [Zero-Egress Static Web and Cross-Runtime Verification Guide](ZERO_EGRESS_STATIC_WEB_AND_CROSS_RUNTIME_VERIFICATION_GUIDE.md)

---

## When NOT to Adopt This Ecosystem Topology

Keep work inside one single repository when one operator maintains private scripts with no open-source target, no multi-team pack ownership, and no rebranding requirement. Multi-repository contracts pay off when public reuse, zero-leakage boundaries, and long-term plugin evolution matter.
