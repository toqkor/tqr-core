# TQR Ecosystem Overview

*Diataxis register: Explanation.*

The TQR ecosystem separates generic AI agent orchestration from domain knowledge and machine-local runtime state through an umbrella workspace of 36 independent Git repositories and four flat single-level XDG directories.

Monolithic agent workspaces fail whenever teams try to publish reusable engineering primitives. Proprietary domain rules, personal directory paths, and credentials accumulate inside the same commit history as core parsers. TQR eliminates that coupling mechanically: `tqr-core` owns the zero-plugin-knowledge microkernel (`67` modules, `0` hardcoded plugin literals), `tqr-genesis` locks clean-room specs, `tqr-maintenance` automates day-2 evolution and external plugin onboarding, and external packs attach dynamically over `harness-pack/v1.1` (`24` `@hookspec` contracts including `register_context_codecs`, `register_workbench_assets`, `register_audit_extensions`, `register_plugin_lifecycle`, `register_monitored_services`, and `register_evolution_policies`).

---

## 1. Why an Umbrella Workspace Outside Git

Dropping thirty-plus repositories directly inside `~/src/` creates flat sibling clutter. Conversely, merging every engine and private domain into one Git monorepo binds public releases to confidential history and widens every security incident.

TQR chooses a plain **Source Umbrella Workspace** (`~/src/<slug>/`, default `~/src/tqr/`):

* **No Parent `.git` Directory:** `~/src/tqr/` holds `WORKSPACE.toml`, `README.md`, `docs/`, `ci/`, and `tests_runtime/` outside Git. Each of the 36 child repositories maintains an independent clean-genesis commit graph.
* **Strict Visibility Separation (`https://github.com/toqkor`):** Under the 3-tier split-visibility topology ([GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md)), `tqr-core/` and `tqr-packs/` (`12` starter batteries + `11` public domain packs + [catalog.toml](../tqr-packs/catalog.toml)) ship as `--public` MIT GitHub repositories, `tqr-genesis/` and `tqr-maintenance/` ship as `--private` GitHub repositories (while still passing clean-room `publish-audit --strict` locally), and `10` quarantined private packs (`tqr-packs/private/`) stay strictly local-only with `0` remotes.
* **Flat Single-Level XDG Runtime:** Configuration, shared runtime assets, transactional state, and caches stay flat at `~/.config/<slug>/`, `~/.local/share/<slug>/`, `~/.local/state/<slug>/`, and `~/.cache/<slug>/`. Named `profiles/*.toml` files (`default`, `home-private`, `work-clean`, `minimal`, `legacy-ai`) isolate operating modes without double-nested folders.

---

## 2. Five Ecosystem Tiers and Completed Waves (`0..16`)

Every component occupies one explicit tier with enforceable publication and storage boundaries.

| Tier | Path Pattern | Scope (`v2.3.0` Active) | Publication Policy |
| :--- | :--- | :--- | :--- |
| **Tier 0: Core Engine** | `$SRC_ROOT/<slug>-core/` | Zero-plugin microkernel (`67` modules), pure-safe Rust (`tqr-core-rs --serve-stdio`, `12` algorithms, `0` `unsafe`), `24` `@hookspec`, `76` CLI, `20` MCP, `76` OS routes, `14` views, observability & bio-cybernetic evolution | GitHub Public: `toqkor/tqr-core` (`--public`, `MIT`, `publish-audit --strict`) |
| **Tier 0: Genesis Kit** | `$SRC_ROOT/<slug>-genesis/` | Bare-stdlib Spec-as-Source kit (`ConformanceBench v2` `100.0%` incl. `A8`, 5 AST lockfiles) | GitHub Private: `toqkor/tqr-genesis` (`--private`, CI drift gate `0` drift) |
| **Tier 0: Maintenance** | `$SRC_ROOT/<slug>-maintenance/` | Intake router, 8-vector drift/heal, SemVer & co-evolution waves, `github-export --owner toqkor`, portable export, external plugins | GitHub Private: `toqkor/tqr-maintenance` (`--private`, `publish-audit --strict`) |

Starter batteries, domain packs, and machine-local runtime planes complete the five-tier model.

| Tier | Path Pattern | Scope (`v2.3.0` Active) | Publication Policy |
| :--- | :--- | :--- | :--- |
| **Tier 2: Batteries** | `$SRC_ROOT/<slug>-packs/batteries/` | 12 generic `battery-*` modules (`catalog.toml`, 118 public agents, 32 skill chains, zero binary fonts) | GitHub Public: `toqkor/tqr-packs` (`--public`, `MIT`, `packs-public-fleet`) |
| **Tier 1: Public Packs** | `$SRC_ROOT/<slug>-packs/public/` | 11 federated public domain packs (`artifacts`..`software_factory`, incl. anonymized `EXP-*`/`EXP-138.md` & `science`) | GitHub Public: `toqkor/tqr-packs` (`--public`, `MIT`, `PUBLISH_ALLOWLIST.toml`) |
| **Tier 1: Private Packs** | `$SRC_ROOT/<slug>-packs/private/` | 10 quarantined private domain packs (`allow_public_release: false`) | Strictly Local-Only (`0` remotes, `packs.lock` quarantine) |
| **Runtime & Plugins** | `~/.local/{bin,share,state}/<slug>/` | 4 shims, `installed-packs/`, sidecar `plugins/`, `skills-lock.json`, `control_plane.sqlite3`, `observability/{logs,audit,monitoring,evolution}.sqlite3`, `vaults/kaizen/` | Machine-local (never committed) |

Sixteen Bernstein-disjoint delivery waves reached `v2.3.0`:
* **Waves `0..8` (`v2.0.0` baseline):** Sealed immutable legacy backup, bootstrapped Flat-XDG `gen-0001`, shipped zero-domain `tqr-core` and bare-stdlib `tqr-genesis`, built 12 batteries, 11 public packs, and quarantined private packs, activated shims and `<loopback>:8010/os`, landed the CI Drift Gate, and decoupled `~/.local/share/tqr/vaults/kaizen/`.
* **Waves `9..12` (`v2.1.0`..`v2.2.0`):** Compiled pure-safe Rust dual-kernel (`12` algorithms, upgraded in `v2.3.0` to crate-wide `#![forbid(unsafe_code)]` + `tqr-core-rs --serve-stdio` RPC), expanded `HarnessPackSpec` through `register_context_codecs` (`PackGateway`), shipped `tqr-hook` v2, read-only FTS5 `VaultMountService`, Knowledge Palace v2, `tqr-maintenance`, universal external sidecar plugins, native `agy` plugin bundles, and `Kilo AI` adapters.
* **Waves `13..14` (`v2.3.0` plugin microkernel & portable/hybrid OS):** Removed all hardcoded plugin names and binary fonts from `tqr-core`, added external `tqr-packs/catalog.toml`, pure-stdlib `tqr.plugins.manager`, priority-layered `register_workbench_assets`, extensible `register_audit_extensions`, `register_plugin_lifecycle`, and `tqr export portable`.
* **Waves `15..16` (`v2.3.0` observability, self-healing, bio-cybernetic evolution & 3-layer testing):** Shipped `tqr.observability` (`logs.sqlite3` FTS5, `audit.sqlite3` QUIPU hash chain, `monitoring.sqlite3`, 6-state `ServiceSupervisor`, ANSI + 8-format exporter, 23rd hookspec `register_monitored_services`), `tqr.evolution` (`evolution.sqlite3`, Fisher/Waddington/Kimura Shock Governor, pairwise Epistasis Matrix, Worker Policing, Tinbergen 4Q, Ashby/May/Taguchi homeostasis, 24th hookspec `register_evolution_policies`, `public/science/evolution_models.py`, `plan_coevolution_waves`), `99.16%` core unit coverage, `33/33` per-pack `test_core_integration.py`, and the 4-regime `ci/run_ecosystem_matrix_gate.py`.

---

## 3. White-Label `BrandProfile` and Evolvable `harness-pack/v1.1`

Forking an AI framework breaks community plugins whenever package names or environment prefixes stay hardcoded. TQR decouples brand identity from wire compatibility with two contracts:

1. **Single-Slug `BrandProfile` (`identity.toml`):** One lowercase slug (`^[a-z][a-z0-9-]{1,23}$`) derives `display_name`, CLI binaries (`tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance`), environment prefix (`TQR_*`), and flat XDG directories.
2. **Forward-Compatible Wire Protocol:** `identity.toml` declares `pack_protocol = "harness-pack/v1"` plus `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "<slug>-pack/v1"]`, and `PackRegistry` expands `/v1` aliases automatically to accept `/v1.1` packs. Unmodified `v1` and `v1.1` packs therefore load cleanly across white-label forks (`atlas`, `aegis`) without rewrites.

---

## 4. Hexagonal Microkernel, Dual-Kernel, and 24 `@hookspec` Contracts

`tqr-core` runs a hexagonal zero-plugin-knowledge `pluggy` microkernel (`HOOKSPEC_NAMESPACE = "harness_pack_v1"`). Core owns domain-agnostic protocols (`OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, `Gate-0`), opaque `PackGateway` codec routing, `tqr.plugins.manager`, the manifest-driven 7-step installer, atomic generations, `76` core CLI commands, `20` core MCP tools (`<= 16` chars, incl. `obs_monitor` & `evo_governor`) plus `13` `tqr://` resources, `6`-event `protojson` hooks (`<= 8000` chars), standalone read-only FTS5 vaults, Knowledge Palace v2, `tqr compute` / `tqr container` routers, `tqr.observability` (`logs`/`audit`/`monitoring` WAL DBs + 6-state `ServiceSupervisor`), `tqr.evolution` (`evolution.sqlite3` + Shock Governor), and the bidirectional SQLite OS Workbench on `<loopback>:8010/os` (`76` core routes, `14` views).

Packs and external runtime plugins attach across `24` `@hookspec` contracts: the 10 `v1` hooks, 8 `v1.1` hooks, `register_context_codecs`, 3 modular microkernel hooks (`register_workbench_assets`, `register_audit_extensions`, `register_plugin_lifecycle`), `register_monitored_services`, and `register_evolution_policies`. Hot primitives run in pure-safe Rust (`tqr-core-rs --serve-stdio` with crate-wide `#![forbid(unsafe_code)]`, `12` algorithms / `12` RPC opcodes, `0` `unsafe`/FFI), while `tqr.kernel.get_kernel()` falls back transparently to pure Python `3.11+` stdlib (`python -S`).

---

## 5. Self-Hosting Factory (`ofs/v1`), Maintenance Engine, and Firewall

Repo-native Open Factory Spec (`ofs/v1`) manifests pair with declarative MEOW workflows inside `~/.local/share/tqr/workflows/`. Any failing deterministic scorer trips an Andon quarantine halt immediately.

At the umbrella boundary, `ci/run_ci_drift_gate.py` ([ci/README.md](../ci/README.md)) verifies four stages read-only: zero `tqr-genesis` genome drift (`5/5`), `100.0%` dual-mode `ConformanceBench v2`, `26/26` clean-room `publish-audit --strict --require-allowlist --require-receipt` passes, and `10/10` private hard blocks via opaque SHA-256 digests, paired with the 4-regime runtime check `ci/run_ecosystem_matrix_gate.py`. Read [GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md), [ARCHITECTURE_ATLAS.md](ARCHITECTURE_ATLAS.md), [OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md](OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md), and [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for complete operational details.

---

## When NOT to Adopt This Ecosystem Topology

Keep work inside one single repository when one operator maintains private scripts with no open-source target, no multi-team pack ownership, and no rebranding requirement. Multi-repository contracts pay off when public reuse, zero-leakage boundaries, and long-term plugin evolution matter.
