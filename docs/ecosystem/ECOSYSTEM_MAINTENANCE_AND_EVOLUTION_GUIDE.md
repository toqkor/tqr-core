---
type: How-To
title: "TQR Ecosystem Maintenance, Plugin Onboarding & Long-Term Evolution Guide"
description: "Operational manual and architectural reference governing single front-door intake, 5-tier x 4-XDG zero-leakage separation, live 8-vector drift healing, SemVer and 3-phase co-evolution waves, portable and flagship exports, zero-coupling external runtime plugins, and native agy 1.6.4+/Kilo AI host integration across TQR v2.3.0."
tags: [tqr, maintenance, plugins, semver, drift, agy, kilo, xdg, evolution]
status: draft
generated: { by: "agent:w12-docs-maint-guide", at: "2026-12-25T13:00:00Z" }
verified: []
stale_after: "2027-06-25"
ccm_layer: umbrella-docs
tqr_version: "2.3.0"
---

# TQR Ecosystem Maintenance, Plugin Onboarding & Long-Term Evolution Guide

*Diataxis register: How-To Operational Manual and Architectural Reference (`v2.3.0`).*

Multi-repository AI ecosystems fail slowly, not all at once. One operator drops a quick script into the core microkernel, another pastes a private identifier into a public README, a host IDE breaks silently because a hook crossed `8000` characters, and a standalone open-source package sits unused because agents cannot discover its CLI flags. After six months of unguarded edits, thirty-six independent repositories decay back into a fragile monolith.

TQR `v2.3.0` stops that decay mechanically. Companion Tier-0 engine `tqr-maintenance` sits beside `tqr-core` and `tqr-genesis` under `~/src/tqr/`, routing every new asset through one validated intake front door, checking eight drift vectors continuously, auditing SemVer contract diffs and planning 3-phase co-evolution waves (`plan_coevolution_waves`) before releases, registering `service:ecosystem-drift` and `service:evolution-homeostasis` probes via `register_monitored_services`, onboarding external Python packages and standalone repositories as zero-coupling sidecar plugins, exporting the 4-repo split-visibility GitHub topology for `https://github.com/toqkor` ([GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md)) and anonymized portable bundles (`tqr export portable`), and projecting synchronized bundles to `agy`, `Kilo AI`, Claude Code, Cursor, Windsurf, and Codex.

---

## Quick Navigation and Operational Map

| Section | Core Tool / Surface | Operational Question Answered |
| :--- | :--- | :--- |
| [1. Single Front-Door Intake](#1-single-front-door-intake-tqr-maintenance-intake) | `tqr-maintenance intake` | Where does a new paper, skill, rule, agent, hook, workflow, tunnel, corpus, or secret belong? |
| [2. 5-Tier x 4-XDG Zero-Leakage Firewall](#2-5-tier-x-4-xdg-separation-and-zero-leakage-firewall) | `publish-audit --strict` | What belongs in public repos versus private repos, FTS5 vaults, runtime state, and `0600` secrets? |
| [3. Live Control Center, 8-Vector Drift & Self-Healing](#3-live-control-center-8-vector-drift-detection-and-self-healing) | `<loopback>:8010/os#tqr-maintenance` | How does TQR detect drift across 36 repos and 6 hosts, heal safely, and roll back failures? |
| [4. SemVer Impact Radar & Co-Evolution Waves](#4-semver-impact-radar-breaking-change-avoidance-and-downstream-compatibility) | `tqr-maintenance semver` | How do we evolve contracts and ship `RC-first` multi-repo co-evolution waves without breaking forks or users? |
| [5. Universal Zero-Coupling External Plugins](#5-universal-zero-coupling-external-package-and-standalone-repo-plugin-lifecycle) | `tqr-maintenance plugins` | How do we wrap any standalone OSS repo or Python package as a live MCP/CLI/skill plugin? |
| [6. Native `agy`, `Kilo AI`, Multi-Host & Installer Evolution](#6-native-agy-cli-cross-machine-kilo-ai-and-installer-evolution) | `tqr adapt`, `wizard.py` | How do we configure `agy` plugins, `Kilo AI` `.kilocodemodes`, fresh machines, and schema migrations? |

**When NOT to Use `tqr-maintenance`:** Skip umbrella maintenance orchestration when editing a throwaway single-file script outside `~/src/tqr/` or prototyping an isolated experiment inside `/tmp/`. Engage `tqr-maintenance` whenever a change touches any of the 36 tracked repositories, Flat-XDG configuration, runtime plugins, or host IDE projections. For the core plugin manager, 4-DB WAL observability suite, and bio-cybernetic shock governor, read [OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md](OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md) and [ARCHITECTURE_ATLAS.md](ARCHITECTURE_ATLAS.md).

---

## 1. Single Front-Door Intake (`tqr-maintenance intake`)

Ad-hoc file placement creates hidden drift: a new skill added manually misses `skills-lock.json`, a new file in a public pack fails `PUBLISH_ALLOWLIST.toml`, and a new hook bypasses the `8000`-character budget. `tqr-maintenance intake` eliminates manual guesswork by classifying every incoming asset into one of 13 canonical artifact types, running a five-layer firewall check before staging, updating allowlists and federated pack blueprints, and re-projecting host adapters transactionally.

### 1.1 Intake Classification and Routing Pipeline

```mermaid
flowchart TD
  In["Operator Input\n(13 Artifact Types)"] --> Classify["intake_router.py\nClassify & Resolve Target Repo + XDG Plane"]
  Classify --> Preflight["5-Layer Pre-Flight Gate\nAllowlist | Secrets | SHA-256 Digests | BoundaryImportGuard | XSS"]
  Preflight -->|"Violation Found"| Reject["HARD STOP (exit 1)\nZero Files Written"]
  Preflight -->|"0 Findings"| DryCheck{"--dry-run\n(Default True)?"}
  DryCheck -->|"Yes"| PlanOut["Emit JSON ExecutionPlan\n(0 Disk Mutations)"]
  DryCheck -->|"No (--apply)"| Stage["Stage Target Files + Update\nPUBLISH_ALLOWLIST.toml, PUBLISH_RECEIPT.json,\npack genesis/, CHANGELOG.md"]
  Stage --> Adapt["Transactional tqr adapt\n(skills-lock.json + Host Bundles + gen-NNNN)"]
  Adapt -->|"Verification Fail"| Rollback["Automatic rollback_generation()\nRestore Pre-Tx Merkle Snapshot"]
  Adapt -->|"PASS"| Done["Committed & Active\n(wal.jsonl + Merkle Receipt)"]
```

### 1.2 Exact 13-Class Artifact Routing Matrix

Every artifact belongs to one exact repository tier and one exact XDG plane. Never mix runtime indexes into Git trees or place secrets inside declarative TOML.

| Intake `--type` | Source Example | Target Repository / Plane | Auto-Updated Metadata |
| :--- | :--- | :--- | :--- |
| `paper` | Research PDF notes or benchmark synthesis | `tqr-packs/public/science/references/` (or domain pack `references/`) | `PUBLISH_ALLOWLIST.toml`, `CHANGELOG.md`, pack `genesis/` |
| `methodology` | Operational rubric or domain protocol | `tqr-packs/{public,private}/<domain>/methodologies/` | `ccm/README.md`, `PUBLISH_ALLOWLIST.toml` (public only) |
| `skill` | Progressive-disclosure `SKILL.md` | `tqr-packs/{batteries,public,private}/<pack>/skills/<slug>/SKILL.md` | `register_host_assets()`, `skills-lock.json`, host projections |
| `rule` | Conditional `trigger: model_decision` rule | `tqr-packs/{batteries,public,private}/<pack>/rules/<slug>.md` | `register_host_assets()`, `agy` `rules/*.md` (`63` total), `.kilocode/rules/` |
| `agent` | YAML-frontmatter subagent persona | `tqr-packs/{batteries,public,private}/<pack>/agents/<name>.md` | `register_agents()`, `/api/v1/os/workforce/summary`, `.kilocodemodes` |
| `hook` | PreToolUse middleware, PostToolUse verifier, Gate-0 rule | `tqr-core/src/tqr/hooks/` (generic) or `<pack>/src/*/hooks.py` (`<= 8000c`) | `register_pretool_middleware()` / `register_posttool_verifiers()`, `hooks.json` |
| `workflow` | Declarative MEOW or QLOOM formula | `<pack>/workflows/<name>.yaml` + `~/.local/share/tqr/workflows/` | `register_workflows()`, `/api/v1/workflows`, `.kilocode/workflows/` |
| `factory-stage` | Open Factory Spec stage or deterministic scorer | `<repo>/factory.yaml` (`apiVersion: ofs/v1`) | `register_factory_lines()`, `tqr ofs-validate` |
| `pack` | New public or private `harness-pack/v1.1` repo | `tqr-packs/{public,private}/<pack>/` (`git init -b main`) | `WORKSPACE.toml` / fleet YAML, `packs.lock`, `<pack>/genesis/` |
| `script` | Curated CLI script & recovery recipe | `tqr-packs/public/commands/` (or domain pack `scripts/`) | `register_command_advisor()`, `PUBLISH_ALLOWLIST.toml` |
| `tunnel` | 8-field `palace.tunnels/2.0` cross-wing edge | Both endpoint packs' `register_palace_wings()` descriptors | Anchor verification (`node_a`/`node_b`), `/api/v1/palace/tunnels` |
| `fts5-corpus` | Prebuilt SQLite FTS5 search database | `~/.local/share/tqr/vaults/` or read-only symlink in `indexes/` (NEVER Git) | `conf.d/20-vaults.toml`, `VaultMountService` (`mode=ro&immutable=1`) |
| `secret-ref` | Credential file reference (`secrets/<name>.env`) | `~/.config/tqr/secrets/<name>.env` (`0600` inside `0700` dir) | `config.toml` `secrets.secrets_refs` (relative path only; `0` raw values) |

### 1.3 Copy-Pasteable Intake CLI and REST Recipes

Always preview an intake plan with `--dry-run` (the default) before passing `--apply`.

```bash
# 1. Preview adding a new research paper synthesis into the public science pack (zero writes)
tqr-maintenance intake \
  --type paper \
  --target science \
  --source ./notes/conformal_risk_2026.md \
  --dry-run --json

# 2. Preview and apply a new progressive-disclosure skill into a starter battery
tqr-maintenance intake \
  --type skill \
  --target battery-coding-tdd \
  --source ./drafts/mutation-testing/SKILL.md \
  --dry-run --json

tqr-maintenance intake \
  --type skill \
  --target battery-coding-tdd \
  --source ./drafts/mutation-testing/SKILL.md \
  --apply --json

# 3. Mount a read-only FTS5 SQLite corpus without copying it into any Git repo
tqr-maintenance intake \
  --type fts5-corpus \
  --target science \
  --source /mnt/d/cold-archives/science_fts.sqlite3 \
  --apply --json

# 4. Register a 0600 secret reference safely (records relative ref only, never secret content)
tqr-maintenance intake \
  --type secret-ref \
  --source secrets/provider_api.env \
  --apply --json

# 5. Trigger dry-run intake preview through the live OS Workbench REST API
curl -sS -X POST "http://<loopback>:8010/api/v1/packs/tqr-maintenance/intake" \
  -H "Content-Type: application/json" \
  -d '{"artifact_type":"rule","target":"battery-gate0-security","source":"./drafts/rule.md","dry_run":true}'
```

**When NOT to Use `tqr-maintenance intake`:** Do not route raw API keys, customer PII, or binary `.sqlite3`/`.whl` archives through `paper`, `skill`, or `pack` types. Route credentials strictly via `--type secret-ref` (`0600`) and search databases strictly via `--type fts5-corpus` (`mode=ro&immutable=1`).

---

## 2. 5-Tier x 4-XDG Separation and Zero-Leakage Firewall

Public open-core repositories stay publishable over years only when architecture enforces hard boundaries between generic code, curated knowledge, read-only indexes, mutable runtime state, and local credentials.

### 2.1 What Goes Where: And What NEVER Crosses Into Public Repos

| Plane / Tier | Canonical Location | Permitted Contents | Strictly Forbidden (Hard-Blocked) |
| :--- | :--- | :--- | :--- |
| **Tier 0 Clean-Room Engines** | `~/src/tqr/{tqr-core,tqr-genesis,tqr-maintenance}/` | Zero-domain microkernel (`tqr-core` GitHub `--public`, MIT), pure-safe Rust `tqr-core-rs`, AST genome lockfiles (`tqr-genesis` GitHub `--private`), maintenance engine (`tqr-maintenance` GitHub `--private`) | Any private pack name, static `harness_pack_*`/`tqr_pack_*` imports, Cyrillic bytes, personal paths, `.env` files, `.sqlite3` binaries |
| **Tier 2 Public Batteries** | `~/src/tqr/tqr-packs/batteries/battery-*/` | Generic SDD, Gate-0, TDD, Triad, MCP, multi-agent (118 public agents, 32 chains), quality, docs, factory, enterprise hub (GitHub `--public` in `toqkor/tqr-packs`, zero binary fonts) | Private domain names, proprietary credentials, hardcoded host paths, un-allowlisted files |
| **Tier 1 Public Domain Packs** | `~/src/tqr/tqr-packs/public/<pack>/` | 11 federated public packs (`artifacts`..`software_factory`, incl. anonymized `EXP-*`/`EXP-138.md`), skills, rules, `pack.toml`, `factory.yaml`, `genesis/` (GitHub `--public` in `toqkor/tqr-packs`) | Private pack references, raw `.db`/`.sqlite3` files, secrets, unverified raw HTML script tags |
| **Tier 1 Quarantined Private Packs** | `~/src/tqr/tqr-packs/private/<pack>/` | 10 local private packs with `private_quarantined = true`, `allow_public_release = false`, `0` Git remotes (strictly local-only) | Pushing to any public remote, adding `PUBLISH_ALLOWLIST.toml`, setting `allow_public_release = true`, importing from `tqr-core` |
| **XDG Config (`0700`)** | `~/.config/tqr/` | `identity.toml`, `config.toml`, `config.schema.json`, `packs.lock`, `conf.d/*.toml`, `profiles/*.toml` | Raw credential literals in TOML, double-nested `tqr/tqr/` directories, WSL2 `/mnt/<drive>` hot paths |
| **XDG Secrets (`0700`/`0600`)** | `~/.config/tqr/secrets/*.env` | Machine-local API tokens and auth keys (`chmod 0600`) referenced solely via relative `secrets/<name>.env` | Committing to Git, copying into `generations/`, echoing in CLI/MCP/HTTP logs |
| **XDG Shared Data & Plugins** | `~/.local/share/tqr/` | Sidecar `plugins/<id>/`, projected `skills/`, `skills-lock.json`, `rules/`, `workflows/`, `host-adapters/`, `indexes/`, `vaults/kaizen/` | Mutating legacy `~/.ai` files, hand-editing `skills-lock.json` |
| **XDG Read-Only FTS5 Vaults** | `~/.local/share/tqr/vaults/` or cold `/mnt/<drive>` | External SQLite FTS5 corpora opened exclusively with SQLite URI `mode=ro&immutable=1` | Creating `-wal`/`-shm` sidecars in read-only sources, committing binaries into Git |
| **XDG Mutable State (`0700`)** | `~/.local/state/tqr/` | `current -> generations/gen-NNNN`, `control_plane.sqlite3` (WAL), `wal.jsonl`, `install-receipt.json`, `locks/bernstein_locks.json`, `backups/` | Placing on WSL2 `/mnt/<drive>` 9P mounts, deleting `wal.jsonl` or `install-receipt.json` manually |
| **XDG Rebuildable Cache** | `~/.cache/tqr/` | Compiled `native/tqr-core-rs` worker binary, package wheels, disposable build caches | Storing irreplaceable state, secrets, or canonical ADRs |

### 2.2 Mechanical Enforcement Layers

Five independent barriers enforce the table above before any commit or release artifact leaves your machine:

1. **`BoundaryImportGuard` (`tqr.lifecycle.publish_audit` Layer 4 + `intake_router.py`):** Walks every `.py` file with `ast.parse()` and rejects static imports matching `harness_pack_*`, `tqr_pack_*`, `tqr_battery_*`, `tqr_domain_*`, `tqr_private_*`, `tqr_genesis`, or `tqr_pack_sdk`, plus matching dependency specs in `pyproject.toml`. External capabilities must load dynamically through `PackRegistry` and `harness-pack/v1.1`.
2. **Opaque `PROHIBITED_TOKEN_DIGESTS` and `PROHIBITED_PATH_DIGESTS` (Layer 3):** Stores strictly 64-character lowercase SHA-256 hashes (41 token digests and 7 path prefix digests, mirrored identically in `tqr-genesis/scripts/sanitizer.py`) so public firewall code carries zero plaintext private names. The scanner splits whole words, sub-tokens, CamelCase parts, and 1-to-3-segment POSIX path windows while also blocking any Cyrillic rune (`U+0400..U+04FF`).
3. **Dynamic Private-Fleet Scanning:** Walks ancestor directories to load local `tqr-packs/packs-private-fleet.factory.yaml`, hashes every quarantined repo name dynamically (with hyphen and underscore variants), and adds those digests to Layer 3 automatically. Adding a new private pack therefore updates the firewall across all 26 public repositories with zero core code changes.
4. **`PUBLISH_ALLOWLIST.toml` Gate (Layer 1):** Public repositories ship an explicit positive allowlist of tracked paths and globs. Any untracked scratch file, stray `.env`, or accidental binary triggers `ALLOW-003` immediately under `--require-allowlist`.
5. **`PUBLISH_RECEIPT.json` Gate (Layer 5):** Records the verified Rostra/Eloquence documentation audit (`passed: true`, `eloquence_score >= 80.0`, `zero_cyrillic: true`, `zero_secrets: true`) and blocks raw HTML script tags (`DOC-001`) across every Markdown file.

```bash
# Audit one public repository with all 5 firewall layers strict
tqr publish-audit --strict --require-allowlist --require-receipt ~/src/tqr/tqr-core --json

# Verify all 36 repositories in one read-only pass (26 public PASS, 10 private hard-blocked)
python3 ~/src/tqr/ci/run_ci_drift_gate.py --json
```

**When NOT to Relax Firewall Flags:** Never omit `--strict`, `--require-allowlist`, or `--require-receipt` on a public repository to push a quick fix. Fix the flagged line, replace private tokens with neutral synthetic identifiers (`atlas`, `acme-diagnostics`), or relocate the file to a private pack or `0600` secret file.

---

## 3. Live Control Center, 8-Vector Drift Detection, and Self-Healing

Long-lived modular workspaces accumulate silent skew between AST contracts, lockfile hashes, projected host configs, and knowledge-graph anchors. `tqr-maintenance` turns drift detection and repair into a deterministic, reversible transaction.

### 3.1 The Eight Monitored Drift Vectors

| Vector | Detector Target | Failure Condition Detected | Transactional Heal Action |
| :---: | :--- | :--- | :--- |
| **1. Genome AST** | `tqr-core` vs `tqr-genesis/genome/*.json` | Added, renamed, or dropped core classes, CLI commands, MCP tools, routes, or `@hookspec` signatures | Flags AST drift; recompiles genome lockfiles when `--allow-genome-refresh` is authorized |
| **2. `packs.lock` SHA-256** | All 36 repos + `~/.local/share/tqr/plugins/*` + `plugins/index.json` | `pack.toml` content hash differs from `manifest_sha256`, missing/orphaned lock entries, or `plugins/index.json` parity drift | Recomputes verified `manifest_sha256` entries and `plugins/index.json` while preserving `active\|suspended\|ignored` states |
| **3. `skills-lock.json`** | `~/.local/share/tqr/skills/*/SKILL.md` | Missing or tampered projected skill file (`verify_skills_lock(data_dir)` mismatch) | Re-projects clean skills from source packs and sidecar plugins and reseals SHA-256 hashes |
| **4. Egress & Allowlist** | 26 public + 10 private repos | Un-allowlisted public file, missing `PUBLISH_RECEIPT.json`, or weakened private quarantine lock | Reports exact `findings[]`; blocks healing over security leaks until scrubbed by operator |
| **5. Host Adapters** | `agy-plugin/<slug>/`, `.kilocode/`, Claude, Cursor, Windsurf, Codex | Stale `hooks.json` (`> 8000c` or misplaced outside `agy` plugin root), stale `mcp_config.json`, or missing `.kilocodemodes` | Re-runs non-destructive span-merge `adapt_workspace()` across all enabled hosts |
| **6. Vaults & Palace** | `VaultMountService` + 109 `palace.tunnels/2.0` edges | Broken read-only FTS5 symlink, accidental write bit, or missing `node_a`/`node_b` anchor on disk | Re-materializes `mode=ro&immutable=1` read-only vault links and reports broken tunnel anchors |
| **7. Standalone Vault Independence** | `~/.local/share/tqr/indexes/` | Any symlink pointing back into preserved legacy `~/.ai` | Flags legacy symlink coupling so standalone `ext4` vaults stay 100% independent |
| **8. Public Zero Quarantined Egress** | All 26 public repos + umbrella docs | Opaque SHA-256 quarantined codec or cold-archive token leak | Blocks release/heal until quarantined token is scrubbed from public surface |

### 3.2 Transactional Self-Healing and Automatic Rollback Flow

```mermaid
sequenceDiagram
  participant Op as Operator / Workbench UI
  participant Maint as tqr-maintenance
  participant Tx as TransactionEngine
  participant Verify as Post-Heal Verifier

  Op->>Maint: tqr-maintenance drift --json
  Maint-->>Op: 8-vector drift report (clean or drifted vectors)
  Op->>Maint: tqr-maintenance heal --dry-run --json
  Maint-->>Op: Preview ExecutionPlan (0 disk mutations)
  Op->>Maint: tqr-maintenance heal --apply --json
  Maint->>Tx: Stage tmp-gen-NNNN + write wal.jsonl + os.replace(current)
  Tx-->>Maint: Committed gen-(N+1) + Merkle root
  Maint->>Verify: Run post-heal verification (doctor + skills-lock + drift)
  alt Post-Heal Verification PASS
    Verify-->>Maint: ok=true, remaining_drift=0
    Maint-->>Op: Heal succeeded (new generation active)
  else Post-Heal Verification FAIL
    Verify-->>Maint: ok=false (check failure details)
    Maint->>Tx: Auto-invoke rollback_generation(previous_gen)
    Tx-->>Maint: Merkle-verified previous gen restored atomically
    Maint-->>Op: Heal aborted & rolled back cleanly (exit 1)
  end
```

### 3.3 Live `<loopback>:8010/os#tqr-maintenance` Control Center and API

Start the modular OS server (`tqr serve --port 8010`) and open `<loopback>:8010/os#tqr-maintenance`. The Workbench mounts `tqr-maintenance` dynamically via `register_workbench_views()` alongside the core fallback summary at `/api/v1/os/maintenance/summary` and live dynamic workforce pods at `/api/v1/os/workforce/summary`.

| Surface / Endpoint | Method | Role |
| :--- | :---: | :--- |
| `<loopback>:8010/os#tqr-maintenance` | `GET` | Live Maintenance Control Center (8-vector drift gauge, intake dry-run form, SemVer radar, plugin state toggles) |
| `/api/v1/os/maintenance/summary` | `GET` | Core Tier-0 fallback summary reporting repo count (`36`), active plugins, and drift readiness |
| `/api/v1/packs/tqr-maintenance/status` | `GET` | Ecosystem inventory (`36` repos), active generation, `skills-lock.json` status, and kernel backend |
| `/api/v1/packs/tqr-maintenance/drift` | `GET` | Executes all 8 drift detectors read-only and returns per-vector pass/fail findings |
| `/api/v1/packs/tqr-maintenance/heal` | `POST` | Runs `heal_ecosystem(dry_run=...)` with automatic `rollback_generation()` on post-heal failure |
| `/api/v1/packs/tqr-maintenance/intake` | `POST` | Runs single front-door intake classifier and 5-layer pre-flight (`dry_run: true` default) |
| `/api/v1/packs/tqr-maintenance/semver` | `POST` | Runs AST/hookspec/CLI/MCP/REST SemVer impact diff between two refs or snapshots |
| `/api/v1/packs/tqr-maintenance/releases` | `GET` | Returns Kahn-toposorted `RC-first` multi-repo release wave plan |
| `/api/v1/packs/tqr-maintenance/plugins` | `GET` | Lists discovered, attached, suspended, and ignored external runtime plugins |
| `/api/v1/packs/tqr-maintenance/plugins/state` | `POST` | Transitions a plugin between `active`, `suspended`, and `ignored` and re-adapts hosts |
| `/api/v1/packs/tqr-maintenance/agy/{status,audit,cutover,rollback}` | `GET` / `POST` | Inspects, audits, executes, or rolls back lossless `agy 1.6.4+` plugin and `systemd --user` cutover |

### 3.4 Copy-Pasteable Drift and Self-Healing Recipes

```bash
# 1. Inspect all 8 drift vectors read-only
tqr-maintenance status --json
tqr-maintenance drift --json

# 2. Preview transactional self-healing with zero disk writes
tqr-maintenance heal --dry-run --json

# 3. Apply healing transactionally (auto-rolls back via rollback_generation() if post-heal checks fail)
tqr-maintenance heal --apply --json

# 4. Query the live Maintenance Control Center API over loopback
curl -sS "http://<loopback>:8010/api/v1/packs/tqr-maintenance/drift"
curl -sS -X POST "http://<loopback>:8010/api/v1/packs/tqr-maintenance/heal" \
  -H "Content-Type: application/json" \
  -d '{"dry_run": true}'
```

**When NOT to Auto-Heal Blindly:** Never run `heal --apply` to overwrite an intentional breaking API refactor or to silence a Layer-2/Layer-3 security leak. Inspect `drift --json` first, resolve security findings manually, and run `tqr-maintenance semver` before refreshing `tqr-genesis/genome/*.json`.

---

## 4. SemVer Impact Radar, Breaking-Change Avoidance, and Downstream Compatibility

With 36 repositories, independent white-label forks (`atlas`, `aegis`), and external runtime plugins sharing `harness-pack/v1` and `harness-pack/v1.1`, an unannounced parameter rename in `tqr-core` breaks every downstream consumer at once. `tqr-maintenance semver` diffs public contracts mechanically before code merges.

### 4.1 Automated Contract Diff Classification (`tqr-maintenance semver`)

`release_and_semver.py` inspects six contract surfaces: public Python AST signatures, `HarnessPackSpec` `@hookspec` definitions (all 24 hooks), `tqr` CLI subcommands and flags, `tqr-mcp` tool/resource schemas, `CORE_API_ROUTES` FastAPI paths and payloads, and `pack.toml` `core_api_range` (`>=2.0.0,<3.0.0`).

| Impact Class | SemVer Bump | Contract Changes Detected | Downstream Compatibility Rule |
| :--- | :---: | :--- | :--- |
| **`NONE`** | None (`0.0.0`) | Docs, tests, comments, or internal private helpers with identical public contracts | Zero downstream action required |
| **`PATCH`** | `x.y.Z+1` | Bug fixes, pure-safe Rust `tqr-core-rs` speedups, tighter internal error messages, new default-preserving checks | 100% drop-in compatible with all existing packs and forks |
| **`MINOR_ADDITIVE`** | `x.Y+1.0` | New optional `@hookspec` hooks (`v1` -> `v1.1`), new CLI subcommands, new `tqr://` MCP resources, new optional kwargs with defaults, new REST routes | Backward-compatible; `core_api_range = ">=2.0.0,<3.0.0"` stays valid |
| **`MAJOR_BREAKING`** | `X+1.0.0` | Removed/renamed public class, required parameter added to existing `@hookspec`, dropped CLI flag, incompatible `pack.toml` key, or ABI version bump | Blocked by default; rewrite using Section 4.2 avoidance recipes unless a planned major release (`3.0.0`) is approved |

### 4.2 Four Concrete Breaking-Change Avoidance Recipes

Apply these patterns whenever `tqr-maintenance semver` reports `MAJOR_BREAKING` on a feature branch:

#### Recipe A: Optional Defaulted Keyword Parameters Instead of Required Positional Changes

```python
# AVOID (MAJOR_BREAKING: breaks callers passing only config and registry)
def create_mcp_server(config: TqrConfig, registry: PackRegistry, profile: str) -> McpServer:
    ...

# PREFER (MINOR_ADDITIVE: preserves all existing callers verbatim)
def create_mcp_server(
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
    *,
    profile: str = "full",
    shortlist: bool = False,
) -> McpServer:
    ...
```

#### Recipe B: Protocol Aliases and Automatic `/v1` -> `/v1.1` Expansion

Keep `pack_protocol = "harness-pack/v1"` as the baseline wire identifier while declaring `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "<slug>-pack/v1"]` in `identity.toml` and [WORKSPACE.toml](../WORKSPACE.toml). Because `PackRegistry` expands every `/v1` entry automatically to accept `/v1.1`, both older `v1` packs and newer 24-hookspec `v1.1` packs mount side-by-side across TQR and any white-label fork (`atlas`, `aegis`).

#### Recipe C: Two-Minor-Release Deprecation Windows

Never delete a CLI flag, MCP tool argument, or TOML key in one release. Keep the legacy alias operational for at least two minor releases (`2.1.0` and `2.3.0`), emit a structured deprecation warning or advisory via `tqr-hook` / `tqr doctor`, and document the replacement in `CHANGELOG.md` under `### Deprecated` before scheduling removal in `3.0.0`.

#### Recipe D: Config Schema Shims (`migrate_config_schema()`) and `core_api_range`

Whenever `config.toml` gains a new optional section (such as `plugins` or `kilo` adapter settings), handle absent keys through `tqr.installer.wizard.migrate_config_schema(raw)` so older `v2.0.0` workstations upgrade in memory with zero manual edits. Keep every pack's `core_api_range = ">=2.0.0,<3.0.0"` aligned with SemVer so minor upgrades never fail version negotiation.

### 4.3 `RC-First` Multi-Repo Release Wave Orchestration

`tqr-maintenance release-plan` computes a Kahn-toposorted release DAG across all 36 repositories so upstream contracts always seal before downstream packs depend on them:

1. **Wave 1 (Kernel):** `tqr-core` (`v2.3.0rc1` -> `v2.3.0`, GitHub `--public` at `toqkor/tqr-core`): unit tests, pure-safe Rust `cargo test` (`#![forbid(unsafe_code)]`), `publish-audit --strict`.
2. **Wave 2 (Spec Lock):** `tqr-genesis` (`v2.3.0rc1` -> `v2.3.0`, GitHub `--private` at `toqkor/tqr-genesis`): `compile_genome.py --check` (`0` drift), dual-mode `ConformanceBench v2` (`100.0%`).
3. **Wave 3 (Maintenance):** `tqr-maintenance` (`v2.3.0rc1` -> `v2.3.0`, GitHub `--private` at `toqkor/tqr-maintenance`): 8-vector drift check, E2E external plugin suite, `publish-audit --strict`.
4. **Wave 4 (Batteries):** 12 `tqr-packs/batteries/battery-*` repos in Bernstein-disjoint parallel batches (exported in `toqkor/tqr-packs` `--public`).
5. **Wave 5 (Public Packs):** 11 `tqr-packs/public/*` repos verified against `packs-public-fleet.factory.yaml` (exported in `toqkor/tqr-packs` `--public`).
6. **Wave 6 (Local Private Packs):** 10 `tqr-packs/private/*` repos updated locally in `packs.lock` (`0` remote pushes, `allow_public_release: false`).

Every public tag or remote publish pauses in `WAITING_HUMAN` (`ONE_WAY_DOOR` under `battery-enterprise-hub` governance) after the release candidate clears `ci/run_ci_drift_gate.py --json` and `tqr-maintenance github-export --owner toqkor --apply --verify --json`. See [GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md).

```bash
# 1. Inspect SemVer contract impact between v2.0.0 baseline and current tree
tqr-maintenance semver --target ~/src/tqr/tqr-core --json

# 2. Emit Kahn-toposorted RC-first release wave plan for the 36-repo ecosystem
tqr-maintenance release-plan --version 2.3.0 --rc 1 --json
```

**When NOT to Ship a Major Bump:** Do not jump to `v3.0.0` for a feature that fits behind an optional keyword argument, a new `@hookspec` method, or a new REST path. Reserve `MAJOR_BREAKING` releases strictly for coordinated protocol transitions where shims can no longer preserve safety invariants.

---

## 5. Universal Zero-Coupling External Package and Standalone Repo Plugin Lifecycle

Teams maintain dozens of standalone utilities and domain libraries outside `~/src/tqr/`, for example `quipu`, `rostra`, `qloom`, `qualitas`, `git-cortex`, `flakegate`, `semver-gate`, `thymus-waf`, `hook-guard`, `skill-scanner`, `memento-ci`, `code-graph`, `dora-xbrl`, `openvex-gate`, `peppol-guard`, `ukrainian-stopwords`, or internal CLI tools. Rewriting those repositories to depend on `tqr-core` would couple independent open-source packages to one harness.

`tqr-maintenance plugins` solves this with **zero upstream modifications**. It introspects any installed Python package (`importlib.metadata`), wheel/pip target, or local Git repository read-only, screens it through Gate-0 security checks, and synthesizes a self-contained sidecar `harness-pack/v1.1` adapter inside `~/.local/share/<slug>/plugins/<plugin_id>/`.

### 5.1 Sidecar Synthesis and Runtime State Machine

```mermaid
flowchart LR
  Ext["Standalone Package or Local Repo\n(ZERO Modifications Upstream)"] --> Introspect["Read-Only Introspection\nimportlib.metadata + [project.scripts]\n+ safe --help (shell=False, timeout=10)\n+ AST signatures + README"]
  Introspect --> Gate0["Gate-0 Pre-Attach Screen\nSecrets | Prompt Injection | Shell Injection"]
  Gate0 -->|"Blocked"| Deny["Refuse Attachment (exit 1)"]
  Gate0 -->|"Clean"| Sidecar["Synthesize Sidecar Plugin\n~/.local/share/tqr/plugins/{plugin_id}/\npack.toml + src/tqr_ext_{id}/plugin.py + skills/{plugin_id}/SKILL.md"]
  Sidecar --> Active["state = active\n(Loaded in PackRegistry, MCP, CLI, CommandAdvisor, SKILL.md)"]
  Active -->|"suspend"| Suspended["state = suspended\n(0 load errors, sidecar kept)"]
  Suspended -->|"resume"| Active
  Active -->|"ignore"| Ignored["state = ignored\n(muted from auto-discovery)"]
  Ignored -->|"unignore"| Active
  Active -->|"upgrade"| Sidecar
  Active -->|"remove"| Removed["Removed from packs.lock & plugins/\n+ Transactional tqr adapt"]
```

### 5.2 What Gets Synthesized Inside `~/.local/share/<slug>/plugins/<plugin_id>/`

When you attach a package (such as `quipu`, `rostra`, `qualitas`, `flakegate`, or `/path/to/local-repo`), `plugin_onboarder.py` generates three clean artifacts without touching a single file in the target package:

```text
~/.local/share/tqr/plugins/<plugin_id>/
├── pack.toml                              # protocol = "harness-pack/v1.1", tier = "public", max_hook_chars = 8000
├── src/
│   └── tqr_ext_<safe_id>/
│       ├── __init__.py
│       └── plugin.py                      # @hookimpl: register_mcp_tools(), register_cli_commands(),
│                                          #            register_command_advisor(), register_host_assets()
└── skills/
    └── <plugin_id>/
        └── SKILL.md                       # Progressive-disclosure manual teaching agents WHEN & HOW to invoke it
```

* **`register_mcp_tools()`:** Exposes typed JSON-RPC 2.0 tools wrapping the package's public Python callables or safe `list[str]` CLI invocations (`stdin=subprocess.DEVNULL`, `shell=False`, explicit `timeout`).
* **`register_cli_commands()`:** Exposes `tqr <plugin_id> ...` subcommand forwarding cleanly without colliding with any of the 76 core CLI commands.
* **`register_command_advisor()`:** Publishes intent triggers mapped to exact curated CLI recipes so `tqr-hook` v2 and `tqr advise` recommend the package automatically when relevant tasks appear.
* **`skills/<plugin_id>/SKILL.md`:** Projects straight into `agy` (`skills/`), `Kilo AI` (`.kilocode/skills/`), and `skills-lock.json` so every coding agent immediately understands the tool's purpose, inputs, and safety constraints at runtime.

### 5.3 Complete Plugin Lifecycle Commands (`9` Operations)

| Subcommand | Effect on `packs.lock` & Disk | Immediate Runtime Result |
| :--- | :--- | :--- |
| `plugins discover` | Read-only scan of installed dists and local repo paths | Lists onboardable packages (`quipu`, `rostra`, `qualitas`, etc.) and current attachment state |
| `plugins attach <target>` | Screens via Gate-0, writes sidecar in `plugins/<id>/`, sets `state = "active"`, runs `tqr adapt` | MCP tools, CLI commands, `CommandAdvisor`, and `SKILL.md` become live immediately |
| `plugins inspect [id]` | Read-only inspection of manifest, SHA-256, exposed tools, and state | Shows exact MCP tool names, CLI scripts, `SKILL.md` path, and `active\|suspended\|ignored` state |
| `plugins suspend <id>` | Sets `state = "suspended"` in `packs.lock`, runs `tqr adapt` (keeps sidecar files) | `PackRegistry` skips loading cleanly (`0` load errors); agents stop seeing its tools |
| `plugins resume <id>` | Sets `state = "active"` in `packs.lock`, runs `tqr adapt` | Restores MCP tools, CLI commands, and projected `SKILL.md` immediately |
| `plugins ignore <id>` | Sets `state = "ignored"` in `packs.lock`, runs `tqr adapt` | Permanently mutes package from both `PackRegistry` and future `discover` recommendations |
| `plugins unignore <id>` | Resets `state = "active"` in `packs.lock`, runs `tqr adapt` | Re-enables discovery and restores active runtime projection |
| `plugins upgrade <id>` | Re-introspects upgraded upstream version, refreshes sidecar + `manifest_sha256`, runs `tqr adapt` | Picks up new CLI flags, new Python APIs, and updated `SKILL.md` recipes cleanly |
| `plugins remove <id>` | Deletes sidecar `plugins/<id>/`, removes `packs.lock` entry, runs `tqr adapt` | Clean uninstall with zero leftover files in upstream package or host adapters |

### 5.4 Copy-Pasteable External Plugin End-to-End Recipes

```bash
# 1. Discover installed OSS companion packages (quipu, rostra, qloom, qualitas, git-cortex, etc.)
tqr-maintenance plugins discover --json

# 2. Preview attaching an installed Python package (zero modifications to upstream quipu)
tqr-maintenance plugins attach quipu --dry-run --json
tqr-maintenance plugins attach quipu --apply --json

# 3. Attach a standalone local Git repository (e.g., semver-gate, flakegate, thymus-waf, or code-graph)
tqr-maintenance plugins attach ~/src/projects/semver-gate --dry-run --json
tqr-maintenance plugins attach ~/src/projects/semver-gate --apply --json

# 4. Inspect projected MCP tools, CLI commands, CommandAdvisor entries, and SKILL.md
tqr-maintenance plugins inspect quipu --json
tqr-mcp --list-tools | grep quipu

# 5. Pause temporarily during debugging, mute permanently, then restore
tqr-maintenance plugins suspend quipu --apply --json
tqr-maintenance plugins ignore quipu --apply --json
tqr-maintenance plugins unignore quipu --apply --json
tqr-maintenance plugins resume quipu --apply --json

# 6. Refresh sidecar after `pip install -U quipu`, or uninstall cleanly
tqr-maintenance plugins upgrade quipu --apply --json
tqr-maintenance plugins remove quipu --apply --json

# 7. Toggle state via live Workbench REST API
curl -sS -X POST "http://<loopback>:8010/api/v1/packs/tqr-maintenance/plugins/state" \
  -H "Content-Type: application/json" \
  -d '{"plugin_id":"quipu","state":"suspended","dry_run":false}'
```

**When NOT to Use Sidecar External Plugins:** Author a full Tier-1 `harness-pack/v1.1` repository instead of a sidecar plugin when a domain needs dedicated Knowledge Palace v2 wings, custom FastAPI Workbench tabs, multi-agent personas (`agents/*.md`), and repo-native `factory.yaml` CI pipelines. Use sidecar plugins for standalone tools and third-party libraries that must stay decoupled from TQR.

---

## 6. Native `agy` CLI, Cross-Machine `Kilo AI`, and Installer Evolution

Running multiple AI coding hosts across Linux desktops, WSL2 laptops, and macOS workstations fails when each tool maintains hand-edited dotfiles. `tqr adapt` compiles every active pack, battery, and external runtime plugin once from Flat-XDG state and projects host-native bundles non-destructively.

### 6.1 Cross-Host Projection Architecture

```mermaid
flowchart TD
  State["Flat-XDG Source of Truth\n~/.config/tqr/ + packs.lock + Active Packs + Sidecar Plugins"] --> Adapt["tqr adapt\n(Non-Destructive Span-Merge & max 8000c Hook Cap)"]
  Adapt --> Agy["Native agy 1.6.4+ Plugin Bundle\n.gemini/config/plugins/tqr/\nplugin.json v2.3.0 + assets/logo.svg + ROOT hooks.json\nmcp_config.json + 156 agents + 63 rules + <20k-tok skills"]
  Adapt --> Kilo["Full Kilo AI Bundle\n.kilocode/{mcp.json,hooks.json,rules/,skills/,workflows/}\n+ .kilocodemodes (customModes from 156 personas)"]
  Adapt --> Siblings["Sibling IDE Adapters\nClaude Code | Cursor | Windsurf | Codex\n(MCP + max 8000c hooks + skills/rules)"]
  Adapt --> Lock["~/.local/share/tqr/skills-lock.json\n(SHA-256 Verified by harness_doctor)"]
```

### 6.2 Native `agy 1.6.4+` CLI Plugin Bundle and Cutover Specification

Per official Antigravity customization rules, `HOST_ADAPTER_SPEC["antigravity"]` targets `.gemini/config/` exclusively (never the Protected Boundary `.gemini/antigravity-cli/{settings.json,hooks.json,mcp_config.json}`). `tqr adapt` stages the zero-warning native `agy` plugin bundle at `~/.local/share/<slug>/host-adapters/agy-plugin/<slug>/` when `apply_live_hosts=False` (safe preview default), and `tqr-maintenance agy cutover` links it atomically at `<host_root>/.gemini/config/plugins/<slug>/` after verifying `agy plugin validate --strict` passes with `0` errors and `0` warnings.

```text
<host_root>/.gemini/config/plugins/<slug>/
├── plugin.json                            # {"name": "<slug>", "version": "2.3.0", "description": "...", "license": "MIT", "logo": "assets/logo.svg"}
├── assets/
│   └── logo.svg                           # Deterministic < 2 KB SVG badge
├── hooks.json                             # DIRECTLY AT PLUGIN ROOT (<= 8000 chars, 6 agy 1.6.4 protojson events); NEVER hooks/hooks.json!
├── mcp_config.json                        # Registers <slug>-mcp (stdio) with <ENV_PREFIX>_CONFIG_DIR
├── agents/
│   └── <agent_id>.md                      # All 156 custom subagents (non-reserved names, <= 24,000 B, no interactive tools)
├── rules/
│   ├── 00-<slug>-core-router.md           # 1 compact L0 trigger: always_on (< 2,400 bytes)
│   └── <pack-rule>.md                     # 62 conditional pack rules (trigger: model_decision, <= 24,000 B each)
└── skills/
    └── <skill-name>/
        └── SKILL.md                       # 54+ slug-matched progressive-disclosure skills verified by skills-lock.json
```

**Critical `agy` Layout and CWD Hygiene Invariants:** Place `hooks.json` directly at `<plugin_dir>/hooks.json` beside `plugin.json` (never nested under `hooks/hooks.json`), emit strict camelCase `protojson` responses within `<= 8,000` characters across all 6 `agy 1.6.4` lifecycle events (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`), and launch interactive `agy` sessions from `~/src/tqr` or your active project root rather than inside preserved `~/.ai` so legacy `GEMINI.md` does not auto-load as a CWD rule.

To register the plugin or execute a full reversible cutover (including `gemini-env` `tqr_umbrella.pth` wiring and `systemd --user` `tqr-server.service` on `<bind_host>:8010/os`) without clobbering third-party plugins or standalone real skill directories:

```bash
# 1. Stage native agy plugin bundle safely without touching ~/.gemini (default)
tqr adapt --host antigravity --dry-run --json
tqr adapt --host antigravity --json

# 2. Validate strict plugin schema (0 errors, 0 warnings) and audit live readiness
agy plugin validate --strict ~/.local/share/tqr/host-adapters/agy-plugin/tqr
tqr-maintenance agy audit --strict --json

# 3. Preview and execute reversible cutover + 1-command rollback if ever needed
tqr-maintenance agy cutover --dry-run --json
tqr-maintenance agy cutover --apply --legacy-prefix <prefix> --legacy-service <legacy-unit>.service --json
tqr-maintenance agy rollback --dry-run --json
```

Read [INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md](INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md) for the full 7-step cutover walkthrough, `tqr update` workflow, and troubleshooting matrix.

To keep tool-list tokens lean on smaller context windows, configure `mcp_config.json` with `--profile triad` (or `--profile minimal`) and `--shortlist` while keeping all 13 `tqr://` MCP resources readable on demand (`tqr://identity`, `tqr://config`, `tqr://packs`, `tqr://batteries`, `tqr://generations`, `tqr://palace/wings`, `tqr://palace/tunnels`, `tqr://vaults`, `tqr://agents`, `tqr://skill-chains`, `tqr://hooks`, `tqr://factory/lines`, `tqr://maintenance/status`).

### 6.3 Full `Kilo AI` Cross-Machine Setup (Linux, WSL2, macOS)

The upgraded `kilo` adapter projects a complete, portable `.kilocode/` directory plus `.kilocodemodes` so any fresh Linux, WSL2, or macOS workstation receives identical MCP tools, `<= 8000`-char hooks, rules, skills, workflows, and custom agent modes:

```text
<workspace_or_host_root>/
├── .kilocodemodes                         # {"customModes": [...]} synthesized from registered AgentPersonaSpec personas
└── .kilocode/
    ├── mcp.json                           # Span-merged tqr-mcp server entry (preserves other MCP servers)
    ├── hooks.json                         # 15-event tqr-hook v2 wiring (<= 8000 chars)
    ├── rules/
    │   └── *.md                           # Active conditional rules from enabled packs
    ├── skills/
    │   └── <skill-name>/SKILL.md          # Active skills from packs + attached external plugins
    └── workflows/
        └── *                              # Projected MEOW/QLOOM operational workflows
```

#### Fresh-Machine Cross-Platform Bootstrap Checklist

```bash
# 1. On Linux, WSL2 (strictly ext4 $HOME, never /mnt/c), or macOS (lowercase APFS slug):
git clone <your-core-remote> ~/src/tqr/tqr-core
cd ~/src/tqr

# 2. Preview headless installation targeting both agy and Kilo AI
python3 tqr-core/install.py \
  --non-interactive \
  --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor \
  --no-modify-path \
  --dry-run --json

# 3. Commit generation gen-0001 and project Kilo AI + agy bundles
python3 tqr-core/install.py \
  --non-interactive \
  --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor \
  --no-modify-path --yes

# 4. Recreate machine-local 0600 secrets (never copied via Git) and verify health
mkdir -m 0700 -p ~/.config/tqr/secrets
install -m 0600 /dev/null ~/.config/tqr/secrets/credentials.env
tqr doctor --json
tqr adapt --host kilo --dry-run --json
```

### 6.4 Six-Host Adapter Matrix

| Host Adapter | Primary Config Files | Custom Agent Modes | Hook Cap | Merge Safety |
| :--- | :--- | :--- | :-: | :--- |
| **`antigravity` (`agy 1.6.4+`)** | `plugins/<slug>/{plugin.json,assets/logo.svg,hooks.json,mcp_config.json,agents/,rules/,skills/}` + `plugins.json`, `skills.json` | `156` native `agents/*.md` + `tqr://agents` | `<= 8000c` | `.gemini/config/` only; `merge_agy_entries_json()` preserves `inherits`/`entries` |
| **`kilo` (`Kilo AI`)** | `.kilocode/{mcp.json,hooks.json,rules/,skills/,workflows/}` + `.kilocodemodes` | `customModes` from `AgentPersonaSpec` | `<= 8000c` | Non-destructive span-merge on `mcp.json` |
| **`claude-code`** | `.claude/settings.json`, `.mcp.json`, `CLAUDE.md` | Projected `agents/*.md` | `<= 8000c` | Preserves existing hooks & unrelated MCP servers |
| **`cursor`** | `.cursor/mcp.json`, `.cursor/rules/*.mdc` | Workspace rules + MCP | `<= 8000c` | Span-merged JSON |
| **`windsurf`** | `.windsurf/mcp_config.json`, `.windsurf/rules/` | Workspace rules + MCP | `<= 8000c` | Span-merged JSON |
| **`codex`** | `.codex/config.toml`, `AGENTS.md` | Consolidated router + MCP | `<= 8000c` | Non-destructive table merge |

### 6.5 Manifest-Driven Installer (`wizard.py`) and Forward Schema Evolution

Hardcoded installer lists fall behind the moment an ecosystem adds a 36th repository or a new starter battery. TQR `v2.3.0` upgrades `tqr.installer.wizard` along three axes:

1. **Dynamic Fleet Discovery:** `wizard.py` reads [WORKSPACE.toml](../WORKSPACE.toml), `tqr-packs/packs-public-fleet.factory.yaml`, and local `tqr-packs/packs-private-fleet.factory.yaml` at runtime instead of hardcoding repository counts. Adding a new Tier-0 engine or pack to those manifests makes it visible to `install.py` and `tqr configure` immediately.
2. **Forward-Compatible `migrate_config_schema(raw)`:** Upgrades older `v2.0.0` `config.toml` documents cleanly in memory (adding missing defaults such as `harness-pack/v1.1` acceptance, `plugins_dir`, or updated host adapter keys) before Draft 2020-12 validation, so existing machines never break across minor releases.
3. **Four-Shim Projection (`~/.local/bin/`):** Emits four `0755` POSIX shims (`<slug>`, `<slug>-mcp`, `<slug>-hook`, and `<slug>-maintenance`), each pinned to the active virtual environment and `<SLUG>_CONFIG_DIR` while honoring `--no-modify-path` (`<SLUG>_NO_MODIFY_PATH=1`).

**When NOT to Mutate Live Host Folders Directly:** Never run `adapt_workspace(apply_live_hosts=True)` in CI or automated tests, and never hand-edit generated `hooks.json` inside `.gemini/config/plugins/tqr/` or `.kilocode/`. Update the source pack or run `tqr-maintenance intake` / `tqr-maintenance plugins`, then let `tqr adapt --dry-run` preview the exact diff before applying.

---

## Related Guides

* [WORKSPACE.toml](../WORKSPACE.toml): Active 36-repo umbrella descriptor and `[github]` `4-repo-split-visibility` config (`v2.3.0`)
* [GITHUB_PUBLICATION_TOPOLOGY.md](GITHUB_PUBLICATION_TOPOLOGY.md): 3-tier `https://github.com/toqkor` visibility map (`tqr-core` & `tqr-packs` public MIT; `tqr-genesis` & `tqr-maintenance` private; `10` local-only packs)
* [MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md](MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md): `home-private`/`work-clean` profiles, opaque `PackGateway`, `tqr compute`, `tqr container`, and OSS plugins
* [INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md](INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md): Flagship fresh-install, `tqr update`, and lossless `agy 1.6.4+` + `systemd --user` migration playbook
* [CONFIGURATION_AND_PROFILES.md](CONFIGURATION_AND_PROFILES.md): Flat-XDG TOML schemas, `packs.lock` states, `skills-lock.json`, and `0600` secrets
* [TROUBLESHOOTING_AND_DEBUGGING.md](TROUBLESHOOTING_AND_DEBUGGING.md): Symptom-first diagnostics for `tqr doctor`, `tqr-maintenance heal`, and rollback recovery
* [tqr-core Pack SDK Reference](../tqr-core/docs/PACK_SDK_REFERENCE.md): Complete `harness-pack/v1.1` 24-`@hookspec` contract
* [tqr-genesis CLI & Benchmark Reference](../tqr-genesis/docs/CLI_AND_BENCHMARK_REFERENCE.md): Bare-stdlib genome drift gate and Tri-Mode `ConformanceBench v2`
