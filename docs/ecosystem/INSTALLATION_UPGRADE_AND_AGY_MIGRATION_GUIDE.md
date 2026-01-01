---
type: How-To
title: "TQR Installation, Day-2 Upgrade & Antigravity (agy 1.6.4+) Migration Guide"
description: "Flagship operational manual covering fresh-machine and white-label installation across Linux, WSL2, and macOS, transactional Day-2 upgrades and external plugin lifecycle, and lossless migration to the zero-warning native Antigravity CLI (agy 1.6.4+) plugin and systemd user OS daemon for TQR v2.3.0."
tags: [tqr, installation, upgrade, agy, migration, systemd, xdg, genesis, plugins]
status: draft
generated: { by: "agent:m1-docs-install-agy", at: "2026-12-25T20:50:00Z" }
verified: []
stale_after: "2027-06-25"
ccm_layer: umbrella-docs
tqr_version: "2.3.0"
---

# TQR Installation, Day-2 Upgrade & Antigravity (`agy 1.6.4+`) Migration Guide

*Diataxis register: Flagship How-To Playbook and Migration Reference (`v2.3.0`).*

AI coding harnesses rarely fail during an initial demo. They fail on Day 60, when a schema key shifts silently, two hundred loose skill symlinks crowd out subagents, an always-on rule file burns through the context budget, or a shell hook rewrites a sandboxed command to an unmounted host virtualenv and crashes with exit `127`. Manual dotfile edits turn those failures into hours of guesswork.

TQR `v2.3.0` replaces ad-hoc workstation setup with deterministic, reversible transactions. One flat XDG configuration hub drives fresh installs (`tqr install --profile`), clean-room blank-machine synthesis (`tqr-genesis`), schema-safe upgrades (`tqr update --profile`), eight-vector self-healing (`tqr-maintenance`), and lossless cutover to a zero-warning native Antigravity CLI (`agy 1.6.4+`) plugin (`< 20,000` active customization index tokens) paired with a bidirectional `systemd --user` OS daemon on `<bind_host>:8010/os`. Every mutating command previews its exact plan with `--dry-run` before touching disk, keeps legacy `~/.ai` workspaces strictly read-only, and rolls back in one command if verification fails.

---

## Quick Navigation and Path Selector

| Scenario | Start Here | Primary Entrypoint |
| :--- | :--- | :--- |
| Setting up a fresh project or clean machine (`Linux`, `WSL2`, `macOS`) | [Part I: Fresh Project and Blank-Machine Installation](#part-i-fresh-project-and-blank-machine-installation) | `tqr install` / `tqr-genesis` |
| Upgrading an active `tqr` workstation, packs, or external runtime plugins | [Part II: Day-2 Updating and Upgrading an Existing TQR Ecosystem](#part-ii-day-2-updating-and-upgrading-an-existing-tqr-ecosystem) | `tqr update` / `tqr-maintenance` |
| Moving from legacy multi-plugin symlinks to native `agy 1.6.4+` and `:8010` | [Part III: Lossless Antigravity CLI and OS Daemon Migration](#part-iii-lossless-antigravity-cli-and-os-daemon-migration) | `tqr-maintenance agy cutover` |

| Section | Operational Focus |
| :--- | :--- |
| [1.1 Platform Prerequisites and Preflight Guards](#11-platform-prerequisites-and-preflight-guards) | POSIX `ext4`, WSL2 `/mnt/<drive>` block, macOS APFS lowercase slugs |
| [1.2 The 7-Step Interactive Wizard](#12-the-7-step-interactive-wizard) | Manifest-driven `tqr install` walkthrough from Step 1 to atomic `gen-0001` |
| [1.3 Reproducible Headless Installation](#13-reproducible-headless-installation) | `--non-interactive --preset`, declarative `.toml` presets, `--no-modify-path` |
| [1.4 Creating a Custom White-Label Fork](#14-creating-a-custom-white-label-fork) | `--mode independent-fork --slug <slug>` with `harness-pack/v1.1` parity |
| [1.5 Choosing Starter Batteries and Host Adapters](#15-choosing-starter-batteries-and-host-adapters) | All 12 public-safe batteries and all 6 IDE host adapters |
| [1.6 Blank-Machine Clean-Room Bootstrap With `tqr-genesis`](#16-blank-machine-clean-room-bootstrap-with-tqr-genesis) | Bare Python `3.11+` stdlib (`python3 -S`) Waves `0..7` reconstruction |
| [2.1 Transactional Updates With `tqr update`](#21-transactional-updates-with-tqr-update) | `--dry-run` -> `--apply --with-live-hosts`, Merkle commit, auto-rollback |
| [2.2 Forward Schema Migration](#22-forward-schema-migration) | `migrate_config_schema()` for seamless `v2.0.0`/`v2.1.0` -> `v2.3.0` upgrades |
| [2.3 Continuous Governance With `tqr-maintenance`](#23-continuous-governance-with-tqr-maintenance) | `status`, 8-vector `drift`, `heal`, `semver`, and RC-first `release-plan` |
| [2.4 External Runtime Plugin Lifecycle](#24-external-runtime-plugin-lifecycle) | Zero-coupling `discover`, `attach`, `suspend`, `resume`, `upgrade`, `remove` |
| [2.5 Instant Atomic Rollback](#25-instant-atomic-rollback) | `tqr rollback`, `tqr os rollback --to gen-NNNN`, immutable `install-receipt.json` |
| [3.1 Why Legacy Symlink Setups Break in Antigravity CLI](#31-why-legacy-symlink-setups-break-in-antigravity-cli) | Empirical defect classes fixed by unified native plugin projection |
| [3.2 Zero-Warning Native `agy` Plugin Architecture](#32-zero-warning-native-agy-plugin-architecture) | `plugin.json` `2.3.0`, `assets/logo.svg`, `156` agents, `63` rules, `54+` skills, MCP |
| [3.3 Strict 6-Stage `protojson` Hook Contract](#33-strict-6-stage-protojson-hook-contract) | Root `hooks.json` (`<= 8,000` chars), camelCase payloads, zero sandbox crashes |
| [3.4 Shared Python Package Wiring With `gemini-env`](#34-shared-python-package-wiring-with-gemini-env) | Editable `tqr_umbrella.pth` with zero `*.egg-info` pollution in Git repos |
| [3.5 Migrating the OS Daemon to `systemd --user`](#35-migrating-the-os-daemon-to-systemd-user-service) | `tqr-server.service` on `<bind_host>:8010/os`, preserving legacy `<bind_host>:8001` |
| [3.6 CWD Directory-Rule Hygiene](#36-cwd-directory-rule-hygiene) | Launching `agy` in `~/src/tqr` or project roots to block stale CWD `GEMINI.md` |
| [3.7 Reversible Cutover Commands and Rollback](#37-reversible-cutover-commands-and-rollback) | `tqr-maintenance agy {status,audit,cutover,rollback}` and `0700` backup bundles |
| [3.8 Post-Migration Verification and Troubleshooting](#38-post-migration-verification-and-troubleshooting) | `/mcp`, `agy plugin validate --strict`, `systemctl --user`, 1-command rollback |

---

## Part I: Fresh Project and Blank-Machine Installation

Clean installation separates source repositories (`~/src/<slug>/`), declarative configuration (`~/.config/<slug>/`), projected runtime assets (`~/.local/share/<slug>/`), atomic generations (`~/.local/state/<slug>/`), and rebuildable caches (`~/.cache/<slug>/`) with zero double-nested folders.

```mermaid
flowchart LR
  Host["Fresh Workstation\n(Linux / WSL2 / macOS)"] --> Choice{"Core Checkout\nAvailable?"}
  Choice -->|"Yes: Existing Repo"| Wizard["tqr install\n(7-Step Interactive or Headless Preset)"]
  Choice -->|"No: Empty Machine"| Genesis["tqr-genesis\n(Bare python3 -S Waves 0..7)"]
  Wizard --> Preflight["OS Preflight Guards\n(ext4 / APFS / Flat XDG)"]
  Genesis --> Preflight
  Preflight -->|"Blocked"| Stop["HARD STOP (exit 1)\nZero Disk Writes"]
  Preflight -->|"Pass"| Dry["Dry-Run Preview\n(ExecutionPlan JSON)"]
  Dry --> Commit["Atomic gen-0001 Commit\n4 Shims + Host Bundles + wal.jsonl"]
```

### 1.1 Platform Prerequisites and Preflight Guards

Verify two mandatory tools before running any bootstrapper. Rust `cargo` remains optional: when absent, `tqr.kernel` runs a bit-identical pure-Python `3.11+` stdlib kernel automatically.

```bash
python3 --version   # Requires Python >= 3.11
git --version       # Manages all 36 clean-genesis repositories
cargo --version     # Optional: builds tqr-core-rs pure-safe binary (crate-wide #![forbid(unsafe_code)] + --serve-stdio)
```

`tqr.installer.preflight.preflight_check()` blocks unsafe filesystem layouts before creating a single directory:

| Platform | Required Hot-State Filesystem | Secrets Storage Backend | Service and Guard Behavior |
| :--- | :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | Native POSIX (`ext4`, `btrfs`, `xfs`) | `env_file_0600` (`0700` dir / `0600` files) or `libsecret` | On-demand CLI/MCP; `systemd --user` supported for `tqr-server.service` |
| **WSL2** (Linux VM on Windows) | Native Linux `ext4` `$HOME` only; `/mnt/<drive>` blocked for hot state | `env_file_0600` strictly on `ext4` | Auto-detects `systemd`; clean foreground fallback; `/mnt/<drive>` allowed only for cold read-only `vaults_dir` |
| **macOS** (`x86_64`, `aarch64`) | Flat XDG under `$HOME` with lowercase APFS-safe slugs | `macos_keychain` or `env_file_0600` over headless SSH | Zero `/etc` writes; rejects case-insensitive sibling collisions; optional `launchd` |

Why the WSL2 guard is non-negotiable: SQLite WAL mode (`control_plane.sqlite3`), `fcntl.flock` Bernstein write locks, and POSIX `0600` secret permissions break under Windows 9P DrvFS mounts. Keep `~/src/tqr`, `~/.config/tqr`, and `~/.local/{share,state}/tqr` inside Linux `$HOME` and point only `vaults_dir` to cold archives under `/mnt/<drive>`.

### 1.2 The 7-Step Interactive Wizard

Starting in `v2.1.1`, `tqr install` is a first-class core CLI subcommand delegating directly to `tqr.installer.wizard` (and runnable before shim installation via `python3 tqr-core/install.py`). Dynamic fleet discovery reads `WORKSPACE.toml` and `packs-*-fleet.factory.yaml` at runtime instead of relying on hardcoded counts.

```bash
# Before shims exist on a fresh checkout:
cd ~/src/tqr
python3 tqr-core/install.py --no-modify-path

# Once shims or editable package are active:
tqr install --no-modify-path
```

Each of the seven interactive steps mirrors one exact declarative section:

1. **Step 1 — Platform and Toolchain Detection (`detect_platform()`):** Detects Linux, WSL2, or macOS, CPU architecture, Python version (`>= 3.11`), kernel availability (`rust` `tqr-core-rs` stdio worker or pure-Python fallback), and default secrets backend.
2. **Step 2 — White-Label Brand Identity and Evolution Mode:** Captures lowercase `slug` (`^[a-z][a-z0-9-]{1,23}$`), `display_name`, and mode (`standard`, `independent-fork`, or `migrate-legacy`). Always keeps `pack_protocol = "harness-pack/v1"` and expands `accepted_protocols` to include `harness-pack/v1.1` and `<slug>-pack/v1`.
3. **Step 3 — Source Umbrella and Flat Single-Level XDG Mapping (7 Path Groups):** Confirms `umbrella_src_dir`, `config_dir`, `data_dir`, `state_dir`, `cache_dir`, `workflows_dir`, and cold `vaults_dir`. Preflight rejects any double-nested `/<slug>/<slug>` path.
4. **Step 4 — Generic Starter Batteries Selector:** Chooses a preset (`minimal`, `recommended`, `full-generic`, or `custom`) strictly from the 12 public-safe batteries. Private packs never enter starter battery presets.
5. **Step 5 — Optional External or Private Pack Attachment:** Accepts local pack paths or private Git URLs written strictly into machine-local `~/.config/<slug>/config.toml` and `packs.lock`, keeping public repositories 100% private-free.
6. **Step 6 — Host AI Agent Adapters and Shell `PATH` Policy:** Selects active hosts (`antigravity`, `kilo`, `claude-code`, `cursor`, `windsurf`, `codex`) and whether to append a managed `PATH` block. Passing `--no-modify-path` or exporting `<SLUG>_NO_MODIFY_PATH=1` guarantees zero edits to `~/.bashrc`, `~/.zshrc`, or `fish` configs.
7. **Step 7 — Granular Plan Preview and Atomic Commit:** Renders every planned directory, config file, four `0755` executable shims (`~/.local/bin/{tqr,tqr-mcp,tqr-hook,tqr-maintenance}`), and staged host bundles under `~/.local/share/<slug>/host-adapters/`. After confirmation, `TransactionEngine` commits `gen-0001`, hash-chained `wal.jsonl`, a binary SHA-256 Merkle manifest, and an immutable `install-receipt.json`.

### 1.3 Reproducible Headless Installation

Automate workstation provisioning and CI smoke setups with 1:1 parity to the interactive wizard using `--non-interactive`. Always inspect `--dry-run --json` first so `actions_executed` stays `0` until you approve the plan.

```bash
# 1. Dry-run preview with strict zero filesystem writes
tqr install \
  --non-interactive \
  --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor \
  --no-modify-path \
  --dry-run --json

# 2. Headless transactional commit (stages host adapters safely under ~/.local/share/tqr/host-adapters/)
tqr install \
  --non-interactive \
  --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor \
  --no-modify-path --yes

# 3. Verify health, Draft 2020-12 schema, skills-lock.json, shims, and 8-vector drift
tqr doctor --json
tqr config validate --json
tqr-maintenance drift --json
```

For team-standardized installs, supply a declarative `--preset-file` TOML manifest:

```toml
[framework]
slug = "tqr"
display_name = "TQR"
mode = "standard"

[batteries]
preset = "recommended"

[host_adapters]
enabled = ["antigravity", "kilo", "claude-code", "cursor"]
modify_shell_path = false
max_hook_chars = 8000

[server]
port = 8010
```

```bash
tqr install --non-interactive --preset-file ./team-preset.toml --no-modify-path --dry-run --json
tqr install --non-interactive --preset-file ./team-preset.toml --no-modify-path --yes
```

### 1.4 Creating a Custom White-Label Fork

Teams building an internal branded harness rebrand directories, four binaries, and environment prefixes without breaking compatibility with public `harness-pack/v1` or `harness-pack/v1.1` packs.

```bash
# Preview an independent white-label fork named "atlas" (zero disk writes)
tqr install \
  --non-interactive \
  --mode independent-fork \
  --slug atlas \
  --display-name "Atlas" \
  --preset minimal \
  --hosts antigravity,kilo \
  --no-modify-path \
  --dry-run --json
```

| Derived Surface | Default (`slug = "tqr"`) | White-Label Fork (`slug = "atlas"`) |
| :--- | :--- | :--- |
| Source umbrella | `~/src/tqr/` | `~/src/atlas/` |
| Flat XDG roots | `~/.config/tqr/`, `~/.local/{share,state}/tqr/` | `~/.config/atlas/`, `~/.local/{share,state}/atlas/` |
| Executable shims (`0755`) | `tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance` | `atlas`, `atlas-mcp`, `atlas-hook`, `atlas-maintenance` |
| Environment prefix | `TQR_CONFIG_DIR`, `TQR_PROFILE`, `TQR_NO_MODIFY_PATH` | `ATLAS_CONFIG_DIR`, `ATLAS_PROFILE`, `ATLAS_NO_MODIFY_PATH` |
| Wire protocol acceptance | `["harness-pack/v1", "harness-pack/v1.1", "tqr-pack/v1"]` | `["harness-pack/v1", "harness-pack/v1.1", "atlas-pack/v1"]` |

Existing installations can also rebrand atomically at any time via `tqr rebrand --to atlas --display-name "Atlas" --dry-run --json`.

### 1.5 Choosing Starter Batteries and Host Adapters

Start with `recommended` for daily engineering or `minimal` for CI runners; add batteries later with `tqr battery enable <id> --dry-run`.

| Starter Battery (`PUBLIC_SAFE_BATTERIES`) | `minimal` | `recommended` | `full-generic` | Capability Scope |
| :--- | :---: | :---: | :---: | :--- |
| `battery-sdd` | Yes | Yes | Yes | Spec-Driven Development templates, EARS criteria, 5-layer rationale |
| `battery-gate0-security` | Yes | Yes | Yes | Gate-0 invariants, `<= 8,000`-char hook guard, secret hygiene |
| `battery-coding-tdd` | — | Yes | Yes | Plan-gated Classic TDD, AST checks, defensive Python/Rust craft |
| `battery-triad-protocols` | — | Yes | Yes | QUIPU 2.1 receipts, QLOOM 2.0 weaves, ContextCodec gateway |
| `battery-mcp-server` | — | Yes | Yes | JSON-RPC 2.0 stdio and Streamable HTTP MCP server wiring |
| `battery-multi-agent` | — | — | Yes | Bernstein-disjoint subagent orchestration and `author != verifier` gates |
| `battery-quality-science` | — | — | Yes | Empirical verification, SPC/FMEA/ISO quality primitives, eval rubrics |
| `battery-os-dashboard` | — | — | Yes | White-labeled OS FastAPI control plane and Workbench UI shell |
| `battery-genesis-sdk` | — | — | Yes | Clean-room `ConformanceBench v2` and `HarnessPack` scaffolding |
| `battery-doc-publishing` | — | — | Yes | Dialectical ADR adjudication, prose audit, Diataxis checks |
| `battery-factory-flows` | — | — | Yes | Domain-agnostic Open Factory Spec (`ofs/v1`) and MEOW runner |
| `battery-enterprise-hub` | — | — | Yes | Optional enterprise-hub view with council reviews and inbox |

Six host adapters project synchronized rules, skills, MCP servers, and `<= 8,000`-char hooks from one Flat-XDG source:

| Host Adapter | Projected Artifacts | Merge Safety |
| :--- | :--- | :--- |
| **`antigravity`** (`agy 1.6.4+`) | Native plugin bundle (`plugin.json`, `assets/logo.svg`, `156` `agents/*.md`, `63` `rules/*.md`, `54+` `skills/*/SKILL.md`, root 6-stage `hooks.json`, `mcp_config.json`) | Targets `.gemini/config/` only (never `.gemini/antigravity-cli/`); `merge_agy_entries_json()` preserves existing plugins |
| **`kilo`** (`Kilo AI`) | `.kilocode/{mcp.json,hooks.json,rules/,skills/,workflows/}` + `.kilocodemodes` (`customModes` synthesized from all `156` personas) | Non-destructive span-merge on `mcp.json`; preserves user modes |
| **`claude-code`** | `.claude/settings.json`, `.mcp.json`, `CLAUDE.md`, projected `agents/*.md` | Preserves unrelated hooks and MCP servers |
| **`cursor`** | `.cursor/mcp.json`, `.cursor/rules/*.mdc` | Span-merged JSON |
| **`windsurf`** | `.windsurf/mcp_config.json`, `.windsurf/rules/` | Span-merged JSON |
| **`codex`** | `.codex/config.toml`, `AGENTS.md` | Non-destructive TOML table merge |

### 1.6 Blank-Machine Clean-Room Bootstrap With `tqr-genesis`

When starting on a completely empty machine with zero third-party Python packages installed, `tqr-genesis` reconstructs the entire core microkernel using bare Python `3.11+` stdlib (`python3 -S`, zero `pip install` needed):

```bash
# 1. Preview Wave 0 clean-room seed for a fresh workspace (zero disk writes)
cd ~/src/tqr/tqr-genesis
python3 -S scripts/bootstrap_driver.py \
  --init --target /tmp/atlas-cleanroom \
  --slug atlas --display-name "Atlas" \
  --preset recommended --dry-run --json

# 2. Commit Wave 0 Seed (Umbrella layout, Flat XDG, identity.toml, gen-0001 WAL/Merkle)
python3 -S scripts/bootstrap_driver.py \
  --init --target /tmp/atlas-cleanroom \
  --slug atlas --display-name "Atlas" \
  --preset recommended --json

# 3. Emit bounded <= 30,000-character synthesis prompts across Waves 1..7
python3 -S scripts/bootstrap_driver.py \
  --emit-prompt --wave 1 --slice 1 \
  --slug atlas --target /tmp/atlas-cleanroom

# 4. Track wave status and seal with dual-mode ConformanceBench v2 (>= 99% PASS)
python3 -S scripts/bootstrap_driver.py --status --target /tmp/atlas-cleanroom --json
python3 -S scripts/compile_genome.py --source ../tqr-core --check --json
python3 -S scripts/verify_conformance.py --target ../tqr-core --strict --suite all --json
python3 scripts/verify_conformance.py --target ../tqr-core --strict --suite all --json
```

**When NOT to Run the Full 7-Step Installer:** Skip `tqr install` inside ephemeral unit tests or temporary single-file scripts that only import `tqr` in memory. Construct `BrandProfile.for_slug("atlas")` and `load_config(tmp_dir)` inside `tempfile.TemporaryDirectory()` instead.

---

## Part II: Day-2 Updating and Upgrading an Existing TQR Ecosystem

Upgrading a live 36-repository harness manually invites silent hash skew between `config.toml`, `packs.lock`, `skills-lock.json`, shims, and host bundles. TQR `v2.3.0` turns Day-2 upgrades into a single atomic pipeline with built-in rollback.

```mermaid
sequenceDiagram
  participant Op as Operator
  participant Upd as tqr update
  participant Tx as TransactionEngine
  participant Verify as Post-Update Verifier

  Op->>Upd: tqr update --dry-run --json
  Upd-->>Op: Preview schema diff, packs.lock refresh, adapters (0 writes)
  Op->>Upd: tqr update --apply --with-live-hosts --json
  Upd->>Upd: migrate_config_schema() + discover packs/plugins
  Upd->>Tx: Stage tmp-gen-(N+1) + refresh packs.lock + wal.jsonl
  Tx-->>Upd: Atomic os.replace(current -> gen-(N+1)) + tx-receipt.json
  Upd->>Upd: Transactional adapt_workspace() + refresh 4 shims
  Upd->>Verify: Run doctor + skills-lock + agy plugin validate --strict
  alt All Checks PASS
    Verify-->>Op: ok=true, generation=gen-(N+1), rolled_back=false
  else Any Check FAILS
    Verify->>Tx: Auto-invoke rollback_generation(previous_gen)
    Tx-->>Op: ok=false, rolled_back=true (previous gen restored)
  end
```

### 2.1 Transactional Updates With `tqr update`

`tqr update` (`tqr.installer.updater`) defaults to `--dry-run`, making preview safe by construction. Run `--check` in CI or cron jobs to detect pending schema, lockfile, or adapter updates without mutating disk.

```bash
# 1. Check whether schema, packs.lock, shims, or host bundles need an update (exit 0 when current)
tqr update --check --json

# 2. Preview exact update plan with zero filesystem writes (default mode)
tqr update --dry-run --json

# 3. Apply transactional update to staged host bundles under ~/.local/share/tqr/host-adapters/
tqr update --apply --json

# 4. Apply transactional update AND synchronize live host adapters + run agy plugin validate --strict
tqr update --apply --with-live-hosts --json
```

Inside one `tqr update --apply` transaction, the engine executes seven ordered steps:

1. **Schema Migration:** Runs `migrate_config_schema()` on loaded `identity.toml` and `config.toml` before Draft 2020-12 validation.
2. **Pack and Plugin Discovery:** Scans all batteries, public packs, local private packs, `tqr-maintenance`, and sidecar external plugins under `~/.local/share/<slug>/plugins/`, refreshing `manifest_sha256` entries in `packs.lock` while strictly preserving every pack's `state` (`active`, `suspended`, or `ignored`).
3. **Atomic Generation Commit:** Stages `generations/tmp-gen-NNNN/`, appends a hash-chained `wal.jsonl` record, writes a per-generation `tx-receipt.json` (leaving original `install-receipt.json` strictly immutable), and flips `current` via POSIX `os.replace()`.
4. **Adapter and Skill Re-Projection:** Runs `adapt_workspace()` to regenerate enabled host bundles (native `agy 1.6.4+` plugin, `Kilo AI`, Claude Code, Cursor, Windsurf, Codex) and reseal `~/.local/share/<slug>/skills-lock.json` SHA-256 digests.
5. **Four-Shim Refresh:** Updates `~/.local/bin/{tqr,tqr-mcp,tqr-hook,tqr-maintenance}` (`0755`) against the active Python environment without touching shell rc profiles when `modify_shell_path = false`.
6. **Post-Update Validation:** Runs `tqr doctor`, `verify_skills_lock()`, and (when `--with-live-hosts` is active) `agy plugin validate --strict`.
7. **Automatic Safety Net:** Calls `rollback_generation()` immediately if any post-update check fails, restoring the prior Merkle-verified generation atomically.

### 2.2 Forward Schema Migration

Workstations initialized on `v2.0.0` or `v2.1.0` upgrade cleanly without manual TOML editing because `tqr.installer.wizard.migrate_config_schema(raw)` normalizes legacy structures in memory before validation:

* Migrates legacy `[os_server]` tables to canonical `[server]` when `[server]` is absent.
* Guarantees `framework.accepted_protocols` retains `"harness-pack/v1"`, `"harness-pack/v1.1"`, and `"<slug>-pack/v1"`.
* Re-asserts `profile.preserve_legacy_ai = true` and `profile.legacy_ai_read_only_guard = true`.
* Backfills dependent Flat-XDG path keys (`plugins_dir`, `skills_dir`, `rules_dir`, `workflows_dir`, `indexes_dir`, `vaults_dir`, `core_dir`, `genesis_dir`, `packs_dir`) from `data_dir` and `umbrella_src_dir`.
* Clamps `host_adapters.max_hook_chars` strictly to `[256, 8000]`.

Verify your active configuration against the Draft 2020-12 schema after any pull or edit:

```bash
tqr config validate --json
tqr config show --json
```

### 2.3 Continuous Governance With `tqr-maintenance`

Companion Tier-0 engine `tqr-maintenance` monitors ecosystem invariants across all 36 repositories and exposes both CLI commands and live controls at `<bind_host>:8010/os#tqr-maintenance`.

| Command | Mode | Purpose |
| :--- | :---: | :--- |
| `tqr-maintenance status --json` | Read-Only | Reports 36-repo inventory, active generation, `skills-lock.json`, kernel backend, and plugin counts |
| `tqr-maintenance drift --json` | Read-Only | Runs all 8 drift vectors (`genome_ast_drift`, `packs_lock_sha256`, `skills_lock_sha256`, `allowlist_egress_drift`, `host_adapter_drift`, `vaults_and_palace_drift`, `standalone_vault_independence`, `public_zero_quarantined_egress`) |
| `tqr-maintenance heal --json` | Dry-Run Default | Previews transactional repair actions; pass `--apply` to commit with automatic `rollback_generation()` on failure |
| `tqr-maintenance semver --json` | Read-Only | Diffs AST, 24 `@hookspec` contracts, 76 CLI commands, 20 core MCP tools/13 resources, and 76 FastAPI routes (`NONE \| PATCH \| MINOR_ADDITIVE \| MAJOR_BREAKING`) + `plan_coevolution_waves()` |
| `tqr-maintenance release-plan --rc-first --json` | Read-Only | Emits Kahn-toposorted 6-wave RC-first release plan (Core -> Genesis -> Maintenance -> Batteries -> Public Packs -> Local Private Packs) |

```bash
# Weekly or pre-release ecosystem health sweep
tqr-maintenance status --json
tqr-maintenance drift --json
tqr-maintenance heal --json                     # Dry-run preview (zero writes)
tqr-maintenance heal --apply --json             # Commit repair with auto-rollback guard
tqr-maintenance semver --target ~/src/tqr/tqr-core --json
tqr-maintenance release-plan --rc-first --json
```

### 2.4 External Runtime Plugin Lifecycle

Connect any standalone installed Python package (`quipu`, `rostra`, `qloom`, `qualitas`, `git-cortex`) or local Git repository as a live `harness-pack/v1.1` runtime plugin without modifying a single upstream file. `tqr-maintenance plugins` screens every candidate through Gate-0 secret, prompt-injection, and shell-injection checks before generating a self-contained sidecar under `~/.local/share/<slug>/plugins/<plugin_id>/`.

```bash
# 1. Discover installed Python distributions and local repositories
tqr-maintenance plugins discover --dir ~/src/projects --json

# 2. Preview and attach an installed package or local Git repo (zero upstream edits)
tqr-maintenance plugins attach quipu --dry-run --json
tqr-maintenance plugins attach quipu --json
tqr-maintenance plugins attach ~/src/projects/semver-gate --dry-run --json

# 3. Inspect generated MCP tools, CLI subcommands, CommandAdvisor entries, and SKILL.md
tqr-maintenance plugins inspect quipu --json

# 4. Pause temporarily, mute permanently, or restore cleanly in packs.lock
tqr-maintenance plugins suspend quipu --json
tqr-maintenance plugins resume quipu --json
tqr-maintenance plugins ignore quipu --json
tqr-maintenance plugins unignore quipu --json

# 5. Re-introspect after an upstream upgrade (`pip install -U quipu`), or uninstall cleanly
tqr-maintenance plugins upgrade quipu --json
tqr-maintenance plugins remove quipu --json
```

Suspended and ignored plugins remain listed in `packs.lock` with zero `PackRegistry` load errors, while `tqr adapt` immediately refreshes MCP tools and projected `SKILL.md` bundles across every enabled host.

### 2.5 Instant Atomic Rollback

Every generation committed by `TransactionEngine` records a binary SHA-256 Merkle root and a `config/` snapshot under `~/.local/state/<slug>/generations/gen-NNNN/`, while `install-receipt.json` stays immutable across subsequent upgrades.

```bash
# 1. Inspect current generation and available rollback targets
tqr os status --json
readlink ~/.local/state/tqr/current

# 2. Preview rolling back to the previous generation or an explicit target (zero writes)
tqr rollback --dry-run --json
tqr os rollback --to gen-0009 --dry-run --json

# 3. Execute atomic rollback (verifies Merkle root before flipping symlink via os.replace())
tqr rollback --json
tqr os rollback --to gen-0009 --json

# 4. Full receipt-based uninstall reversal (uses immutable install-receipt.json)
tqr install --rollback --dry-run --json
tqr install --rollback --json
```

**When NOT to Auto-Upgrade Live Hosts Blindly:** Never pass `--with-live-hosts` inside automated CI jobs or untested feature branches. Always verify `tqr update --dry-run --json` and `tqr-maintenance drift --json` first, and keep `tqr-maintenance agy cutover` backups intact before migrating active IDE folders.

---

## Part III: Lossless Antigravity CLI and OS Daemon Migration

Moving an active workstation from fragmented legacy plugins and loose symlinks to native TQR `v2.3.0` requires zero data loss, zero disruption to third-party plugins, and instant reversibility. This section specifies the exact `agy 1.6.4+` plugin contract, `protojson` hooks, `gemini-env` package wiring, `systemd --user` OS daemon cutover, CWD rule hygiene, and 1-command rollback.

### 3.1 Why Legacy Symlink Setups Break in Antigravity CLI

Empirical audits of multi-plugin legacy installations inside `agy 1.6.4+` expose seven recurring failure modes that unified native plugin projection eliminates:

| Defect Class | Legacy Failure Mode | Native TQR `v2.3.0` Resolution |
| :--- | :--- | :--- |
| **Empty MCP Config** | Legacy plugin shipped a `23`-byte empty `mcp_config.json`, registering `0` MCP tools | Bundled `mcp_config.json` launches `<bin_dir>/tqr-mcp` stdio exposing all core + pack tools and `13` `tqr://` resources |
| **Skill Symlink Overflow** | `200+` loose symlinks under `~/.agents/skills/` hit customization caps, excluding `140+` skills and dropping custom subagents | Single deduplicated plugin projects `54+` curated skills (`<= 24,000` bytes each) with zero duplicate symlinks while preserving all standalone real skill directories |
| **Always-On Rule Bloat** | Dozens of duplicate rule symlinks and `7` always-on `AGENTS.md` files consumed the `20,000`-token rules budget | Exactly `1` compact L0 `always_on` router (`00-tqr-core-router.md`, `< 2,400` bytes) plus `62` lazy `model_decision` rules (`63` total) |
| **Dead Plugin Shells** | Zero-component legacy plugins triggered `agy plugin validate --strict` warnings | Single zero-warning `tqr` plugin (`0` errors, `0` warnings) with `plugin.json` `2.3.0` and `assets/logo.svg` |
| **Sandbox Virtualenv Crash** | Legacy `PreToolUse` wrapper rewrote sandboxed shell commands to unmounted host virtualenv paths, failing with exit `126`/`127` | `tqr-hook` never rewrites sandboxed `run_command` targets to unmounted virtualenvs |
| **Duplicate Recovery Hints** | Overlapping hooks emitted identical recovery banners twice per failed command | Single deduplicated recovery card written on `PostToolUse` error and consumed once on `PostInvocation` |
| **Monolithic Legacy Daemon** | Legacy user service bound to `<bind_host>:8001` lacked modular OS views and Maintenance Control Center | Dedicated `systemd --user` `tqr-server.service` binds `<bind_host>:8010/os`; legacy `.service` stops cleanly and stays untouched on disk for rollback |

### 3.2 Zero-Warning Native `agy` Plugin Architecture

```mermaid
flowchart TD
  XDG["Flat-XDG Source of Truth\n~/.config/tqr/ + packs.lock + 36 Repos"] --> Adapt["tqr adapt --host antigravity\n(Protected Boundary: .gemini/config/ ONLY)"]
  Adapt --> Staged["Staged Plugin Bundle\n~/.local/share/tqr/host-adapters/agy-plugin/tqr/\nplugin.json v2.3.0 + assets/logo.svg + 156 agents\n63 rules + <20k-tok skills + root hooks.json + mcp_config.json"]
  Staged --> Gate["agy plugin validate --strict\n(Must exit 0: 0 errors, 0 warnings)"]
  Gate -->|"Fail"| Abort["Abort Cutover\nZero Live Host Writes"]
  Gate -->|"Pass"| Live["Live Symlink & Enable\n~/.gemini/config/plugins/tqr\n(Third-party plugins & sidecars preserved)"]
  Live --> Pth["gemini-env site-packages\ntqr_umbrella.pth (0 egg-info in Git)"]
  Live --> Svc["systemd --user\ntqr-server.service on bind_host:8010/os\n(Legacy service stopped, file kept for rollback)"]
  Live -.->|"Read-Only Guard"| Legacy["Preserved Legacy ~/.ai\n(Strictly Immutable, mode=ro&immutable=1)"]
```

**Protected Boundary Invariant:** `HOST_ADAPTER_SPEC["antigravity"]` targets `.gemini/config/` exclusively. TQR never writes to host-managed `.gemini/antigravity-cli/{settings.json,hooks.json,mcp_config.json}`.

Every staged and live `tqr` plugin bundle satisfies `agy plugin validate --strict` with `0` errors and `0` warnings (`skills` projected within `< 20,000` customization index tokens, overflow cataloged in `skills_overflow_catalog.json` and searchable via `tqr skill` · `agents 156` · `rules 63` · `hooks 1` · `mcpServers 1`):

```text
~/.gemini/config/plugins/tqr/ -> ~/.local/share/tqr/host-adapters/agy-plugin/tqr/
├── plugin.json                        # version "2.3.0", license "MIT", logo "assets/logo.svg"
├── assets/
│   └── logo.svg                       # Deterministic < 2 KB vector badge
├── hooks.json                         # DIRECTLY AT PLUGIN ROOT (<= 8,000 chars); NEVER hooks/hooks.json
├── mcp_config.json                    # Stdio tqr-mcp server with TQR_CONFIG_DIR env
├── agents/
│   └── <agent_id>.md                  # 156 custom subagents (non-reserved names, <= 24,000 B, no interactive tools)
├── rules/
│   ├── 00-tqr-core-router.md          # 1 compact L0 trigger: always_on (< 2,400 bytes)
│   └── <pack-rule>.md                 # 62 conditional pack rules (trigger: model_decision, <= 24,000 B each)
└── skills/
    └── <skill-slug>/
        └── SKILL.md                   # 54+ active skills (frontmatter name == folder slug, <= 24,000 B)
```

Exact manifest contracts projected by `tqr.installer.planner`:

* **`plugin.json` (`v2.3.0`):**
  ```json
  {
    "name": "tqr",
    "version": "2.3.0",
    "description": "TQR Modular AI Harness & Governance OS",
    "license": "MIT",
    "logo": "assets/logo.svg"
  }
  ```
* **`mcp_config.json` (Stdio Transport):**
  ```json
  {
    "mcpServers": {
      "tqr-mcp": {
        "command": "~/.local/bin/tqr-mcp",
        "args": [],
        "env": {
          "TQR_CONFIG_DIR": "~/.config/tqr"
        }
      }
    }
  }
  ```
  (On disk, `tqr adapt` expands `command` and `TQR_CONFIG_DIR` to absolute POSIX paths for the active user.)
* **`agents/*.md` (`156` Custom Subagents):** Every persona carries valid YAML frontmatter with a non-empty `description`, `<= 24,000` bytes, a `name` outside reserved built-ins (`self`, `research`, `image-generator`), and interactive-only tools (`ask_question`, `update_steps`) omitted from `tools:`.
* **`rules/*.md` (`63` Total Rules):** Replaces the legacy monolithic `rules/AGENTS.md` summary with `00-tqr-core-router.md` (`trigger: always_on`, `< 2,400` bytes — well below the `20,000`-token `defaultRulesBudget`) plus `62` individual pack rules normalized to `trigger: model_decision` with non-empty `description` and `<= 24,000` bytes each.
* **`skills/*/SKILL.md` (`54+` Active Skills):** Every skill declares lowercase hyphenated `name:` matching its directory slug and a non-empty `description:`, capped at `<= 24,000` bytes and sealed in `~/.local/share/tqr/skills-lock.json`.

### 3.3 Strict 6-Stage `protojson` Hook Contract

Antigravity `1.6.4+` strictly parses hook `stdout` with camelCase `protojson` and expects `hooks.json` directly at the plugin root (`<plugin_dir>/hooks.json`, never nested in `hooks/hooks.json`). Unknown top-level keys (such as snake_case fields or `additionalContext`) cause deserialization failures. `tqr-hook` enforces `<= 8,000` characters on every response, exits `0` for `agy` compatibility, and returns silent `{}` on clean events.

| Event | Matcher in Root `hooks.json` | Strict `protojson` Behavior (`tqr.hooks.runner`) |
| :--- | :--- | :--- |
| **`SessionStart`** | Flat (session start) | Emits `{}` or once-per-`conversationId` `{"injectSteps": [{"systemMessage": {"systemMessage": "..."}}]}` (`<= 600` chars) |
| **`PreInvocation`** | Flat (every model call) | Returns `{}` immediately when `invocationNum > 0`; screens Gate-0 hard blocks (`errorMessage` + `"terminationBehavior": "terminate"`); emits concise `CommandAdvisor` + `SkillChainSpec` hint (`<= 1,200` chars) only on complex `invocationNum == 0` prompts |
| **`PreToolUse`** | `read_file\|write_file\|edit_file\|run_command\|invoke_subagent\|swarm\|call_mcp_tool` | Parses camelCase `toolCall.{id,name,args}` strictly (never walking envelope metadata or file-location keys); skips `read_file` in pack Gate-0 regexes; scopes `applies_to_tools`/`exclude_path_globs`; denies genuine Gate-0 or 15s `flock` Bernstein write overlap with `{"decision": "deny", "reason": "..."}`; windows unpaged `read_file` `> 48 KB`; downshifts recon `invoke_subagent` calls to `{"Model": "flash"}`; never rewrites sandboxed `run_command` to unmounted host virtualenvs |
| **`PostToolUse`** | `read_file\|write_file\|edit_file\|run_command\|call_mcp_tool\|mcp__.*\|swarm\|send_message` | Runs polyglot `.py`/`.json`/`.toml`/`.yaml`/`.md` syntax and `24 KB` checks (`{"overwriteResult": "..."}` only on real defects, `{}` when clean); records one deduplicated recovery card on `run_command` `"error"` |
| **`PostInvocation`** | Flat (after tool results) | Consumes and unlinks the one-shot recovery card (`injectSteps` `systemMessage`) plus 3-strike 5-Whys breaker; returns `{}` when idle |
| **`Stop`** | Flat (loop exit) | Returns `{}` immediately when `continuationActive` is `true` or `terminationReason != "NO_TOOL_CALL"`; otherwise performs single-shot unverified-write check (`{"decision": "continue", "reason": "..."}`) |

### 3.4 Shared Python Package Wiring With `gemini-env`

Running `pip install -e` directly inside clean-genesis repositories leaves untracked `*.egg-info/` folders that violate `PUBLISH_ALLOWLIST.toml` (`ALLOW-003`) and dirty `git status`. Instead, `tqr-maintenance agy cutover` writes a clean `.pth` file directly inside your shared `gemini-env` `site-packages` directory:

```text
<gemini-env>/lib/python3.<minor>/site-packages/tqr_umbrella.pth
```

Contents (two absolute source roots, zero repository pollution):

```text
~/src/tqr/tqr-core/src
~/src/tqr/tqr-maintenance/src
```

Verify native package importability without creating any files inside `~/src/tqr/`:

```bash
PYTHONDONTWRITEBYTECODE=1 gemini-env/bin/python -c "import tqr, tqr_maintenance; print(tqr.__file__, tqr_maintenance.__file__)"
```

### 3.5 Migrating the OS Daemon to systemd User Service

`tqr-maintenance agy cutover` installs and activates `~/.config/systemd/user/tqr-server.service` to serve the modular Workbench (`<bind_host>:8010/os`) and Maintenance Control Center (`<bind_host>:8010/os#tqr-maintenance`), while cleanly stopping and disabling any legacy user service on `<bind_host>:8001` without deleting its legacy `.service` unit file.

```ini
[Unit]
Description=TQR Modular Cognitive OS & Maintenance Control Plane
After=network.target

[Service]
Type=simple
WorkingDirectory=%h/src/tqr
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=TQR_CONFIG_DIR=%h/.config/tqr
ExecStart=%h/.local/bin/tqr serve --port 8010
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

(When running directly via `uvicorn`, the service invokes `uvicorn tqr.server.app:create_app --factory --host <bind_host> --port 8010` using the configured loopback bind host.)

Reload, inspect, and verify live HTTP `200` responses:

```bash
systemctl --user daemon-reload
systemctl --user status tqr-server.service --no-pager
curl -sS "http://<bind_host>:8010/health"
curl -sS "http://<bind_host>:8010/api/v1/os/maintenance/summary"
```

On WSL2 distributions without `systemd` enabled or on macOS, pass `--skip-systemd` during cutover and launch the Workbench on demand with `tqr serve --port 8010`.

### 3.6 CWD Directory-Rule Hygiene

Antigravity CLI discovers directory rules hierarchically by walking upward from your Current Working Directory (`cwd`) to the repository root and automatically loading every `GEMINI.md` or `AGENTS.md` file it encounters. Directory rules hold the highest loading precedence—higher than global plugins.

That creates a subtle trap after migration: **if you launch `agy` while your shell `cwd` sits inside a preserved legacy `~/.ai` workspace**, `agy` automatically loads the legacy `~/.ai/GEMINI.md` as a CWD directory rule alongside your active `tqr` plugin, re-introducing legacy paths and consuming extra rules budget even though zero legacy plugins or symlinks remain enabled.

Follow one simple launch habit:

```bash
# GOOD: Launch agy from the modular umbrella root or an active project repository
cd ~/src/tqr && agy
cd ~/src/projects/my-service && agy

# AVOID: Do not launch interactive modular agy sessions with cwd inside preserved ~/.ai
```

Your preserved `~/.ai` directory remains untouched on disk (`preserve_legacy_ai = true`), mounted read-only via `VaultMountService` (`mode=ro&immutable=1`) whenever you need historical corpora.

### 3.7 Reversible Cutover Commands and Rollback

`tqr-maintenance agy` exposes four deterministic commands (plus MCP tool `maintenance_agy_action` and REST routes `/api/v1/packs/tqr-maintenance/agy/{status,audit,cutover,rollback}`):

```bash
# 1. Inspect current agy plugin, symlink, .pth, and systemd daemon state (read-only)
tqr-maintenance agy status --json

# 2. Run strict pre-cutover readiness audit (validates staged plugin, budgets, MCP, hooks, health)
tqr-maintenance agy audit --strict --json

# 3. Preview full cutover plan with strict zero disk writes (dry-run default)
tqr-maintenance agy cutover --dry-run --json

# 4. Execute lossless transactional cutover (substitute your legacy plugin prefix and service unit)
tqr-maintenance agy cutover \
  --apply \
  --legacy-prefix <legacy-prefix> \
  --legacy-service <legacy-unit>.service \
  --json

# Optional: On WSL2 without systemd or on macOS, skip systemd unit management:
tqr-maintenance agy cutover --apply --legacy-prefix <legacy-prefix> --skip-systemd --json
```

Seven safety invariants run sequentially inside `tqr-maintenance agy cutover --apply`:

1. **`0700` Reversible Backup Bundle:** Writes `~/.local/state/tqr/backups/agy-cutover-<timestamp>/` containing `cutover_manifest.json`, `SHA256SUMS.txt`, a tarball of any replaced real files in `~/.gemini/config/{plugins,rules}`, an exact symlink target map for every symlink pointing inside `config.legacy_ai_path` across `~/.gemini/config/{plugins,rules}` and `~/.agents/skills/`, a snapshot of `skills.json`, and the pre-cutover `systemd --user` service state. Zero files inside `config.legacy_ai_path` are modified.
2. **Pre-Flight Strict Plugin Gate:** Executes `agy plugin validate --strict` against the staged bundle under `~/.local/share/tqr/host-adapters/agy-plugin/tqr`. If any error or warning appears, cutover aborts immediately before touching live `~/.gemini/config/`.
3. **Atomic Plugin Activation:** Symlinks `~/.gemini/config/plugins/tqr` to the validated staged bundle and runs `agy plugin enable tqr`.
4. **Surgical Legacy Cleanup (Zero Collateral Loss):** Disables and archives legacy plugins matching `--legacy-prefix` or symlinked to `config.legacy_ai_path`, unlinks **only** `~/.gemini/config/rules/*.md` and `~/.agents/skills/*` symlinks targeting `config.legacy_ai_path`, and removes duplicate temporary `tqr-ecosystem-maintenance.md` / `skills.json` entries. Preserves 100% of third-party plugins (such as `context-mode`, `gemini-cli-security`, `google-colab`, `google-workspace-cli`, `ponytail`), `sidecars/` (such as `ollama-gpu`), and all standalone real skill directories in `~/.agents/skills/`.
5. **Clean Python `.pth` Wiring:** Writes `<site_packages>/tqr_umbrella.pth` pointing to `tqr-core/src` and `tqr-maintenance/src`.
6. **OS Daemon Cutover:** Writes and enables `~/.config/systemd/user/tqr-server.service`, cleanly stops and disables the legacy service (keeping its unit file intact for rollback), reloads `systemd --user`, starts `tqr-server.service`, and verifies HTTP `200` on `/health` and `/api/v1/os/maintenance/summary`.
7. **Post-Cutover `audit --strict` Auto-Rollback:** Re-runs strict validation across plugin schema, MCP stdio handshake, 6-event hook round-trips, and HTTP `:8010` health. If any assertion fails, cutover invokes rollback automatically.

To reverse a completed cutover at any future time in one command:

```bash
# Preview exact restoration from the latest (or explicit --backup-dir) 0700 backup bundle
tqr-maintenance agy rollback --dry-run --json

# Deterministically restore pre-cutover plugins, symlinks, skills.json, and legacy systemd service
tqr-maintenance agy rollback --apply --json
```

### 3.8 Post-Migration Verification and Troubleshooting

Run this five-command checklist immediately after `tqr-maintenance agy cutover --apply`:

```bash
# 1. Verify zero errors and zero warnings on the active native agy plugin
agy plugin validate --strict ~/.gemini/config/plugins/tqr
# Expected: exit 0 | 0 errors, 0 warnings | skills >= 54, agents 156, rules 63, hooks 1, mcpServers 1

# 2. Confirm tqr v2.3.0 is enabled alongside all preserved third-party plugins (0 legacy plugins enabled)
agy plugin list

# 3. Run full end-to-end audit (budgets, MCP handshake, 6-event protojson hooks, daemon probe)
tqr-maintenance agy audit --strict --json

# 4. Verify live OS daemon and Workbench Control Center on <bind_host>:8010
systemctl --user status tqr-server.service --no-pager
curl -sS "http://<bind_host>:8010/health"

# 5. Inside an interactive agy session (launched from ~/src/tqr), inspect live MCP tools & resources:
#    /mcp
```

| Symptom | Root Cause | Verified Fix |
| :--- | :--- | :--- |
| **`/mcp` shows `tqr-mcp` disconnected or `0` tools** | Stale shim path, non-JSON debug output on `stdout`, or wrong `TQR_CONFIG_DIR` | Run `tqr-mcp --list-tools`; verify `~/.local/bin/tqr-mcp` is `0755`; run `tqr update --apply --with-live-hosts --json` |
| **`agy plugin validate --strict` reports skill name mismatch or `> 24 KB`** | A pack `SKILL.md` frontmatter `name:` differs from its folder slug or exceeds `24,000` bytes | Fix frontmatter `name:` / size in source pack, run `tqr adapt --host antigravity --json`, re-run `agy plugin validate --strict` |
| **Hooks do not fire in `agy`** | `hooks.json` nested under `hooks/hooks.json` or payload exceeds `8,000` chars | Ensure `hooks.json` sits directly at plugin root (`wc -c ~/.gemini/config/plugins/tqr/hooks.json <= 8000`); re-run `tqr adapt --host antigravity` |
| **Legacy rules still appear in new `agy` sessions** | `agy` was launched with `cwd` inside preserved `~/.ai` (auto-loading legacy `GEMINI.md`) | Exit session, `cd ~/src/tqr` (or active project directory), and relaunch `agy` |
| **`systemctl --user status tqr-server.service` shows failed or port `8010` busy** | Another process holds port `8010` or WSL2 lacks `systemd` | Inspect `journalctl --user -u tqr-server.service -n 50 --no-pager`; set alternate loopback port (`tqr config set server.port 8012`) or run foreground `tqr serve --port 8010` |
| **Need immediate return to pre-migration state** | Operator wants pre-cutover legacy plugins, symlinks, and service restored | Run `tqr-maintenance agy rollback --dry-run --json` followed by `tqr-maintenance agy rollback --apply --json` |

**When NOT to Run Live Host Cutover:** Never run `tqr-maintenance agy cutover --apply` while another active agent session is editing `~/.gemini/config/`, inside CI pipelines (use staged `tqr adapt` in temp directories), or before `tqr-maintenance agy audit --strict --json` confirms the staged bundle passes with zero warnings.

---

## Portable `agent-pack` & Flagship GitHub Export (`tqr export`)

`tqr-maintenance` mounts top-level `tqr export` for zero-leakage distribution:

```bash
# List portable profiles, 11 public domains, and 12 starter batteries
tqr export portable --list-modules --json

# Export anonymized 100%-English agent-pack-YYYY.MM.DD.N.tar.gz bundle
tqr export portable --profile kilo-recommended --json
tqr export portable --profile full-universal --json

# Export 4 clean flagship GitHub repositories (dry-run default)
tqr export github --output-dir /tmp/tqr-github-flagship --version 2.3.0 --apply --verify --json
```

Unpack and install any exported `agent-pack-*.tar.gz` into a target project or user scope:

```bash
tar -xzf agent-pack-*.tar.gz
./agent-pack/install.sh --scope project --target kilo-cli --activate-kilo-config --activate-rules --yes
./agent-pack/install.sh doctor --scope project --target kilo-cli --json
./agent-pack/install.sh --scope project --rollback latest
```

---

## Related Guides

* [WORKSPACE.toml](../WORKSPACE.toml): Active 36-repository umbrella descriptor (`v2.3.0`)
* [ARCHITECTURE_ATLAS.md](ARCHITECTURE_ATLAS.md): Complete clean-room visual architecture atlas (`19` Mermaid diagrams)
* [OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md](OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md): Core Plugin Manager, 4 WAL DBs, 6-state self-healing, and bio-cybernetic homeostasis
* [MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md](MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md): `home-private`/`work-clean` profiles, opaque `PackGateway`, `tqr compute`, `tqr container`, and OSS runtime plugins
* [GETTING_STARTED.md](GETTING_STARTED.md): Fast-track Linux, WSL2, and macOS onboarding tutorial
* [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md): Intake routing, 5-tier x 4-XDG firewall, 8-vector drift/heal, SemVer & co-evolution waves, and external plugins
* [CONFIGURATION_AND_PROFILES.md](CONFIGURATION_AND_PROFILES.md): Flat-XDG TOML schemas, `packs.lock` states, `skills-lock.json`, and `0600` secrets
* [TROUBLESHOOTING_AND_DEBUGGING.md](TROUBLESHOOTING_AND_DEBUGGING.md): Cross-repo diagnostics for `tqr doctor`, WAL recovery, and rollback
* [tqr-core Install & Operations Runbook](../tqr-core/docs/INSTALL_AND_OPERATIONS.md): Core installer, `tqr update`, and Day-2 lifecycle procedures
* [tqr-core CLI, MCP, Hook v2 & OS API Reference](../tqr-core/docs/CLI_MCP_AND_OS_API_REFERENCE.md): All `76` core CLI commands, `20` core MCP tools, `13` `tqr://` resources, `protojson` hooks, and `76` REST routes
* [tqr-genesis Clean-Room Kit](../tqr-genesis/README.md): Zero-dependency Spec-as-Source bootstrap and Tri-Mode `ConformanceBench v2`
* [tqr-maintenance Host Integration (`agy` & Kilo AI)](../tqr-maintenance/docs/HOST_INTEGRATION_AGY_KILO.md): Native `agy 1.6.4+` plugin layout, cutover engine, and `Kilo AI` parity
