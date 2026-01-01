# Getting Started Across Linux, WSL2, and macOS

*Diataxis register: Tutorial (Cross-Platform Onboarding).*

Follow this tutorial to install TQR `v2.3.0` safely on Linux, WSL2, or macOS, verify all four shims and CI gates, connect native `agy 1.6.4+` CLI and `Kilo AI`, bootstrap an independent fork, or run modular TQR beside preserved `~/.ai`. For the full Day-2 upgrade and lossless `agy` + `systemd --user` migration playbook, read [INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md](INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md).

Running an unpreviewed installer risks editing shell profiles, placing WSL2 hot state on slow Windows mounts, or colliding with legacy ports. Every workflow below previews disk mutations with `--dry-run` first and validates health via `tqr doctor --json`.

---

## 1. Prerequisites and Platform Guards

Confirm three baseline tools before running the bootstrapper:

* **Python `>= 3.11`:** Powers zero-dependency `install.py`, `tqr-genesis` scripts, `tqr-maintenance`, and `tqr-core` (`pluggy>=1.5.0`).
* **Git:** Manages all 36 clean-genesis repositories and commit pinning in `packs.lock`.
* **Rust `cargo` (Optional):** Compiles `tqr_core_rs` (`rlib` + `tqr-core-rs` binary: crate-wide `#![forbid(unsafe_code)]`, `--serve-stdio` RPC, `0` `unsafe`/FFI). When `cargo` lacks availability, `tqr.kernel` runs pure-Python stdlib code automatically.

Preflight enforces strict platform invariants across operating systems.

| Platform | Required Filesystem Layout | Secrets Storage | Service Behavior |
| :--- | :--- | :--- | :--- |
| **Linux** | Native POSIX (`ext4`, `btrfs`, `xfs`) | `0600` files in `secrets/` or `libsecret` | On-demand CLI/MCP; optional `systemd --user` |
| **WSL2** | Native Linux `ext4` `$HOME` for hot state | `0600` files strictly on `ext4` | Auto-detects `systemd`; clean on-demand fallback |
| **macOS** | Flat XDG roots + lowercase APFS slugs | macOS Keychain or `0600` fallback | Optional `launchd`; never edits `/etc` |

* **WSL2 `/mnt/<drive>` Guard:** Preflight blocks Windows DrvFS mounts for all hot-state directories because 9P breaks POSIX `0600` modes and SQLite WAL locks. Preflight permits `/mnt/<drive>` strictly for cold read-only archive storage in `vaults_dir`.
* **macOS APFS Guard:** Preflight enforces lowercase slugs (`^[a-z][a-z0-9-]{1,23}$`), checks parent folders for case-insensitive collisions, and prohibits writes under `/etc`.

---

## 2. Path A: Standard Installation, Shims, and Host Adapters

Use this path to deploy the default TQR `v2.3.0` workspace (`~/src/tqr/` and `~/.config/tqr/`).

### Step 1: Preview the Manifest-Driven 7-Step Installer (Zero Disk Writes)

```bash
cd ~/src/tqr
# Before shims exist, invoke install.py directly; once shims are active, use `tqr install`
python3 tqr-core/install.py --non-interactive --preset recommended --no-modify-path --dry-run --json
```

Inspect `actions_planned` and confirm `actions_executed` equals `0`. Passing `--no-modify-path` (or `TQR_NO_MODIFY_PATH=1`) guarantees zero edits to `~/.bashrc`, `~/.zshrc`, or `fish` configs.

### Step 2: Commit Headlessly or via Interactive Wizard

```bash
# Interactive 7-step TTY wizard (discovers fleets dynamically from WORKSPACE.toml)
tqr install --no-modify-path

# Or reproducible headless commit
tqr install --non-interactive --preset recommended --no-modify-path --yes
```

The installer verifies OS guards, writes `BrandProfile`, maps flat XDG paths, activates starter batteries, stages non-destructive host IDE adapters inside `~/.local/share/tqr/host-adapters/` (including the zero-warning native `agy 1.6.4+` plugin bundle `agy-plugin/tqr/` with `plugin.json` `2.3.0`, `assets/logo.svg`, `156` agents, `65` rules, `190` projected skills + `88` overflow catalog, and root 6-stage `protojson` `hooks.json <= 8,000` chars plus full `Kilo AI` `.kilocode/` + `.kilocodemodes`), installs four `0755` shims at `~/.local/bin/{tqr,tqr-mcp,tqr-hook,tqr-maintenance}`, and commits `gen-0001` with `wal.jsonl` and `install-receipt.json`.

### Step 3: Verify Health, Shims, Services, Homeostasis, and 36-Repo CI Drift Gate

```bash
tqr doctor --services --json
tqr audit-log verify --json
tqr evolve status --json
tqr config validate --json
tqr plugin list --json
tqr-mcp --list-tools
tqr update --dry-run --json
tqr-maintenance drift --json
tqr-maintenance agy audit --strict --json
python3 ci/run_ci_drift_gate.py --json
python3 ci/run_ecosystem_matrix_gate.py --json
```

Confirm `ok: true` in `tqr doctor --services --json` (including `0` broken services and verified `skills-lock.json` SHA-256 checksums), `valid: true` in `tqr config validate --json` and `tqr audit-log verify --json`, `status: "HOMEOSTATIC"` in `tqr evolve status --json`, and `passed: true` in `ci/run_ci_drift_gate.py --json` (`26/26` public PASS, `10/10` private BLOCKED, `100.0%` dual-mode `ConformanceBench v2`).

### Step 4: Start the Modular Workbench and Maintenance Control Center

```bash
tqr serve --port 8010
```

Open `<loopback>:8010/os` (or `<loopback>:8010/os#tqr-maintenance`) and inspect `/health`, `/api/v1/os/workforce/summary`, and `/api/v1/os/maintenance/summary`. Modular TQR binds strictly to `<loopback>:8010` while keeping `<loopback>:8001` free for legacy tools.

---

## 3. Path B: Bootstrap an Independent White-Label Fork

Teams building a branded internal platform rebrand directories, four executables, and environment prefixes without breaking `harness-pack/v1` or `harness-pack/v1.1` packs:

```bash
python3 tqr-core/install.py --non-interactive \
  --mode independent-fork \
  --slug atlas \
  --display-name "Atlas" \
  --preset minimal \
  --no-modify-path \
  --dry-run --json
```

Inspect the preview to confirm single-slug paths (`~/src/atlas/`, `~/.config/atlas/`), `cli_binary = "atlas"`, `env_prefix = "ATLAS"`, and `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "atlas-pack/v1"]`. You can also reconstruct from clean specs using [tqr-genesis](../tqr-genesis/README.md) or migrate an existing brand via `tqr rebrand --to atlas --dry-run`.

---

## 4. Path C: Side-by-Side Coexistence With Legacy `~/.ai`

Existing `~/.ai` workspaces stay permanently read-only with zero file deletions. Modular TQR activates side-by-side in `~/.config/tqr/` on `<loopback>:8010/os`, mounts legacy SQLite FTS5 corpora read-only via `VaultMountService` (`mode=ro&immutable=1`), leaves legacy services on `<loopback>:8001` untouched, and writes Kaizen experience cards cleanly into `~/.local/share/tqr/vaults/kaizen/`.

```bash
# Preview migrate-legacy setup with permanent read-only protection
python3 tqr-core/install.py --non-interactive \
  --mode migrate-legacy \
  --preset recommended \
  --no-modify-path \
  --dry-run --json

# Bidirectional profile switch smoke test (preserves ~/.ai at every step)
tqr os switch-profile minimal --json
tqr os switch-profile legacy-ai --json
tqr os switch-profile default --json
```

For one-command overrides without touching `config.toml`, pass `--profile legacy-ai` or export `TQR_PROFILE=legacy-ai`.

---

## 5. Next Steps and Rollback Discipline

* Read the flagship [INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md](INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md) for `tqr update`, `tqr-genesis` blank-machine setup, and lossless `agy 1.6.4+` + `systemd --user` migration (`tqr-maintenance agy {status,audit,cutover,rollback}`).
* Read the flagship [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for intake routing, external runtime plugin onboarding, native `agy` plugin activation, `Kilo AI` setup, and SemVer wave releases.
* Review TOML schemas and secret hygiene in [CONFIGURATION_AND_PROFILES.md](CONFIGURATION_AND_PROFILES.md).
* Keep [TROUBLESHOOTING_AND_DEBUGGING.md](TROUBLESHOOTING_AND_DEBUGGING.md) handy for `tqr doctor`, `tqr-maintenance heal`, or WAL triage.
* Reverse any unwanted generation atomically with `tqr rollback --dry-run` (or `tqr os rollback --dry-run`) followed by `tqr rollback`.

## When NOT to Skip `--dry-run`

Never commit `tqr install`, `tqr update`, `tqr rebrand`, `tqr paths relocate`, `tqr-maintenance intake`, `tqr-maintenance heal`, or `tqr-maintenance agy cutover` without reading `--dry-run` output first. Dry-run verification takes one second and proves zero unintended writes before `TransactionEngine` mutates disk.
