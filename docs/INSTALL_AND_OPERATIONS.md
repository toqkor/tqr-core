# Install and Day-2 Operations Runbook (`v2.3.0`)

*Diataxis: How-To Runbook.*

Follow these steps to install `tqr-core v2.3.0` on Linux, WSL2, or macOS via `tqr install --profile <name>`, upgrade existing workstations transactionally with `tqr update`, deploy zero-warning native `agy 1.6.4+` plugin (`< 20,000`-token skill budget) and full `Kilo AI` host adapters, manage four executable shims, and execute safe Day-2 lifecycle operations. For the full umbrella fresh-install and lossless `agy` + `systemd --user` migration playbook, read `~/src/tqr/docs/INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md`.

Every mutating command supports `--dry-run`, because blind configuration edits risk breaking active workspaces. Preview changes first, verify `tqr config validate --json` and `skills-lock.json`, and keep rollback receipts intact.

## Prerequisites and Platform Guards

Confirm Python `3.11+` and Git before starting. Core requires only `pluggy>=1.5.0` plus optional extras (`[all]`). Install Rust `cargo` only when compiling pure-safe `tqr-core-rs` (`rlib` + `--serve-stdio` binary); otherwise `tqr.kernel` runs pure-Python stdlib code automatically.

| Platform | Filesystem Rule | Secrets Backend |
| :--- | :--- | :--- |
| Linux | Native POSIX (`ext4`, `btrfs`, `xfs`) | `0600` files or `libsecret` |
| WSL2 | Hot state on Linux `ext4` `$HOME` (never `/mnt/<drive>`) | `0600` files on `ext4` only |
| macOS | Flat XDG and lowercase APFS slugs; zero `/etc` writes | Keychain or `0600` fallback |

## Procedure 1: Run First-Class `tqr install` (7-Step Wizard)

`tqr install` (also runnable directly via `python3 install.py` or `tqr-installer`) discovers repository fleets dynamically from `WORKSPACE.toml` and `packs-*-fleet.factory.yaml`, migrates older configs via `migrate_config_schema()`, and emits four `0755` shims (`~/.local/bin/{tqr,tqr-mcp,tqr-hook,tqr-maintenance}`).

```bash
# Preview with strict zero filesystem writes
tqr install --non-interactive --preset recommended --no-modify-path --dry-run --json

# Interactive 7-step TTY wizard
tqr install --no-modify-path

# Reproducible headless commit enabling native agy 1.6.4+ plugin & Kilo AI adapters
tqr install --non-interactive --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor --no-modify-path --yes

# Bootstrap an independent white-label fork without touching legacy paths
tqr install --non-interactive --mode independent-fork \
  --slug atlas --preset minimal --no-modify-path --dry-run --json
```

## Procedure 2: Manage Configuration, Batteries, and Host Adapters (`agy 1.6.4+` & `Kilo AI`)

```bash
# Inspect, update, and validate Flat-XDG config and skills-lock.json
tqr doctor --json
tqr config show --json
tqr config validate --json

# List and toggle the 12 public-safe starter batteries
tqr battery list --json
tqr battery enable battery-doc-publishing --dry-run

# Project zero-warning native agy 1.6.4+ plugin bundle:
#   plugin.json (v2.3.0) + assets/logo.svg + normalized agents/*.md + 1 L0 always_on + model_decision rules/*.md
#   + 54+ skills/*/SKILL.md + stdio mcp_config.json + ROOT 6-stage protojson hooks.json (<= 8000c)
# and full Kilo AI bundle (.kilocode/{mcp.json,hooks.json,rules/,skills/,workflows/} + .kilocodemodes)
tqr adapt --host antigravity --dry-run --json
tqr adapt --host kilo --dry-run --json
```

When `apply_live_hosts=False` (safe default), `tqr adapt` stages bundles under `~/.local/share/<slug>/host-adapters/{agy-plugin/<slug>,kilo}/` without touching `~/.gemini` or workspace root files. `HOST_ADAPTER_SPEC["antigravity"]` targets `.gemini/config/` exclusively (never `.gemini/antigravity-cli/{settings.json,hooks.json,mcp_config.json}`), places `hooks.json` directly at `<plugin_dir>/hooks.json` (never inside `hooks/`), and span-merges `.gemini/config/{plugins,skills}.json` via `merge_agy_entries_json()`. For full reversible `agy 1.6.4+` and `systemd --user` cutover, use `tqr-maintenance agy {status,audit,cutover,rollback}`.

## Procedure 3: Manage Packs, External Runtime Plugins, Relocation, and Rebranding

```bash
# Inspect discovered packs, lifecycle states, and update manifest SHA-256 digests
tqr pack list --json
tqr pack link ~/src/tqr/tqr-packs/public/acme-diagnostics --dry-run
tqr pack update --dry-run

# Manage zero-coupling external runtime plugins via companion tqr-maintenance
tqr-maintenance plugins discover --json
tqr-maintenance plugins attach quipu --dry-run --json
tqr-maintenance plugins suspend quipu --apply --json
tqr-maintenance plugins resume quipu --apply --json

# Relocate directories safely or rebrand atomically
tqr paths relocate vaults_dir /mnt/d/cold-archives --dry-run
tqr rebrand --to atlas --dry-run
```

## Procedure 4: Transactional Day-2 Upgrades (`tqr update`), Rollback, and Profiles

`tqr update` (`tqr.installer.updater`) executes `migrate_config_schema()`, refreshes `packs.lock` SHA-256 digests while preserving `active|suspended|ignored` states, commits a Merkle-verified `gen-NNNN` (leaving `install-receipt.json` immutable), re-projects host adapters and shims, optionally validates `agy plugin validate --strict` under `--with-live-hosts`, and auto-rolls back via `rollback_generation()` if post-update validation fails.

```bash
tqr update --check --json
tqr update --dry-run --json
tqr update --apply --json
tqr update --apply --with-live-hosts --json

tqr os status --json
tqr os backup --dry-run
tqr rollback --dry-run --json
tqr os rollback --to gen-0001
tqr os switch-profile minimal --dry-run
tqr os switch-profile legacy-ai
tqr os switch-profile default
```

If any write or post-heal verification fails, `TransactionEngine` reverses staged files via `wal.jsonl`, `install-receipt.json`, and Merkle-verified `rollback_generation()`.

## Procedure 5: Run Hosts, Hook v2, MCP Profiles, and Publication Audits

```bash
# Start white-labeled durable SQLite OS Workbench on <bind_host>:8010/os
tqr serve --port 8010

# Start composable JSON-RPC 2.0 MCP server with profile & shortlist filters
tqr-mcp --profile triad --shortlist --list-tools

# Inspect 15 lifecycle events & 18 middleware capabilities (<= 8000 chars)
tqr-hook --list-events
printf '{"text":"clean check"}' | tqr-hook --event PreToolUse

# Run 5-layer strict publication firewall with allowlist and receipt checks
tqr publish-audit --strict --require-allowlist --require-receipt . --json
```

## When NOT to Mutate Live State

Never run `paths relocate`, `rebrand`, `os update`, `os rollback`, or `tqr-maintenance heal --apply` without previewing `--dry-run` first. Never delete `~/.local/state/<slug>/{control_plane.sqlite3,install-receipt.json,wal.jsonl}` manually.
