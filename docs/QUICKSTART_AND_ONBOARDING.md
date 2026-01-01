# Quickstart and 5-Minute Onboarding (`v2.3.0`)

*Diataxis register: Tutorial.*

This tutorial guides you from a clean checkout to a verified Flat-XDG `tqr-core v2.3.0` workspace in five minutes across Linux, WSL2, or macOS.

Blindly running an installer against your home directory risks clobbering existing IDE settings or shell profiles. `tqr-core` removes that risk because every step supports `--dry-run`, preserves legacy workspaces permanently, and writes an atomic rollback receipt.

## Step 1: Verify Platform Prerequisites

Confirm Python `3.11+` and Git before installing dependencies. Core needs only `pluggy>=1.5.0`, so setup completes quickly even without a Rust compiler (pure-safe `tqr-core-rs` compiles optionally via `cargo build --release`).

```bash
python3 --version
git --version
```

| Platform | Workspace Rule | Secrets Backend |
| :--- | :--- | :--- |
| Linux (`x86_64`, `aarch64`) | Native POSIX filesystem (`ext4`, `btrfs`, `xfs`) | `env_file_0600` (mode `0600`) |
| WSL2 (`linux` + Microsoft kernel) | Keep hot state on native Linux `ext4` `$HOME`, never `/mnt/<drive>` | `env_file_0600` on `ext4` |
| macOS (`x86_64`, `aarch64`) | Flat XDG under `$HOME`, lowercase APFS slugs, zero `/etc` writes | `macos_keychain` or `env_file_0600` |

## Step 2: Install `tqr-core` in a Virtual Environment

```bash
cd ~/src/tqr/tqr-core
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[all]"
```

Verify the console entry points respond cleanly:

```bash
.venv/bin/tqr --version
.venv/bin/tqr-mcp --profile triad --list-tools
.venv/bin/tqr-hook --list-events
```

## Step 3: Preview and Run First-Class `tqr install` (7-Step Wizard)

Preview the execution plan first using `--dry-run` and `--no-modify-path`. That preview compiles every directory, config file, four shims (`tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance`), the zero-warning native `agy 1.6.4+` plugin bundle (root 6-stage `protojson` `hooks.json`, `assets/logo.svg`, `156` agents, `63` rules, `54+` skills), and `Kilo AI` adapter while making zero filesystem mutations.

```bash
# Dry-run preview using recommended batteries and agy + Kilo AI adapters
tqr install --non-interactive --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor --no-modify-path --dry-run --json

# Live headless commit (or invoke `python3 install.py` before installing the package)
tqr install --non-interactive --preset recommended \
  --hosts antigravity,kilo,claude-code,cursor --no-modify-path --yes

# Subsequent Day-2 upgrades run transactionally via `tqr update`
tqr update --dry-run --json
```

To bootstrap a custom white-label fork (`atlas`), pass `--mode independent-fork --slug atlas --display-name "Atlas"`. Your fork derives `~/.config/atlas/`, `ATLAS_*` env vars, and `accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "atlas-pack/v1"]`.

## Step 4: Verify Health, Schema, `skills-lock.json`, and Starter Batteries

```bash
tqr doctor --json
tqr config validate --json
tqr battery list --json
tqr battery enable battery-doc-publishing --dry-run
```

Confirm `tqr doctor --json` reports `ok: true`, verified `skills-lock.json` integrity, active dual-kernel (`rust` or `python`), and zero pack load errors.

## Step 5: Mount a `harness-pack/v1.1` Pack

```bash
mkdir -p ~/src/tqr/tqr-packs/public/acme-diagnostics
cat > ~/src/tqr/tqr-packs/public/acme-diagnostics/pack.toml << 'EOF'
pack_protocol = "harness-pack/v1.1"
name = "acme-diagnostics"
version = "2.1.0"
tier = "public"
core_api_range = ">=2.0.0,<3.0.0"
max_hook_chars = 8000
private_quarantined = false
allow_public_release = true
EOF

tqr pack link ~/src/tqr/tqr-packs/public/acme-diagnostics --dry-run
tqr pack link ~/src/tqr/tqr-packs/public/acme-diagnostics
tqr pack list --json
```

## Step 6: Launch the Durable SQLite OS Workbench or Roll Back Cleanly

```bash
tqr serve --port 8010
```

Open `<loopback>:8010/os` (including `<loopback>:8010/os#tqr-maintenance` when companion `tqr-maintenance` is present) or query `<loopback>:8010/health`. Reverse a test installation cleanly anytime via `python3 install.py --rollback --dry-run` followed by `python3 install.py --rollback`.

## Next Steps

- Read [CONFIGURATION_REFERENCE.md](CONFIGURATION_REFERENCE.md) for `conf.d/`, `profiles/`, `packs.lock` states, and `0600` secrets.
- Read [CLI_MCP_AND_OS_API_REFERENCE.md](CLI_MCP_AND_OS_API_REFERENCE.md) for all `76` CLI cmds, `20` MCP tools, `13` `tqr://` MCP resources, `protojson` hooks, and `76` REST routes (`14` views).
- Run [USAGE_AND_EXAMPLES.md](USAGE_AND_EXAMPLES.md) recipes and inspect [TROUBLESHOOTING_AND_DEBUGGING.md](TROUBLESHOOTING_AND_DEBUGGING.md) if any check fails.

## When Not to Run the Full Installer

Skip `install.py` inside isolated unit tests or ephemeral Python scripts that only import `tqr` in memory. Call `load_config(tmp_dir)` or `BrandProfile.for_slug("atlas")` directly inside `tempfile.TemporaryDirectory()`.
