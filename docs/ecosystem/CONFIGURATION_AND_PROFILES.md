# Configuration and Profiles Reference

This reference specifies the flat single-level XDG configuration hub (`~/.config/<slug>/`), merge precedence, and TOML schemas. It also defines `packs.lock` lifecycle states (`active|suspended|ignored`), `skills-lock.json` verification, multi-profile overlays, runtime shims, and `0600` credential hygiene.

Scattered dotfiles and nested brand folders break automation and leak secrets across repositories. TQR therefore consolidates declarative configuration inside one `0700` hub backed by Draft 2020-12 JSON Schema (`config.schema.json`) and forward-compatible `migrate_config_schema()` upgrades.

---

## 1. Flat Single-Level XDG Layout and Runtime Roots

TQR prohibits double-nested brand folders under `~/.config/`. One flat directory per XDG base holds configuration, assets, state, and cache, while named `profiles/*.toml` files isolate operating modes cleanly.

```text
~/.config/<slug>/                      # Mode 0700 (default: ~/.config/tqr/)
|-- identity.toml                      # Immutable BrandProfile (slug, binaries, env prefix, protocols)
|-- config.toml                        # Declarative settings (profile, paths, batteries, server, secrets)
|-- config.schema.json                 # Strict Draft 2020-12 JSON Schema for `<slug> config validate`
|-- packs.lock                         # Deterministic lockfile pinning packs, sidecar plugins, SHA-256 & state
|-- conf.d/
|   |-- 10-wsl2-platform.toml          # Lexical machine drop-ins merged in alphabetical order
|   +-- 20-vaults.toml                 # Optional read-only FTS5 vault mounts
|-- profiles/
|   |-- default.toml                   # Active modular profile (recommended batteries, port 8010)
|   |-- home-private.toml              # Personal workstation profile (all private packs + vaults, port 8010)
|   |-- work-clean.toml                # Clean work profile (excludes tier="private", port 8010)
|   |-- minimal.toml                   # Low-overhead modular profile (SDD + Gate-0, excludes private, port 8010)
|   +-- legacy-ai.toml                 # Non-destructive route to preserved ~/.ai (port 8001)
+-- secrets/                           # Mode 0700 directory; never committed to Git
    +-- credentials.env                # Mode 0600 key-value file referenced by relative path only
```

Companion flat roots hold executable shims (`~/.local/bin/{tqr,tqr-mcp,tqr-hook,tqr-maintenance}`, mode `0755`), runtime data (`~/.local/share/<slug>/{installed-packs,plugins,skills,skills-lock.json,rules,workflows,host-adapters,indexes,vaults/kaizen}/`), atomic state (`~/.local/state/<slug>/{current,generations,control_plane.sqlite3,observability/{logs,audit,monitoring,evolution}.sqlite3,wal.jsonl,install-receipt.json,locks,logs}/`), and rebuildable caches (`~/.cache/<slug>/{native,...}/`). Umbrella metadata lives in [WORKSPACE.toml](../WORKSPACE.toml) with active `core`, `genesis`, and `maintenance` `v2.3.0`, `[ci]`, and `[inventory]` (`core_engines = 3`, `total_git_repos = 36`).

---

## 2. Configuration Resolution Precedence

`tqr.config.load_config()` merges layers from lowest to highest precedence (later entries override earlier values):

1. Clean-room stdlib defaults derived dynamically from `Path.home()` and `XDG_*_HOME`.
2. `~/.config/<slug>/identity.toml` (`[framework]` table).
3. `~/.config/<slug>/config.toml` (primary declarative manifest, upgraded in memory via `migrate_config_schema()` when needed).
4. `~/.config/<slug>/conf.d/*.toml` (deep-merged recursively in alphabetical order).
5. `~/.config/<slug>/profiles/<active>.toml` (active profile overlay).
6. Environment variables (`<SLUG>_CONFIG_DIR`, `<SLUG>_PROFILE`, `<SLUG>_NO_MODIFY_PATH`, `TQR_RUST_LIB_PATH`, `TQR_LEGACY_ROOT`, fallback `HARNESS_*`).
7. Explicit CLI flags (`--config-dir`, `--profile`).

---

## 3. File-by-File Normative Reference

### 3.1 `identity.toml` (`[framework]`)

`identity.toml` defines immutable brand bindings parsed by `tqr.identity.load_brand_profile()`.

```toml
schema_version = "1.0"

[framework]
slug = "tqr"
display_name = "TQR"
cli_binary = "tqr"
env_prefix = "TQR"
mode = "standard"
pack_protocol = "harness-pack/v1"
accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "tqr-pack/v1"]
mcp_server_name = "tqr-mcp"
hook_binary_name = "tqr-hook"
plugin_namespace = "tqr"
upstream_origin = "local-forge"
```

| Key | Validation Rule | Purpose |
| :--- | :--- | :--- |
| `slug`, `cli_binary` | `^[a-z][a-z0-9-]{1,23}$` | Lowercase APFS-safe brand slug and CLI executable |
| `display_name` | `1..64` characters | Human brand label for CLI help and Workbench |
| `env_prefix` | `^[A-Z][A-Z0-9_]{1,23}$` | Prefix for `<SLUG>_PROFILE` and `<SLUG>_CONFIG_DIR` |

Three keys govern evolution mode and wire interoperability across white-label forks.

| Key | Validation Rule | Purpose |
| :--- | :--- | :--- |
| `mode` | `standard` \| `independent-fork` \| `migrate-legacy` | Governs remotes and legacy coexistence guard |
| `pack_protocol` | Constant `"harness-pack/v1"` | Brand-neutral wire baseline |
| `accepted_protocols` | Unique list containing `"harness-pack/v1"` | Accepts `harness-pack/v1.1` and `<slug>-pack/v1` aliases |

### 3.2 `config.toml`

`config.toml` declares active profile state, absolute directory paths, enabled starter batteries, loopback server bindings, host adapters (`antigravity`, `claude-code`, `cursor`, `windsurf`, `codex`, `kilo`), and secret references.

```toml
schema_version = "1.0"

[profile]
active = "default"
available = ["default", "home-private", "work-clean", "minimal", "legacy-ai"]
mode = "modular"
legacy_ai_path = "~/.ai"
preserve_legacy_ai = true
legacy_ai_read_only_guard = true

[paths]
umbrella_src_dir = "~/src/tqr"
core_dir = "~/src/tqr/tqr-core"
genesis_dir = "~/src/tqr/tqr-genesis"
packs_dir = "~/src/tqr/tqr-packs"
config_dir = "~/.config/tqr"
data_dir = "~/.local/share/tqr"
state_dir = "~/.local/state/tqr"
cache_dir = "~/.cache/tqr"
plugins_dir = "~/.local/share/tqr/plugins"
skills_dir = "~/.local/share/tqr/skills"
rules_dir = "~/.local/share/tqr/rules"
workflows_dir = "~/.local/share/tqr/workflows"
indexes_dir = "~/.local/share/tqr/indexes"
vaults_dir = "~/.local/share/tqr/vaults"
packs_search_paths = [
  "~/src/tqr/tqr-packs/batteries",
  "~/src/tqr/tqr-packs/public",
  "~/src/tqr/tqr-packs/private",
]
default_pack_install_dir = "~/src/tqr/tqr-packs/public"

[batteries]
preset = "recommended"
enabled = [
  "battery-sdd",
  "battery-gate0-security",
  "battery-coding-tdd",
  "battery-triad-protocols",
  "battery-mcp-server",
]

[server]
bind_host = "<loopback>"           # Loopback interface only (never a public wildcard bind)
port = 8010
base_url = "http://<loopback>:8010"
legacy_coexistence_port = 8001
auto_start_server = false

[host_adapters]
enabled = ["antigravity", "claude-code", "cursor", "kilo"]
modify_shell_path = false
max_hook_chars = 8000

[secrets]
backend = "env_file_0600"          # "env_file_0600" | "macos_keychain" | "libsecret"
dir = "secrets"
secrets_refs = ["secrets/credentials.env"]
```

On disk, the installer writes expanded absolute paths so `HotStateAbsPath` rejects relative paths and WSL2 `/mnt/<drive>` mounts. However, `vaults_dir` permits cold read-only `/mnt/<drive>` archive paths under `AbsPath`.

### 3.3 `packs.lock` Lifecycle States, `skills-lock.json`, and `profiles/*.toml`

`packs.lock` pins attached batteries, public packs, private packs, `tqr-maintenance`, and sidecar plugins (`~/.local/share/<slug>/plugins/*/pack.toml`). It records exact versions, SHA-256 digests, and per-pack runtime states (`active`, `suspended`, or `ignored`):

```toml
lock_version = 1
schema_version = "1.0"
slug = "tqr"
pack_protocol = "harness-pack/v1"
accepted_protocols = ["harness-pack/v1", "harness-pack/v1.1", "tqr-pack/v1"]

[[packs]]
name = "coding"
tier = "public"
version = "2.3.0"
state = "active"                   # "active" | "suspended" | "ignored"
private_quarantined = false
allow_public_release = true
manifest_sha256 = "93ea8ee25fac..."
```

| Pack / Plugin State | Loaded by `PackRegistry` (`include_disabled=False`) | Visible in `tqr-maintenance plugins inspect` | Typical Action |
| :--- | :---: | :---: | :--- |
| **`active`** (default) | Yes (hooks, CLI, MCP, routes, skills projected) | Yes | Normal production runtime |
| **`suspended`** | No (`0` load errors; sidecar preserved on disk) | Yes | Temporary pause during incident or upgrade (`resume` restores immediately) |
| **`ignored`** | No (`0` load errors; skipped by auto-discovery) | Yes | Permanently muted candidate (`unignore` restores to `active`) |

Companion manifest `~/.local/share/<slug>/skills-lock.json` stores SHA-256 hashes of every projected `SKILL.md`. Running `tqr doctor --json` or MCP `harness_doctor` calls `verify_skills_lock(data_dir)` to catch missing or tampered skill files immediately.

Switch operating profiles cleanly without duplicating directories:

| Profile File | Mode | Batteries / Tier Policy | Server Port | Use Case |
| :--- | :--- | :--- | :---: | :--- |
| `profiles/default.toml` | `modular` | `recommended` (5 batteries) | `8010` | Daily side-by-side modular TQR operation |
| `profiles/home-private.toml` | `modular` | `recommended` + local private packs | `8010` | Personal workstation with full private packs & cold vaults |
| `profiles/work-clean.toml` | `modular` | `recommended` (`tier="private"` excluded) | `8010` | Corporate/shared workstation with zero private contamination |
| `profiles/minimal.toml` | `modular` | `minimal` (`battery-sdd`, `battery-gate0-security`, no private) | `8010` | Low-overhead CI or minimal workstation run |
| `profiles/legacy-ai.toml` | `legacy-ai` | Legacy bridge (read-only guard active) | `8001` | Non-destructive access to preserved `~/.ai` |

### 3.4 `secrets/` Hygiene (`0700` Dir, `0600` Files)

Store credentials exclusively in `~/.config/<slug>/secrets/*.env` (`chmod 0700` on `secrets/`, `chmod 0600` on `.env` files). Reference files solely by relative name (`^secrets/[A-Za-z0-9._-]+\.env$`) and keep raw values out of TOML and Git repos. Store WSL2 files strictly on native `ext4`, and record only SHA-256 hashes in generation manifests.

### 3.5 Antigravity CLI (`agy`) MCP Permission Allowlist

When `tqr-mcp` runs inside the native Antigravity plugin bundle (`~/.gemini/config/plugins/<slug>/mcp_config.json`), `agy` namespaces the MCP server ID as `<slug>_<slug>-mcp` (for default `tqr`, `tqr_tqr-mcp`). To allow all read-only and governance MCP tools without repeated confirmation prompts, operators configure the host permission allowlist directly via `/permissions` (`Global` -> `Allowlist` -> `A`) or in their user-managed `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "permissions": {
    "allow": [
      "mcp(tqr_tqr-mcp/*)",
      "mcp(tqr-mcp/*)"
    ]
  }
}
```

TQR never writes to `~/.gemini/antigravity-cli/settings.json` directly because host permission stores remain strictly under human operator control. Run `tqr-maintenance agy status --json` to inspect the advisory `mcp_always_allow_rule` for your active slug.

---

## 4. Schema Validation and Safe Mutation Commands

```bash
tqr config show --json
tqr config set host_adapters.modify_shell_path false --dry-run
tqr config validate --json
tqr pack update --dry-run
tqr os switch-profile minimal --dry-run
tqr-maintenance drift --json
```

Read [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for the complete 5-tier x 4-XDG placement matrix and external plugin lifecycle recipes.

## When NOT to Hand-Edit Configuration Files

Do not hand-edit `identity.toml`, `packs.lock`, `skills-lock.json`, or `generations/gen-NNNN/effective-config.toml`. Manual edits bypass Draft 2020-12 checks, break SHA-256 skill integrity, skip `wal.jsonl` hash chaining, and invalidate generation Merkle roots. Use `tqr config set`, `tqr pack`, `tqr-maintenance plugins`, `tqr rebrand`, and `tqr os` commands instead.
