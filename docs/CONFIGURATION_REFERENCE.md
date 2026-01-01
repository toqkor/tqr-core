# Configuration Reference (`v2.3.0`)

*Diataxis register: Reference.*

This reference documents every Flat-XDG file, TOML key, environment variable, `migrate_config_schema()` rule (invoked automatically by `tqr update` and `tqr configure`), `packs.lock` lifecycle state (`active | suspended | ignored`), `skills-lock.json` integrity manifest, Draft 2020-12 schema rule, lexical `conf.d/` merge order, multi-machine profile overlays (`default`, `minimal`, `legacy-ai`, `home-private`, `work-clean`), and `0600` secret reference in `tqr-core v2.3.0`.

Misplaced directories or double-nested brand folders break discovery and rollback checks, because preflight enforces single-level XDG roots strictly. Verify every change with `tqr config validate` before committing.

## 1. Flat-XDG Directory Layout

```text
~/.config/<slug>/
  identity.toml             # BrandProfile single source of truth
  config.toml               # Primary declarative configuration
  config.schema.json        # Draft 2020-12 JSON Schema
  packs.lock                # Pack & external plugin registry (SHA-256 + state: active|suspended|ignored)
  conf.d/
    10-<os>-platform.toml   # Lexical platform drop-in overrides
    20-vaults.toml          # Optional read-only FTS5 vault mounts
  profiles/
    default.toml            # Active modular profile (<loopback>:8010)
    minimal.toml            # Minimal SDD + Gate-0 profile (<loopback>:8010)
    legacy-ai.toml          # Legacy coexistence profile (<loopback>:8001)
  secrets/                  # Mode 0700 (never committed to Git)
    credentials.env         # Mode 0600 machine-local secrets

~/.local/bin/               # 0755 shims: <slug>, <slug>-mcp, <slug>-hook, <slug>-maintenance
~/.local/share/<slug>/      # plugins/, skills/, skills-lock.json, rules/, workflows/, host-adapters/, indexes/, vaults/
~/.local/state/<slug>/      # current -> generations/gen-NNNN/, control_plane.sqlite3, wal.jsonl, install-receipt.json, locks/, backups/
~/.cache/<slug>/            # native/ (compiled tqr-core-rs stdio binary), wheels, ephemeral caches
```

Nested duplicate brand folders inside any XDG base violate Flat-XDG invariants and fail `preflight_check()`.

## 2. Environment Variables and Precedence

Brand-prefixed variables derive `<SLUG>` via `slug.upper().replace("-", "_")` (for example, `TQR` or `ATLAS_DEV`).

### Brand, Kernel, Vault, and Harness Overrides

| Variable | Fallback | Effect |
| :--- | :--- | :--- |
| `<SLUG>_CONFIG_DIR` | `HARNESS_CONFIG_DIR` | Overrides `~/.config/<slug>` for `identity.toml` and `config.toml` |
| `<SLUG>_PROFILE` | `HARNESS_PROFILE` | Overrides active profile unless CLI `--profile` takes precedence |
| `<SLUG>_NO_MODIFY_PATH` | `HARNESS_NO_MODIFY_PATH` | When `1`, `true`, or `yes`, skips shell rc `PATH` edits |
| `TQR_FORCE_PY_KERNEL` | Auto-select | When `1`, `true`, or `yes`, forces `FallbackPythonKernel` |
| `TQR_RUST_BIN_PATH` | Standard cache/bin dirs | Explicit file or directory override for pure-safe `tqr-core-rs` stdio worker |
| `TQR_LEGACY_ROOT` | `profile.legacy_ai_path` | Read-only external SQLite FTS5 root scanned by `VaultMountService` (`mode=ro&immutable=1`) |
| `TQR_LOG_LEVEL` | `INFO` | Sets diagnostic verbosity (`DEBUG` for troubleshooting) |

### Standard XDG Base Variables

| Variable | Default Base | Derived Flat Root |
| :--- | :--- | :--- |
| `XDG_CONFIG_HOME` | `~/.config` | `$XDG_CONFIG_HOME/<slug>` |
| `XDG_DATA_HOME` | `~/.local/share` | `$XDG_DATA_HOME/<slug>` |
| `XDG_STATE_HOME` | `~/.local/state` | `$XDG_STATE_HOME/<slug>` |
| `XDG_CACHE_HOME` | `~/.cache` | `$XDG_CACHE_HOME/<slug>` |

Active profile precedence runs highest to lowest: CLI `--profile` -> `<SLUG>_PROFILE` -> `HARNESS_PROFILE` -> `[profile].active` -> `"default"`.

## 3. `identity.toml` Keys

| Key | Type | Default | Constraint |
| :--- | :--- | :--- | :--- |
| `schema_version` | `string` | `"1.0"` | Must equal `"1.0"` |
| `framework.slug`, `cli_binary` | `string` | `"tqr"` | Matches `^[a-z][a-z0-9-]{1,23}$` |
| `framework.display_name` | `string` | `"TQR"` | Length `1..64` |
| `framework.env_prefix` | `string` | `"TQR"` | Matches `^[A-Z][A-Z0-9_]{1,23}$` |
| `framework.mode` | `string` | `"standard"` | `standard`, `independent-fork`, or `migrate-legacy` |
| `framework.pack_protocol` | `string` | `"harness-pack/v1"` | Brand-neutral wire baseline |
| `framework.accepted_protocols` | `list[str]` | `["harness-pack/v1", "harness-pack/v1.1", "<slug>-pack/v1"]` | Must include `"harness-pack/v1"`; `/v1` auto-accepts `/v1.1` |
| `framework.mcp_server_name` | `string` | `"<slug>-mcp"` | Reported in MCP `serverInfo.name` |
| `framework.hook_binary_name` | `string` | `"<slug>-hook"` | Invoked by host `hooks.json` |
| `framework.plugin_namespace` | `string` | Same as `slug` | Host adapter namespace label |

## 4. `config.toml` Sections and Forward Migration (`migrate_config_schema()`)

`tqr.installer.wizard.migrate_config_schema(raw)` upgrades `v2.0.0` configs forward-compatibly in memory so added defaults (such as `harness-pack/v1.1` acceptance, `plugins_dir`, or updated host adapter keys) validate without breaking older workstations.

### 4.1 `[profile]`, `[server]`, `[host_adapters]`, and `[secrets]`

| Section / Key | Default | Constraint |
| :--- | :--- | :--- |
| `profile.active` | `"default"` | `default`, `minimal`, or `legacy-ai` |
| `profile.preserve_legacy_ai`, `legacy_ai_read_only_guard` | `true` | Permanent `true`; `false` fails schema |
| `server.bind_host`, `server.port` | Loopback, `8010` | Strictly `ALLOWED_LOOPBACK_HOSTS`, port `1024..65535` (`legacy_coexistence_port = 8001`) |
| `host_adapters.enabled` | `["antigravity", "claude-code", "cursor"]` | Subset of `antigravity`, `claude-code`, `cursor`, `windsurf`, `codex`, `kilo` |
| `host_adapters.max_hook_chars` | `8000` | Range `256..8000` |
| `secrets.backend`, `secrets.secrets_refs` | `"env_file_0600"`, `["secrets/credentials.env"]` | Relative `^secrets/[A-Za-z0-9._-]+\.env$` only; `0700` dir / `0600` files |

### 4.2 `[paths]` WSL2 Policy

Hot-state keys (`umbrella_src_dir`, `core_dir`, `genesis_dir`, `packs_dir`, `config_dir`, `data_dir`, `state_dir`, `cache_dir`, `plugins_dir`, `skills_dir`, `rules_dir`, `workflows_dir`, `indexes_dir`, `packs_search_paths`, `default_pack_install_dir`) MUST sit on native POSIX filesystems (`ext4` on WSL2; `/mnt/<drive>` blocked). Cold archive `vaults_dir` accepts read-only `/mnt/<drive>` paths safely.

## 5. `packs.lock` Lifecycle States and `skills-lock.json`

Each `[[packs]]` table in `~/.config/<slug>/packs.lock` pins `name`, `tier`, `version`, `manifest_sha256`, and `state = "active" | "suspended" | "ignored"`:

* **`active` (default):** Loaded into `PackRegistry`, CLI, MCP, hooks, and host projections.
* **`suspended`:** Skipped cleanly by `PackRegistry(include_disabled=False)` (`0` load errors) while keeping sidecar files intact on disk for fast resumption.
* **`ignored`:** Permanently muted from discovery and auto-attachment recommendations until unignored.

`~/.local/share/<slug>/skills-lock.json` stores SHA-256 digests of every projected `SKILL.md`. `verify_skills_lock(data_dir)` runs inside `harness_doctor` to catch tampered or missing skill files immediately.

## 6. `conf.d/` Lexical Merge and `profiles/` Switching

`load_config()` deep-merges `conf.d/*.toml` alphabetically (`10-<os>-platform.toml`, `20-vaults.toml`, `50-team.toml`, `90-local.toml`), then applies `profiles/<active>.toml` (`default`, `minimal`, `legacy-ai`). Validate with `tqr config validate --json`.

## When Not to Edit `config.toml` Manually

Avoid hand-editing `identity.toml`, `packs.lock`, `skills-lock.json`, or `[paths]` when rebranding, toggling plugins, or moving storage directories. Use `tqr rebrand --to <slug>`, `tqr paths relocate <key> <dest>`, `tqr pack`, or `tqr-maintenance plugins` so preflight guards, digests, and `wal.jsonl` update atomically.
