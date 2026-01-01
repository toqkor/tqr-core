# Cross-Repo Troubleshooting and Debugging Playbook

*Diataxis register: How-To Diagnostic Playbook.*

Use this playbook to diagnose and fix configuration, shim, platform, hook-budget, `skills-lock.json`, pack-discovery, 6-state service health, evolutionary shock-governor blocks, external plugin, CI drift, WAL, and rollback errors across the 36-repo TQR umbrella workspace.

Guessing at broken symlinks or deleting state folders destroys recovery evidence. Always run read-only diagnostics (`tqr doctor --services --json`, `tqr services status --json`, `tqr audit-log verify --json`, `tqr evolve status --json`, and `tqr-maintenance drift --json`) first, isolate the failing layer, and preview every fix with `--dry-run`.

---

## 1. First-Response Triage (`tqr doctor --services`, Shims, and 8-Vector Drift)

Run this read-only baseline first without mutating disk.

```bash
ls -la ~/.local/bin/tqr ~/.local/bin/tqr-mcp ~/.local/bin/tqr-hook ~/.local/bin/tqr-maintenance
tqr doctor --services --json
tqr services status --json
tqr audit-log verify --json
tqr evolve status --json
tqr config validate --json
tqr os status --json
tqr plugin list --json
tqr-maintenance drift --json
```

| Doctor Check | Healthy Signal | Failing Signal Meaning |
| :--- | :--- | :--- |
| `flat_xdg_config_dir` | `present` | Missing or unreadable `~/.config/<slug>/` |
| `config_schema_validation` | `errors: []` | `identity.toml` or `config.toml` broke Draft 2020-12 rules |
| `dual_kernel` | `rust` (`tqr-core-rs --serve-stdio`) or `python-fallback` | Corrupted local worker binary or mismatched ABI/protocol version |
| `wire_protocol` | `"harness-pack/v1"` (`v1.1` accepted) | Unsupported protocol header in `identity.toml` |

Verify the remaining integrity checks before debugging individual packs, external plugins, or host adapters.

| Doctor Check | Healthy Signal | Failing Signal Meaning |
| :--- | :--- | :--- |
| `hook_budget_ceiling` | `max_hook_chars <= 8000` | Config exceeds `8000`-character hook cap |
| `legacy_ai_preservation` | `preserve_legacy_ai: true` | Legacy read-only guard tampered or unset |
| `skills_lock_integrity` | `tampered: []`, `missing: []` | Projected `SKILL.md` drifted from `skills-lock.json` SHA-256 |
| `packs_discovery` | `load_errors: []` | Invalid `pack.toml`, protocol mismatch, or SHA-256 lock error |

---

## 2. Hook Budget Overflow (`> 8000` Characters) and Host Adapters (`agy` & `Kilo AI`)

* **Symptom:** `tqr doctor --json` fails `hook_budget_ceiling`, `agy` ignores hooks, or `tqr-hook` returns `"truncated": true`.
* **Root Cause:** Hook output exceeded `MAX_HOOK_OUTPUT_CHARS = 8000`, `agy` plugin `hooks.json` was placed inside a nested `hooks/` subdirectory instead of the plugin root (`plugins/<slug>/hooks.json`), or `.kilocode/hooks.json` exceeded `8000` characters.
* **Diagnostic and Fix:**

```bash
tqr config get host_adapters.max_hook_chars
printf '{"hook_event_name":"PreToolUse","tool_name":"run_command","payload":"ok"}' | tqr-hook --json
tqr adapt --dry-run --json
tqr-maintenance heal --dry-run --json
```

Verify that every native `agy` bundle places `hooks.json` directly beside `plugin.json` (`<plugin_dir>/hooks.json`), never inside `<plugin_dir>/hooks/hooks.json`.

---

## 3. WSL2 `/mnt/<drive>` DrvFS and macOS APFS Guards

* **Symptom:** `install.py` or `tqr paths relocate` rejects a path under `/mnt/c/...`, reports an APFS case collision (`TQR` versus `tqr`), blocks `/etc`, or fails macOS Keychain lookup over SSH.
* **Root Cause:** Windows DrvFS breaks POSIX `0600` modes and SQLite WAL locks (`control_plane.sqlite3`); APFS treats mixed-case names as collisions; macOS upgrades erase `/etc` edits.
* **Fix:** Keep every hot-state directory on native Linux `ext4` (`~/src/tqr`, `~/.config/tqr`, `~/.local/{share,state}/tqr`), confining `/mnt/<drive>` strictly to cold archive `vaults_dir`. On macOS, use canonical lowercase slugs and switch headless SSH sessions to `0600` files:

```bash
tqr paths relocate vaults_dir /mnt/d/cold-archives --dry-run
tqr config set secrets.backend env_file_0600
chmod 0700 ~/.config/tqr/secrets && chmod 0600 ~/.config/tqr/secrets/*.env
```

---

## 4. Pack Discovery, External Plugin States, and 36-Repo CI Drift Gate

* **Symptom:** A pack or external plugin is missing from `tqr pack list`, `packs_discovery.load_errors` reports a SHA-256 mismatch, or `python3 ci/run_ci_drift_gate.py --json` fails genome drift, `ConformanceBench v2`, or `publish-audit --strict`.
* **Root Cause:** The pack or plugin is set to `state = "suspended"` or `state = "ignored"` in `packs.lock`, drifted from `manifest_sha256`, or modified `tqr-core` contracts without recompiling `tqr-genesis/genome/*.json`.
* **Diagnostic and Fix:**

```bash
tqr-maintenance plugins inspect --json
tqr-maintenance drift --json
tqr-maintenance heal --dry-run --json
python3 ci/run_ci_drift_gate.py --json
```

Resume a paused plugin via `tqr-maintenance plugins resume <plugin_id>`, or restore an ignored plugin with `tqr-maintenance plugins unignore <plugin_id>`. When `publish-audit --strict` fails on a public repository, inspect `findings[].layer`, scrub leaked tokens or personal paths, refresh `PUBLISH_ALLOWLIST.toml` and `PUBLISH_RECEIPT.json`, and re-run the drift gate.

---

## 5. WAL Corruption, Merkle Mismatch, and Atomic Rollback

* **Symptom:** `tqr os rollback` aborts with `Refusing rollback to corrupted generation`, `verify_wal_chain()` reports a hash break, or `tqr-maintenance heal` triggers automatic rollback after post-heal verification fails.
* **Root Cause:** Manual edits inside `~/.local/state/tqr/generations/gen-NNNN/` or `wal.jsonl` broke SHA-256 chain links or binary Merkle roots.
* **Recovery Sequence:**

```bash
tqr os status --json
readlink ~/.local/state/tqr/current
tqr os rollback --dry-run --json
tqr os rollback --to gen-0001
tqr doctor --json
```

Remove orphan `tmp-gen-*` folders only when no `tqr` process runs, keeping committed `gen-NNNN` directories intact.

---

## 6. Port Collisions, Legacy Guard, Dual-Kernel, and Read-Only Vaults

| Issue | Diagnostic Command | Verified Fix |
| :--- | :--- | :--- |
| **Port `8010` busy** | `tqr config get server.port` | Serve on an alternate loopback port (`tqr serve --port 8012`); keep legacy on `8001` |
| **`LegacyImmutabilityError`** | Inspect blocked path | Expected guard protecting `~/.ai`; write modular state to `~/.config/tqr/` or `~/.local/share/tqr/vaults/kaizen/` |
| **FTS5 vault returns empty hits** | `tqr vault status --json` | Verify `conf.d/*vault*.toml` (e.g. `20-vaults.toml`) or standalone `indexes_dir`; `VaultMountService` always uses `mode=ro&immutable=1` with 0 symlinks into `~/.ai/` |

Confirm toolchain fallback and shim path issues with the two checks below.

| Issue | Diagnostic Command | Verified Fix |
| :--- | :--- | :--- |
| **Rust `tqr-core-rs` binary not found** | `tqr doctor --json` (`dual_kernel`) | Build `cargo build --release` in `rust/tqr_core_rs` or set `TQR_RUST_BIN_PATH`; pure-Python fallback works identically |

---

## 7. Service Supervision, Observability DBs and Evolutionary Shock Governor Blocks

* **Broken monitored service (`state = "broken"`):** Run `tqr services status --json` and `tqr logs search "<service_id>" --json`, preview transactional recovery with `tqr doctor --services --repair --dry-run --json`, then apply with `tqr services repair --apply --json`. Failed post-repair probes roll back automatically to the previous `gen-NNNN`.
* **Audit hash-chain tamper warning (`valid: false`):** Run `tqr audit-log verify --json` and export evidence via `tqr audit-log export --format jsonl` before investigating unauthorized writes inside `~/.local/state/<slug>/observability/audit.sqlite3`.
* **`EVOLUTION_SALTATION_BLOCKED` during `tqr plugin update`:** The candidate plugin removed or narrowed a public contract allele beyond the mutation shock ceiling (`max_shock_index = 0.25`). Inspect `canalization_recipes` from `tqr evolve simulate <source> --json`, refactor into a 3-phase `EXPAND_ADDITIVE -> MIGRATE_SYMBIONTS -> CONTRACT_LEGACY` wave (`plan_coevolution_waves()`), or pass `--force` only after explicit human review.
* **`EVOLUTION_EPISTASIS_BLOCKED` during `tqr plugin install` / `update`:** The candidate collides with a sibling plugin or attempts to hijack a reserved core CLI command, MCP tool, or `tqr://` URI. Run `tqr evolve epistasis --json` and rename the conflicting pack surface (core hijacks remain blocked even with `--force`).
* **End-to-end verification:** Run `python3 ci/run_ecosystem_matrix_gate.py --json` (`4/4` regimes) to prove zero regressions across bare core, single-plugin isolation, `work-clean` public fleet, and full local runtime composition.

Read [OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md](OBSERVABILITY_SELF_HEALING_AND_EVOLUTION_GUIDE.md), [ARCHITECTURE_ATLAS.md](ARCHITECTURE_ATLAS.md), [INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md](INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md), [MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md](MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md), or [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for full runbooks.
| **Command `tqr-maintenance` missing** | `ls -la ~/.local/bin/tqr-maintenance` | Re-run `tqr adapt --dry-run` or invoke `tqr maintenance <cmd>` directly |

Read [INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md](INSTALLATION_UPGRADE_AND_AGY_MIGRATION_GUIDE.md) for `tqr update`, `agy plugin validate --strict`, CWD directory-rule hygiene, and `tqr-maintenance agy rollback`, [MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md](MULTI_MACHINE_PRIVATE_GATEWAY_AND_COMPUTE_GUIDE.md) for `home-private`/`work-clean` profiles and compute/container troubleshooting, or [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for automated 8-vector healing and SemVer recovery workflows.

---

## When NOT to Perform Manual State Repairs

Never run `rm -rf` on `~/.local/state/<slug>/`, `control_plane.sqlite3`, `wal.jsonl`, or `install-receipt.json` before taking a backup (`tqr os backup`). Never disable `preserve_legacy_ai = true` or mutate `~/.ai` to fix modular `tqr` settings.
