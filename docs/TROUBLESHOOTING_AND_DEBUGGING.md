# Troubleshooting and Debugging Playbook (`v2.3.0`)

*Diataxis register: How-To Runbook.*

Use this symptom-first playbook to diagnose and resolve installation guards, Flat-XDG schema errors, pure-safe `tqr-core-rs` stdio worker loading, `packs.lock` lifecycle states, `skills-lock.json` tampering, `tqr-hook` v2 blocks, MCP resource issues, `agy` / `Kilo AI` adapter skew, port `:8010` conflicts, and generation rollbacks across Linux, WSL2, and macOS.

Start every debugging session with read-only inspection (`tqr doctor --json`, `tqr os status --json`, `TQR_LOG_LEVEL=DEBUG`), because blind edits destroy audit evidence needed for clean recovery.

## 1. Enable Verbose Diagnostics

```bash
TQR_LOG_LEVEL=DEBUG tqr doctor --json
TQR_LOG_LEVEL=DEBUG tqr config validate --json
TQR_FORCE_PY_KERNEL=1 tqr doctor --json
TQR_LOG_LEVEL=DEBUG tqr serve --port 8010 --log-level debug
```

## 2. Platform and Preflight Errors (Linux, WSL2, macOS)

### Symptom 2.1: WSL2 Preflight Blocks `/mnt/<drive>` Path

- **Root Cause:** `validate_wsl2_paths()` detected a Windows DrvFS 9P mount on a hot-state key (`config_dir`, `data_dir`, `state_dir`, `cache_dir`, `umbrella_src_dir`, or `packs_search_paths`). Running `control_plane.sqlite3` WAL files or atomic `os.replace()` flips over 9P causes lock contention.
- **Fix:** Keep all hot-state directories on native Linux `ext4` (`$HOME`). Use `/mnt/<drive>` strictly on `vaults_dir` for cold read-only archives, then verify with `tqr config validate --json`.

### Symptom 2.2: macOS APFS Collision, `/etc` Block, or Headless Keychain Prompt

- **Root Cause:** Mixed-case sibling folder on APFS, `/etc` target, or locked Keychain over SSH.
- **Fix:** Use strictly lowercase slugs (`^[a-z][a-z0-9-]{1,23}$`), keep all paths under `$HOME`, and set `tqr config set secrets.backend env_file_0600` (`chmod 700 secrets && chmod 600 secrets/*.env`).

## 3. Pack Discovery, `packs.lock` States, and `skills-lock.json`

### Symptom 3.1: Installed Pack or External Sidecar Plugin Missing from `tqr pack list`

- **Root Cause:** The entry is set to `state = "suspended"` or `"ignored"` in `packs.lock`, `pack.toml` SHA-256 drifted from `manifest_sha256`, `pack_protocol` falls outside `accepted_protocols`, or `entry_module` raised an import error.
- **Fix:** Inspect `tqr doctor --json` (`packs_discovery.load_errors`), check `registry.list_pack_states()` or `tqr-maintenance plugins inspect --json`, resume paused plugins (`tqr-maintenance plugins resume <id>`), or refresh digests (`tqr pack update --dry-run`).

### Symptom 3.2: `harness_doctor` Reports `skills-lock.json` Tampered or Missing

- **Root Cause:** A projected file under `~/.local/share/<slug>/skills/*/SKILL.md` was edited or deleted directly instead of updating the source pack and running `tqr adapt`.
- **Fix:** Re-project clean skills from source packs and reseal SHA-256 hashes with `tqr adapt --dry-run --json` followed by `tqr adapt --json`.

## 4. `tqr-hook` v2, Host Adapters (`agy` & `Kilo AI`), and `tqr-core-rs` Stdio Worker

### Symptom 4.1: `tqr-hook` Blocks Unexpectedly or Truncates Output

- **Root Cause:** One of the 6 gated events (`UserPromptSubmit`, `PreInvocation`, `PreToolUse`, `SubagentStart`, `TaskCompleted`, `Stop`) hit a Gate-0 violation (such as `RULE_10_INLINE_PYTHON_C` or `BERNSTEIN_WRITE_LOCK_CONFLICT`), or combined payload exceeded `8000` characters (`MAX_HOOK_OUTPUT_CHARS`).
- **Fix:** Run `printf '{"text":"sample"}' | tqr-hook --event PreToolUse --verbose`, inspect `violations[]`, keep dynamic messages compact, and verify via `POST /api/v1/control-plane/hooks/simulate` on `<loopback>:8010`.

### Symptom 4.2: Native `agy 1.6.4+` Plugin Hooks Not Firing, Validation Warnings, or Stale Legacy Rules

- **Root Cause:** `hooks.json` was nested inside `hooks/hooks.json` instead of the plugin root (`<plugin_dir>/hooks.json`), a skill frontmatter `name:` drifted from its folder slug or exceeded `24,000` bytes, or `agy` was launched with `cwd` inside preserved `~/.ai` (auto-loading legacy `GEMINI.md` as a CWD rule).
- **Fix:** Regenerate via `tqr adapt --host antigravity --json` (or `tqr update --apply --with-live-hosts --json`), run `agy plugin validate --strict ~/.gemini/config/plugins/tqr` (must report `0` errors, `0` warnings), launch `agy` from `~/src/tqr` or your active project root, and use `tqr-maintenance agy {audit,rollback}` whenever live host rollback is required.

### Symptom 4.3: `tqr-core-rs` Not Loaded (`kernel_backend: "python"`)

- **Root Cause:** `tqr-core-rs` is not built or sits outside standard search paths (`TQR_RUST_BIN_PATH`, `<SLUG>_CACHE_DIR/native`, `~/.cache/tqr/native`, `~/.local/bin`, `/usr/local/bin`, `rust/tqr_core_rs/target/release`).
- **Fix:** Run `cargo build --release` inside `rust/tqr_core_rs/` or set `TQR_RUST_BIN_PATH`. Pure-Python fallback stays 100% bit-identical when Rust is omitted.

## 5. MCP `stdio`, HTTP `/mcp`, and `:8010` Port Conflicts

### Symptom 5.1: MCP Client Disconnects or Receives `-32700` / `-32602`

- **Root Cause:** Non-JSON debug text written to `stdout` broke newline-delimited JSON-RPC 2.0, or a client requested an unknown `tqr://` resource URI.
- **Fix:** Route custom pack logs strictly to `stderr`. Verify handshake cleanly:
  ```bash
  printf '%s\n%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' \
    '{"jsonrpc":"2.0","id":2,"method":"resources/list"}' \
    | tqr-mcp
  ```

### Symptom 5.2: Port `8010` Busy or Non-Loopback Refused

- **Fix:** Choose an alternate loopback port (`tqr serve --port 8012`), leaving port `8001` reserved for legacy coexistence. Keep `server.bind_host` on loopback unless deploying behind an authenticated reverse proxy with `--allow-non-loopback`.

## 6. WAL, Merkle Rollback, and `publish-audit --strict`

- **Rollback Recovery:** Run `tqr os status --json`, preview `tqr os rollback --dry-run --json`, and restore with `tqr os rollback --to gen-0001`. Never delete `wal.jsonl`, `control_plane.sqlite3`, or `install-receipt.json` manually.
- **`publish-audit --strict --require-allowlist --require-receipt` Failures:** Fix `ALLOW-003` by registering intended public files in `PUBLISH_ALLOWLIST.toml`; fix `SEC-*` by moving secrets to `0600` `.env`; fix `LANG-001` / `PRIV-TOKEN` / `PRIV-PATH` by using English and neutral synthetic identifiers (`atlas`, `acme-diagnostics`); fix `CLEAN-002` by removing static pack imports; fix `DOC-001` by stripping raw HTML script tags.

## When Not to Manually Delete `~/.local/state/<slug>/`

Never run `rm -rf` on `~/.local/state/<slug>/`, `control_plane.sqlite3`, `wal.jsonl`, or `install-receipt.json` before running `tqr os backup`. Recover cleanly through `tqr os rollback` or `install.py --rollback`.
