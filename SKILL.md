---
name: tqr-core
description: Install, configure, validate, rebrand, and operate the white-label zero-domain TQR Core AI agent harness microkernel, Flat-XDG config hub, harness-pack/v1.1 pluggy SDK, OKF/QUIPU/QLOOM/TOON/Gate-0 governance protocols, 15-event hook runner, composable JSON-RPC 2.0 MCP server, and bidirectional loopback OS Workbench. Use when bootstrapping a harness workspace, validating Flat-XDG configs, mounting external packs, running transactional generation rollbacks, or enforcing the 5-layer zero-leakage publish audit.
license: MIT
---

# `tqr-core` Agent Skill (`v2.3.0`)

Use `tqr-core` to run a white-label, zero-domain AI agent microkernel across Linux, WSL2, and macOS. Core keeps domain logic out of the kernel repository, so teams attach domain commands, MCP tools, HTTP routers, and workflows exclusively through `harness-pack/v1` packs.

## Prerequisites and Setup

Confirm Python `3.11+` and Git before bootstrapping. Core requires only `pluggy>=1.5.0` at runtime, while optional extras enable JSON Schema validation (`[schema]`), the FastAPI OS Workbench (`[server]`), YAML parsing (`[yaml]`), and TOML writing (`[toml-write]`).

```bash
# Editable install with full optional tooling
python3 -m pip install -e ".[all]"

# Optional Pure Safe Rust kernel tests (pure-Python fallback activates automatically without cargo)
cargo test --manifest-path rust/tqr_core_rs/Cargo.toml

# Preview the 7-step installer with zero disk mutations
python3 install.py --non-interactive --preset recommended --no-modify-path --dry-run

# Verify installation health and Flat-XDG schema compliance
tqr doctor --json
```

Connect MCP hosts such as Antigravity, Claude Code, Cursor, Windsurf, Codex, or Kilo over stdio by running `tqr-mcp` (or `tqr mcp`). To inspect active tools before connecting a client, run `tqr-mcp --list-tools`.

## When to Use

- Bootstrapping or reconfiguring a Flat-XDG workspace (`~/.config/<slug>/`, `~/.local/{share,state}/<slug>/`, `~/.cache/<slug>/`) with transactional rollback receipts.

- Discovering, linking, or auditing `harness-pack/v1.1` batteries, public packs, or local private packs across all 24 `HarnessPackSpec` contracts and `PackGateway`.

- Running Gate-0 text scans, enforcing the `8000`-character hook ceiling (`tqr-hook`), verifying QUIPU SHA-256 attestations, or validating QLOOM Kahn DAG and Bernstein write-set disjointness.

- Executing Day-2 path relocations (`tqr paths relocate`), white-label slug rebrands (`tqr rebrand`), profile switches (`tqr os switch-profile`), or atomic generation rollbacks (`tqr os rollback`).

- Gating a public release with the 5-layer zero-leakage `tqr publish-audit --strict` firewall.

## When Not to Use

- Building a throwaway single-file script or local experiment that never separates public core code from private domains.
- Storing domain-specific prompts, proprietary API connectors, or private data registers inside `tqr-core` itself (author an external `harness-pack/v1` pack instead).
- Replacing a remote distributed scheduler or public multi-tenant web application (core binds strictly to the loopback interface by default).

## Task Routing and Ordered Workflow

Load [docs/SPECIFICATION.md](docs/SPECIFICATION.md) for normative contracts, [docs/CONFIGURATION_REFERENCE.md](docs/CONFIGURATION_REFERENCE.md) for TOML keys and environment overrides, [docs/CLI_MCP_AND_OS_API_REFERENCE.md](docs/CLI_MCP_AND_OS_API_REFERENCE.md) for full schemas, or [docs/TROUBLESHOOTING_AND_DEBUGGING.md](docs/TROUBLESHOOTING_AND_DEBUGGING.md) for failure remediation.

### Setup, Config, and Pack Operations

| Task | Primary Tool | Ordered Action |
| :--- | :--- | :--- |
| **Bootstrap Workspace** | `install.py --dry-run` / `tqr configure` | Run preflight, preview plan, commit `gen-0001` |
| **Health Diagnostics** | `tqr doctor --json` / `harness_doctor` | Check Flat-XDG, schema, kernel, packs |
| **Read & Edit Config** | `tqr config show\|get\|set\|validate` | Query merged settings via `config_inspect`, preview edits |

| Task | Primary Tool | Ordered Action |
| :--- | :--- | :--- |
| **Manage Batteries** | `tqr battery list\|enable\|disable` | Toggle strictly the 12 public-safe starter modules |
| **Manage Packs** | `tqr pack list\|add\|link\|unlink\|update` | Validate `pack.toml`, update local `packs.lock` |
| **Relocate & Rebrand** | `tqr paths relocate` / `tqr rebrand` | Preview `--dry-run`, check guards, migrate atomically |

### Lifecycle, Governance, and Runtime Operations

| Task | Primary Tool | Ordered Action |
| :--- | :--- | :--- |
| **Generations & Profiles** | `tqr os status\|update\|backup\|rollback` | Stage `tmp-gen-NNNN`, check Merkle, flip `current` |
| **Sync Host Adapters** | `tqr adapt --dry-run` / `adapt_hosts()` | Span-merge MCP configs and `<= 8000`-char hooks |
| **Governance Gates** | `tqr gate0` / `tqr-hook` / `gate0_check` | Scan text, evaluate pack rules, cap output |

| Task | Primary Tool | Ordered Action |
| :--- | :--- | :--- |
| **Triad Verification** | `quipu_verify` / `qloom_verify` | Check SHA-256 chains, OKF separation, waves |
| **OS Workbench** | `tqr serve --port 8010` / `create_app()` | Serve loopback `/health`, `/os`, `/mcp`, `/api/v1/*` |
| **Publication Firewall** | `tqr publish-audit --strict . --json` | Enforce all 5 zero-leakage layers before commits |

## Critical Rules for AI Agents

1. **Preview every mutation with `--dry-run` first:** Run `--dry-run` before committing `install.py`, `config set`, `pack link`, `paths relocate`, `rebrand`, `os update`, `os rollback`, or `os switch-profile`, because dry-run compiles the full `ExecutionPlan` with zero disk writes.

2. **Preserve zero-domain core purity:** Never import `harness_pack_*` or `tqr_pack_*` statically inside `tqr-core`, and never add private domain names, Cyrillic text, or personal home paths to core files.

3. **Honor the `8000`-character hook ceiling:** Every `tqr-hook` emission and host hook manifest MUST stay at or under `8000` characters via `enforce_hook_budget()`.

4. **Never delete or mutate legacy workspaces:** Keep `profile.preserve_legacy_ai = true` at all times; `TransactionEngine` raises `LegacyImmutabilityError` if any action targets a guarded legacy path.

5. **Respect WSL2 DrvFS and macOS APFS guards:** Keep hot state (`config_dir`, `data_dir`, `state_dir`, `cache_dir`, source repos) on native Linux `ext4` under WSL2; restrict `/mnt/<drive>` paths strictly to cold read-only `vaults_dir`. Keep brand slugs lowercase (`^[a-z][a-z0-9-]{1,23}$`) and never touch `/etc` on macOS.

6. **Bind the OS server to loopback only:** Run `tqr serve` on the loopback interface (default port `8010`) so the server coexists beside legacy services on port `8001` without network exposure.

7. **Keep `author != verifier` strict:** OKF validation rejects any document where `generated.by` matches `verified.by`. Run verification checks independently before marking work complete.

8. **Run `tqr publish-audit --strict . --json` before publishing:** Never skip the 5-layer firewall, because it catches allowlist drift, high-entropy credentials, SHA-256 private-identifier digests, Cyrillic characters, static pack imports, and unsafe Markdown tags.

## Failure Diagnostics and Exit Codes

### CLI and Installer Exit Codes

| Surface | Exit Code | Root Cause | Fix |
| :--- | :-: | :--- | :--- |
| `tqr` CLI | `0` | Command succeeded | None |
| `tqr` CLI | `1` | Validation, schema, Gate-0, audit, or tx error | Inspect JSON `errors` or `findings`, fix input, retry |
| `tqr-installer` | `1` | Preflight block or rolled-back transaction | Move hot state to `ext4` or fix APFS collision |
| `tqr-installer` | `2` | Invalid flag, unknown battery, or bad preset TOML | Fix flags and pick strictly from the 12 starter batteries |

### Hook, MCP, and Lifecycle Errors

| Surface | Code / Exception | Root Cause | Fix |
| :--- | :--- | :--- | :--- |
| `tqr-hook` | `1` / `2` | Bad stdin JSON (`1`) or `--fail-closed` denial (`2`) | Fix JSON or scrub flagged pattern |
| `tqr-mcp` | `-32700` / `-32600` | Bad JSON or invalid JSON-RPC 2.0 envelope | Send newline-delimited JSON-RPC `2.0` |
| `tqr-mcp` | `-32601` / `-32602` | Unknown method, unknown tool, or bad params | Call `tools/list`, pass object `arguments` |
| Lifecycle | `LegacyImmutabilityError` | Action targeted guarded `legacy_ai_path` | Remove legacy targets from plan |
| Lifecycle | `TransactionFailureError` | Staged step or doctor check failed | Read `error`; pre-tx disk stayed intact |

## Output Contract

When operating `tqr-core` for a user or downstream agent:
1. Pass `--json` on diagnostic and audit commands (`tqr doctor --json`, `tqr config validate --json`, `tqr publish-audit --strict . --json`) so downstream checks parse deterministic fields.
2. Report the active `slug`, `active_profile`, `current_generation`, `kernel` backend (`rust` or `python`), and exact `passed` status of `publish-audit` or `doctor`.

## Limitations

- SHA-256 generation Merkle roots and QUIPU digests detect accidental or unauthenticated tampering; however, they do not provide asymmetric sender signatures without an external signing layer.
- FastAPI (`tqr serve`) and `jsonschema` Draft 2020-12 validation require installing optional extras (`tqr-core[server]` and `tqr-core[schema]`). Without `[schema]`, `validate_config_dir()` falls back to built-in pure-Python invariant checks.
- Compiled Rust acceleration uses the pure-safe `tqr-core-rs --serve-stdio` worker binary (`TQR_RUST_BIN_PATH`, cache, or `target/{release,debug}`) or a `tqr_core_rs` module binding; otherwise `get_kernel()` executes the behaviorally identical pure-Python stdlib kernel automatically.
