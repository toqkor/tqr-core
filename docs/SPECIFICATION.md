# `tqr-core` Normative Architecture and Protocol Specification (`v2.3.0`)

*Diataxis register: Reference Specification.*

- **Status and Version:** Normative Technical Specification (`v2.3.0`)
- **Runtime:** Python `3.11+` (`67` allowlisted `src/tqr/` files, `pluggy>=1.5.0` sole required dependency); optional Pure Safe Rust (`#![forbid(unsafe_code)]`) `tqr-core-rs` (`rlib` + stdio binary, `12` algorithms, `0` C-ABI/FFI exports, `0` `ctypes`)
- **Contracts:** `harness-pack/v1` & `harness-pack/v1.1` (`HOOKSPEC_NAMESPACE = "harness_pack_v1"`, `24` `@hookspec`), MCP `2025-03-26` (`20` core tools + `13` `tqr://` resources), `MAX_HOOK_OUTPUT_CHARS = 8000`, `15` hook events / `18` capabilities, `76` CLI cmds, `76` core REST routes (`91` handlers, `14` views), loopback port `8010`

## 1. Abstract, Normative Language, and Conformance Profiles

This specification defines the white-label identity model, Flat-XDG directory layout, `harness-pack/v1` / `harness-pack/v1.1` wire contracts, 24 `HarnessPackSpec` hooks and `PackGateway`, pure-safe `tqr-core-rs` (`--serve-stdio`) / Python dual-kernel algorithms, governance engines, read-only FTS5 vaults, Knowledge Palace v2, bidirectional `agy <-> tqr` OS control plane, JSON-RPC 2.0 MCP tool and resource envelopes, 15-event hook ABI, runtime plugin state machine, transactional generation FSM, and EARS invariants for `tqr-core v2.3.0`.

Capitalized requirement keywords follow BCP 14 (RFC 2119 and RFC 8174): "**MUST**", "**REQUIRED**", "**SHALL**", "**SHOULD**", "**MAY**", plus their negated forms ("**MUST NOT**", "**SHALL NOT**", "**SHOULD NOT**"). Architectural rationale lives separately in [ARCHITECTURE.md](ARCHITECTURE.md).

### 1.1 Conformance Profiles

| Profile | Scope | Mandatory Capabilities |
| :--- | :--- | :--- |
| **Profile A** | **Identity & Flat-XDG** | `BrandProfile` validation, flat XDG, `conf.d/` merge, `profiles/`, `migrate_config_schema()`, Draft 2020-12 schema |
| **Profile B** | **Pack SDK v1.1 & Dual-Kernel** | Profile A plus 24 `@hookspec` contracts (`PackGateway`), `PackInfo` lock, `PackRegistry` (`active\|suspended\|ignored`), pure-safe `tqr-core-rs` + Python parity |
| **Profile C** | **Protocols, Vaults & Lifecycle** | Profile B plus `OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, `Gate-0`, `VaultMountService` (`mode=ro&immutable=1`), `PalaceGraph` v2, `TransactionEngine`, `publish-audit` |
| **Profile D** | **Composable Runtime & Hosts** | Profile C plus `76` core CLI cmds, 7-step installer (`agy` + `Kilo AI`), `20`-tool + `13`-resource MCP (`skills-lock.json`), `15`-event/`18`-cap hooks, `76` REST routes (`14` views) |

## 2. White-Label `BrandProfile` and Flat-XDG Specification

### 2.1 Core Brand Identity Fields (`tqr.identity`)

| Field | Pattern / Allowed Values | Default | Rule |
| :--- | :--- | :--- | :--- |
| `slug` | `^[a-z][a-z0-9-]{1,23}$` | `"tqr"` | Lowercase ASCII (`2..24` chars), APFS-safe |
| `display_name` | Length `1..64` | `"TQR"` | UI, OpenAPI, and diagnostic title |
| `cli_binary` | `^[a-z][a-z0-9-]{1,23}$` | Matches `slug` | Executable CLI shim name |
| `env_prefix` | `^[A-Z][A-Z0-9_]{1,23}$` | Upper snake `slug` | Prefix for `<SLUG>_*` env vars |
| `mode` | `standard`, `independent-fork`, `migrate-legacy` | `"standard"` | Workspace evolution mode |
| `pack_protocol` | Const `"harness-pack/v1"` | `"harness-pack/v1"` | MUST stay brand-neutral |
| `accepted_protocols` | `^[a-z][a-z0-9-]+/v[0-9]+(\.[0-9]+)?$` | `harness-pack/v1`, `harness-pack/v1.1`, `<slug>-pack/v1` | MUST include `harness-pack/v1`; `/v1` auto-accepts `/v1.1` |

### 2.2 Flat Single-Level XDG Resolution (`tqr.config`)

Implementations MUST resolve XDG roots with zero double-nested brand folders.

| XDG Root | Precedence | Default Path |
| :--- | :--- | :--- |
| `config_dir` | `<SLUG>_CONFIG_DIR` -> `HARNESS_CONFIG_DIR` -> `$XDG_CONFIG_HOME/<slug>` | `~/.config/<slug>` |
| `data_dir` | `$XDG_DATA_HOME/<slug>` or `paths.data_dir` | `~/.local/share/<slug>` |
| `state_dir` | `$XDG_STATE_HOME/<slug>` or `paths.state_dir` | `~/.local/state/<slug>` |
| `cache_dir` | `$XDG_CACHE_HOME/<slug>` or `paths.cache_dir` | `~/.cache/<slug>` |

## 3. Evolvable `harness-pack/v1.1` Protocol, 24 `@hookspec` Contracts, and Plugin States

Core MUST NOT import external packs statically. `PackRegistry.discover(config)` loads plugins from PEP 621 entry points (`harness.packs.v1`, `<slug>.packs.v1`), `config.packs_search_paths`, `config.plugins_dir` (`~/.local/share/<slug>/plugins/*/pack.toml`), and `<umbrella_src_dir>/<slug>-maintenance/pack.toml`.

`PackRegistry` verifies `pack.toml` SHA-256 digests against `packs.lock` using `hmac.compare_digest()` and enforces per-pack `state` (`"active"`, `"suspended"`, or `"ignored"`). When `include_disabled=False` and `state in {"suspended", "ignored"}`, discovery MUST skip loading cleanly with zero `load_errors`. When `tier == "private"`, `PackInfo` locks `private_quarantined = True` and raises `ValueError` if `allow_public_release = True`.

### 3.1 Foundational `v1` Hooks (`1` to `10`)

| # | Hook Method | Return Type | Core Consumer |
| :-: | :--- | :--- | :--- |
| 1 | `register_cli_commands(subparsers)` | `list[str] \| None` | `tqr.cli.main.build_parser()` |
| 2 | `register_mcp_tools()` | `list[dict] \| None` | `McpServer` (core tools stay immutable) |
| 3 | `register_fastapi_routers()` | `list[Any] \| None` | Mounted at `/api/v1/packs/<pack>/*` |
| 4 | `register_workbench_views()` | `list[dict] \| None` | `collect_workbench_views()` with XSS guards |
| 5 | `register_gate0_rules()` | `list[Any] \| None` | `tqr-hook`, `tqr gate0`, and MCP `gate0_check` |
| 6 | `register_host_assets()` | `dict \| None` | `tqr adapt` (`agy`, `kilo`, siblings; `<= 8000c` hooks) |
| 7 | `register_palace_wings()` | `list[dict] \| None` | `PalaceGraph` & `/api/v1/palace/*` |
| 8 | `register_factory_lines()` | `list[dict] \| None` | `/api/v1/factory/lines` |
| 9 | `register_workflows()` | `list[dict] \| None` | `/api/v1/workflows` |
| 10 | `register_data_vaults()` | `list[dict] \| None` | `VaultMountService` (`mode=ro&immutable=1`) |

### 3.2 Additive `v1.1` and Extension Hooks (`11` to `24`)

| # | Hook Method | Return Type | Core Consumer |
| :-: | :--- | :--- | :--- |
| 11 | `register_agents()` | `list[dict] \| None` | `/api/v1/os/workforce/summary`, `tqr://agents`, `.kilocodemodes` |
| 12 | `register_skill_chains()` | `list[dict] \| None` | `skill_chain_planner` capability & `tqr://skill-chains` |
| 13 | `register_pretool_middleware()` | `list[Any] \| None` | `tqr-hook` v2 PreToolUse middleware pipeline |
| 14 | `register_posttool_verifiers()` | `list[Any] \| None` | `tqr-hook` v2 PostToolUse syntax & invariant verifiers |
| 15 | `register_security_profiles()` | `list[dict] \| None` | Gate-0 & security-gate posture enforcement |
| 16 | `register_command_advisor()` | `list[dict] \| None` | `exec_compact_hint` & `tqr advise` curated recipes |
| 17 | `register_org_topology()` | `list[dict] \| None` | Enterprise council, guild, and READ_ONLY veto roles |
| 18 | `register_mcp_resources()` | `list[dict] \| None` | `McpServer` `resources/list` & `resources/read` |
| 19 | `register_context_codecs()` | `list[dict] \| None` | `PackGateway` opaque context codecs & `gateway_codecs` |
| 20 | `register_workbench_assets()` | `dict \| None` | Priority-enqueued Workbench CSS & ES6 module scripts |
| 21 | `register_audit_extensions()` | `dict \| None` | Additive `publish-audit` rules and extension blocks |
| 22 | `register_plugin_lifecycle()` | `dict \| None` | `on_install`, `on_activate`, `on_update`, `on_deactivate`, `on_uninstall` |
| 23 | `register_monitored_services()` | `list[dict] \| None` | `ServiceSupervisor` probes and self-healing repair hooks |
| 24 | `register_evolution_policies()` | `list[dict] \| None` | `EvolutionGovernor` homeostasis & epistasis policies |

## 4. Dual-Kernel Primitives (`tqr.kernel` and `tqr-core-rs`)

Both `tqr-core-rs` (`#![forbid(unsafe_code)]`, `rlib` + `--serve-stdio` binary, protocol `v1`, ABI `v2`, zero external crates, `0` C-ABI/FFI exports) and `FallbackPythonKernel` satisfy `KernelBackend` bit-for-bit across all 12 primitives (`scan_bytes`, `sha256_hex`, `merkle_root`, `kahn_toposort`, `rrf_score`, `fast_search_bytes`, `palace_ppr`, `pulse_rollup`, `palace_subset`, `palace_fsrs`, `redact_pii`, `symbol_extract`). `TQR_FORCE_PY_KERNEL=1` forces pure-Python fallback deterministically; `TQR_RUST_BIN_PATH` overrides binary discovery.

| Primitive | Stdio Opcode | Normative Behavior |
| :--- | :---: | :--- |
| `scan_bytes` | `1` | Skip empty needles; emit 1-based lines sorted by `(offset, pat_idx)` |
| `sha256_hex` | `2` | Lowercase 64-hex FIPS 180-4 SHA-256 digest |
| `merkle_root` | `3` | Empty -> `sha256(b"")`; preserve 64-hex leaves else hash UTF-8; duplicate odd tail |
| `kahn_toposort` | `4` | Raise `ValueError` on cycle or unknown node; lexicographic min-heap order |
| `rrf_score` | `5` | Require `k > 0`; deduplicate per ranking; sum `1/(k+rank)`; sort `(-score, doc)` |
| `fast_search_bytes`..`symbol_extract` | `6..12` | Fast search, PPR, pulse rollup, palace subset, FSRS v5, PII redaction, symbols |

Opcode `0` performs protocol/ABI handshake (`abi=2`, `proto=1`) over locked `stdin`/`stdout` length-prefixed frames (`<= 64 MiB`), with zero `unsafe` and zero `ctypes`.

## 5. Governance Protocols, Read-Only FTS5 Vaults, and Knowledge Palace v2

- **Governance Protocols (`tqr.protocols`):** `OKF` (frontmatter + `author != verifier`), `QUIPU/2.1` (canonical JSON SHA-256 + hash chain verified via `hmac.compare_digest()`, `QLAW_11`/`QLAW_12`, `quipu_to_openapi_31`), `QLOOM/2.0` (Kahn DAG + Bernstein write-set disjointness + 6-plane sealing + L4-to-L0 projection), `TOON` (token-oriented object notation), and `Gate-0` (11 Unicode BiDi bytes, secrets, loopback, shell, DOM XSS, `<= 8000c` cap).
- **Read-Only `VaultMountService` (`tqr.vaults.service`):** MUST connect strictly via `file:<encoded_path>?mode=ro&immutable=1` (`build_readonly_sqlite_uri()`), producing zero `-wal`, `-shm`, or `-journal` files in source directories and returning `{"mounted": false, "hits": []}` when unmounted.
- **Knowledge Palace v2 (`tqr.palace.graph`):** MUST parse 8-field `palace.tunnels/2.0` edges, deduplicate bidirectional tunnels by `id`, execute deterministic `ppr_traverse(seed_wing, alpha, iterations, top_k)` and FSRS v5 `fsrs_schedule()`, and route `corpus_lending` queries through `VaultMountService`.

## 6. JSON-RPC 2.0 MCP Envelope, 13 `tqr://` Resources, and `skills-lock.json`

`tqr-mcp` speaks JSON-RPC 2.0 (`MCP_PROTOCOL_VERSION = "2025-03-26"`) over `stdio` and `POST /mcp`, advertising `capabilities.tools.listChanged = false` and `capabilities.resources.listChanged = false`.

| Method | Notification Return | Success Result |
| :--- | :--- | :--- |
| `initialize` | Silent (`None` / `202`) | `protocolVersion`, `capabilities {tools, resources}`, `serverInfo` |
| `tools/list`, `tools/call` | Silent (`None` / `202`) | Filtered by `profile` (`full\|triad\|minimal`) and `shortlist` flag |
| `resources/list` | Silent (`None` / `202`) | Lists all `13` core `tqr://` URIs plus dynamic `register_mcp_resources()` URIs |
| `resources/read` | Silent (`None` / `202`) | Returns JSON payload for the requested `uri` (`-32602` if unknown) |

`verify_skills_lock(data_dir)` MUST hash every projected `SKILL.md` listed in `skills-lock.json` via SHA-256 and flag missing or tampered entries inside `harness_doctor`.

## 7. 15-Event / 18-Capability Lifecycle Hook v2 ABI (`tqr.hooks`)

`tqr-hook` evaluates `15` `LIFECYCLE_EVENTS`: `SessionStart`, `PreInvocation`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PostInvocation`, `Notification`, `PreCompact`, `SubagentStart`, `SubagentStop`, `TaskCompleted`, `TeammateIdle`, `Stop`, and `SessionEnd`.

Six gated events (`UserPromptSubmit`, `PreInvocation`, `PreToolUse`, `SubagentStart`, `TaskCompleted`, `Stop`) block (`decision = "deny"`, `continue = false`) on any violation; clean allow emits `{}` unless `--verbose` or advisories/context apply. `format_hook_output()` enforces `256 <= cap <= 8000` strictly across progressive compression stages.

## 8. Durable SQLite Control Plane and Transactional Generation FSM

```mermaid
stateDiagram-v2
  [*] --> PlanCompiled: build ExecutionPlan
  PlanCompiled --> DryRunComplete: dry_run=True (0 disk writes)
  PlanCompiled --> GuardFailed: target inside legacy_guard_paths
  PlanCompiled --> Staged: TX_BEGIN + tmp-gen-NNNN/ + apply actions
  Staged --> DoctorCheck: doctor + skills-lock verification
  DoctorCheck --> Committed: Merkle + os.replace(tmp, gen-NNNN) + os.replace(current) + TX_COMMIT
  Staged --> RolledBack: step error or fail_at_step
  DoctorCheck --> RolledBack: verification error
  RolledBack --> [*]: restore snapshots + unlink tmp-gen-NNNN
  Committed --> [*]: active generation
```

`ControlPlaneStorage` stores mutable OS Workbench tables inside `<state_dir>/control_plane.sqlite3` in SQLite WAL mode with zero loss across server restarts.

## 9. Normative EARS Acceptance Invariants

| ID | EARS Requirement | Verifier |
| :--- | :--- | :--- |
| `EARS-01` | **WHERE** `tqr-core` builds, it SHALL hold zero static pack imports, zero Cyrillic text, and zero private identifiers. | `publish_audit` |
| `EARS-02` | **WHEN** `tqr-core-rs` is compiled or absent, `get_kernel()` SHALL emit bit-exact results across pure-safe Rust (`--serve-stdio`) and pure-Python stdlib. | `rust_bridge` |
| `EARS-03` | **WHEN** `VaultMountService` queries any SQLite file, it SHALL use `mode=ro&immutable=1` with zero source writes. | `vaults.service` |
| `EARS-04` | **IF** a pack sets `state = "suspended"` or `"ignored"` in `packs.lock`, **THEN** `PackRegistry(include_disabled=False)` SHALL skip it with `0` load errors. | `sdk.registry` |
| `EARS-05` | **WHEN** `tqr-hook` emits JSON across all 15 events, total serialized length SHALL stay `<= 8000` characters. | `hooks.runner` |
| `EARS-06` | **IF** any projected `SKILL.md` drifts from `skills-lock.json`, **THEN** `verify_skills_lock()` and `harness_doctor` SHALL flag tampering. | `mcp.server` |
| `EARS-07` | **WHEN** `adapt_workspace()` renders the native `agy` plugin bundle, it SHALL place `hooks.json` (`<= 8000c`) directly at the plugin root. | `installer.planner` |
| `EARS-08` | **IF** a transaction or heal verification fails, **THEN** `TransactionEngine` SHALL restore the pre-tx Merkle snapshot with zero `tmp-gen-*` leftovers. | `transactions` |

## When Not to Read This Specification First

Skip this normative specification if you only need a fast workstation setup or error fix. Start with [QUICKSTART_AND_ONBOARDING.md](QUICKSTART_AND_ONBOARDING.md) or [TROUBLESHOOTING_AND_DEBUGGING.md](TROUBLESHOOTING_AND_DEBUGGING.md) instead.
