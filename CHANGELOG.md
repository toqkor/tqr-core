# Changelog

This file records human-facing release milestones for `tqr-core` starting from the clean-genesis `2.0.0` baseline.

Every entry follows Keep a Changelog grouping (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`). Machine-level audit logs stay in generation state files, because operators need scannable release summaries here rather than raw commit dumps.

## [2.6.0] - 2027-01-02

### Added

* **6-Mode Task Posture & Brief Engine (`tqr.hooks.runner`):** Added canonical task modes (`plan`, `implement`, `research`, `review`, `release`, `auto`), `MAX_MODE_BRIEF_CHARS`, `@mode` directive parsing, and `PreToolUse` write/mutation and `SESSION_SCOPE` guards while keeping `tqr-hook` output bounded (`<= 8000` chars).
* **Per-Session MCP Scoping & Pack Attribution (`tqr.mcp.server`):** Added `TQR_SESSION_SCOPE` per-session tool and resource scoping along with pack-source attribution metadata in MCP responses while preserving the immutable `20` core tools and `13` `tqr://` resources contract.
* **White-Label `<slug>-agy` Launcher Shim (`tqr.installer`):** Added `<slug>-agy` launcher shim projection across installer presets, planner, and updater alongside existing `tqr`, `tqr-mcp`, `tqr-hook`, and `tqr-maintenance` shims.

### Changed

* **Publish Audit Directives Exemption (`tqr.lifecycle.publish_audit`):** Added public-to-private bare-token digest exemption for directives during strict publish audit verification.

## [2.5.1] - 2026-12-30

### Added

* **Batch Pure-Safe Rust Stdio RPC Accelerators (`Opcodes 13..17`, `rust/tqr_core_rs`, `tqr.kernel.rust_bridge`):** Added five zero-dependency, `#![forbid(unsafe_code)]` batch stdio accelerators (`13` `apply_tx_batch_rpc`, `14` `publish_audit_scan_rpc`, `15` `gate0_scan_batch_rpc`, `16` `verify_wal_chain_rpc`, `17` `batch_hash_and_collect_rpc`) wired via single-line `dispatch_inner` arms (preserving the `12`-export `KernelBackend` contract) with matching `try_rust_*` Python helpers and 100% bit-exact pure-Python stdlib fallbacks.
* **Deferred CLI Pack Registry (`tqr.sdk.registry.LazyPackRegistry`):** Added `LazyPackRegistry` for `--version` and built-in `CORE_COMMANDS` in `tqr.cli.main:main()`, skipping eager `register_cli_commands` and running pack discovery lazily on first access while leaving direct `build_parser()` calls unchanged (`tqr --version` `~7.3x` faster at `253 ms`; `tqr update --dry-run --json` `274 ms`).
* **Batch Gate-0 Scanner & Optional Generation Verification (`tqr.protocols.gate0.scan_files_batch`, `tqr.lifecycle.generations.list_generations`):** Added `scan_files_batch()` backed by Opcode `15` (`38.5x` faster than Python fallback on `tqr-core`) and optional `verify: bool = True` on `list_generations()` (`127x` faster with `verify=False` in `_probe_core_generations_wal`).

### Changed

* **Dual-Kernel Selector & Vectorized Packing (`tqr.kernel.rust_bridge`):** Cached `sys.modules.get("tqr_core_rs")`, `sys.path`-keyed negative imports, and `(pid, env)` resolved stdio backends (`get_kernel()` `1.70 ms -> 0.004 ms`, `425x` faster), and vectorized `_pack_f64_list` via single-call `struct.pack`.
* **5-Layer Publish Audit Firewall (`tqr.lifecycle.publish_audit`):** Wired Opcode `14` (`10.9x` faster on 2,458-file umbrella audit `70.0s -> 6.4s`; `8.4x` faster on `tqr-core` `11.5s -> 1.36s`), reusing Layer 5 Markdown findings and `.py` suspect pre-filtering; added `@lru_cache` token hashing and single-parse `PUBLISH_ALLOWLIST.toml` in the Python fallback.
* **Transactional Engine, Generations & Adapt Pipeline (`tqr.lifecycle.{transactions,generations}`, `tqr.installer.{planner,updater}`, `tqr.mcp.server`):** Wired Opcode `16` O(1)-RAM `64 KiB` streaming `wal.jsonl` verification with seamless Python resume (`8.5x` faster on 29 MB / 60k-line WAL, `1563 ms -> 185 ms`), pre-resolved `legacy_guard_paths` with parent realpath memoization, batched commit-tail WAL records into a single `fsync`, wired Opcode `17` across `verify_skills_lock` (`5.3x` faster), `verify_generation_merkle`, and `adapt_workspace` (`9.5x` faster dry-run, eliminating duplicate frontmatter splits and duplicate `hooks.json` renders), and passed `registry` from `cmd_update` to `run_update()` so `PackRegistry.discover()` never runs twice (`tqr update --apply --with-live-hosts --json` `250.0s -> 5.87s -> 4.50s min / 4.76s med`, `55.5x` total).
* **QLOOM, QUIPU, Gate-0, Config Validation & Palace PPR (`tqr.protocols.{qloom,quipu,gate0}`, `tqr.config`, `tqr.palace.graph`):** Added O(NM) pre-normalized exact/ancestor hash indexing in `check_bernstein_disjoint()` (`40.9x` faster on 150 tasks, `2760 ms -> 67 ms`), routed scalar SHA-256 hashing in `quipu.py`/`qloom.py` directly to OpenSSL-backed `hashlib.sha256` (`277x` faster on 200-record `verify_quipu_chain`), added `@lru_cache` regex compilation + ASCII BiDi fast-skip + pre-filter regex in `gate0.py`, added pure-stdlib Draft 2020-12 fast-path and cached `Draft202012Validator` in `validate_config_dir()` (`35.9x` cold / `51.0x` warm), delegated `PalaceGraph.ppr_traverse()` to Opcode `7` (`4.6x` faster), and converted heavy top-level imports in `commands_core.py`/`commands_extended.py` to lazy local imports with `__getattr__` fallbacks.

### Fixed

* **Private Bridge Quarantine Inference & Attached Sidecar Probe (`tqr.bridges.siblings`):** Added registry-aware and `/packs/private/<slug>/` path-based private tier detection in `_infer_caller_pack_and_tier()`, and added `plugin_metadata.json` `import_root` discovery in `probe_sibling_bridges()` and `_load_sibling_module()`.
* **Recursive Homeostasis Probe & Repeated AST Genotype Scans (`tqr.evolution.{homeostasis,genetics}`):** Added a thread-local re-entrancy guard in `evaluate_homeostasis()` to stop recursive 2x self-calls during `check_all_services()` and added `(resolved_dir, max_mtime_ns, file_count, total_size)` caching in `extract_pack_genotype()` and `extract_core_genotype()` (`14.88s -> 2.44s cold / 1.16s warm`, `6.1x / 12.9x` faster).

## [2.5.0] - 2026-12-28

### Added

* **High-VRAM GPU and TPU Compute Presets (`tqr.bridges.compute`):** Added vendor-neutral hardware-tier presets (`tpu_v5e`, `tpu_v6e`, `gpu_96gb_pro`, `gpu_80gb_high`) to `COLAB_EXECUTION_PRESETS`, extended `probe_colab_gcloud()` with CLI probe discovery, and added `validate_gateway_privacy_posture()` enforcing immutable `@sha256:` image pinning, zero prompt logging, double-capped device spend budgets, loopback-only binding, and fail-closed local fallback posture.
* **Protocol Parity & Regression Coverage (`tests/`):** Updated version contracts to `2.5.0` and added unit tests covering high-VRAM/TPU presets and gateway privacy posture while preserving the `67`-module microkernel invariant.

## [2.4.0] - 2026-12-27

Release decoupling vendor-specific orchestration names into universal Fleet primitives while preserving 67 core modules and 76 root CLI commands.

### Changed

* **Vendor-Neutral Fleet CLI (`tqr.cli.main`, `tqr.cli.commands_extended`):** Standardized orchestration root commands on `fleet` and `convoy`.
* **Disjoint Fleet Payload (`cmd_team_orchestration`):** Updated `orchestration_mode` to `bernstein-disjoint-fleet` and added `workflows_count` and `skill_chains_count` fields.
* **CLI Reference & Tests (`docs/CLI_MCP_AND_OS_API_REFERENCE.md`, `tests/`):** Updated command documentation and version/CLI assertions to `2.4.0`, `fleet`, and `convoy`.

## [2.3.0] - 2026-12-26

Release delivering `QI-1..QI-4`, `PM-2/PM-4`, and `v2.3.0` core microkernel upgrades: `24` `@hookspec` contracts, `20` immutable core MCP tools + `13` `tqr://` resources, `76` CLI commands, `76` core FastAPI routes (`14` Web OS views), pure-safe `#![forbid(unsafe_code)]` Rust `rlib` + persistent `tqr-core-rs --serve-stdio` co-process binary (`12` primitives, `0` `unsafe`, `0` FFI) with bit-identical Python fallbacks, `four_stage_search` and stdlib archive/SQLite `rga` fallback, `FederatedPalaceSearch` (`rrf_score` + `wake_l0_l1`), `tqr.plugins.manager` + external `catalog.toml`, 4 out-of-git SQLite WAL observability & evolution DBs (`logs`, `audit`, `monitoring`, `evolution`), `QuotaGovernor` / `DriveDowngradeGuard` / `COLAB_EXECUTION_PRESETS` + `skills/compute-orchestrator/SKILL.md`, `TqrClient` pack facades, and interactive Kanban/table/action-form rendering in the Zero-CDN Web OS shell.

### Added

* **Bounded Core Search MCP Tools (`tqr.mcp.server`):** Added `vault_search`, `palace_search`, `rg_search`, and `rga_search`, plus `obs_monitor` and `evo_governor` (`20` `CORE_TOOL_NAMES` total), exposed skill/search tools in `TRIAD_PROFILE_CORE_TOOLS` and `SHORTLIST_TOOL_NAMES`, and updated `tests/test_mcp_resources_and_profiles.py`.
* **4-Stage Search & Archive/SQLite Fallback (`tqr.kernel.fast_search`):** Added `four_stage_search()` (`exist -> count -> files -> search` with short-circuiting and path-jail) and upgraded `bounded_rga_search()` with `~/.local/bin/rga` discovery, `rga --json` adapters, and pure-stdlib `zipfile` / read-only `sqlite3` fallback extraction.
* **Federated Palace Search & Pure-Safe Rust Stdio Co-Process (`tqr.palace.graph`, `rust/tqr_core_rs`, `tqr.kernel`):** Added `FederatedPalaceSearch` (`federated_search` over up to 6 RO FTS5 corpora via `VaultMountService` + `rrf_score`, plus `wake_l0_l1`) and 4 new Rust primitives (`palace_subset`, `palace_fsrs`, `redact_pii`, `symbol_extract`, `12` primitives total) executed over `tqr-core-rs --serve-stdio` (`0` FFI) with exact Python counterparts.
* **Observability, Evolution, Plugins & `24`-Hookspec SDK (`tqr.observability`, `tqr.evolution`, `tqr.plugins.manager`, `tqr.sdk`):** Added `24` `@hookspec` contracts, external `catalog.toml` + `tqr.plugins.manager` (`76` CLI commands, `76` FastAPI routes, `14` Web OS views), and 4 out-of-git SQLite WAL databases (`logs`, `audit`, `monitoring`, `evolution`).
* **Compute Quota & Drive Guards (`tqr.bridges.compute`, `skills/compute-orchestrator/SKILL.md`):** Added `QuotaGovernor`, `DriveDowngradeGuard`, `COLAB_EXECUTION_PRESETS`, `build_colab_runner_plan()`, and `skills/compute-orchestrator/SKILL.md`.
* **Dynamic Client Facades & Interactive Web OS Shell (`tqr.sdk.client`, `tqr.server.workbench_ui`):** Added `TqrClient.call_pack_tool()` and dynamic `.sdd`, `.security`, `.workflows`, `.teams`, `.factory`, `.enterprise` facades, plus interactive Kanban lane boards, filterable tables, and inline `POST` action forms in `workbench_ui.py`.

## [2.2.0] - 2026-12-25

Release delivering P0 `PreToolUse` envelope isolation and declarative rule scoping, opaque `PackGateway` / `register_context_codecs` (`19` `@hookspec` contracts), `TOON`, `QUIPU/2.1` (`QLAW_11`/`QLAW_12`/`quipu_to_openapi_31`), `QLOOM/2.0` 6-plane verification and L4-to-L0 projections, `fsm_pdd`, `fast_search`, `prevention_triad`, `TqrClient`, 3 new Rust `cdylib` C-ABI primitives (`fast_search`, `palace_ppr`, `pulse_rollup`), bidirectional `agy <-> tqr` Web OS (`:8010/os`, Streamable HTTP MCP, Agent Readiness, SSE Event Spine), hardware-aware `compute` / `container` orchestration, multi-machine profiles (`home-private`, `work-clean`), and `< 20,000`-token agy skill budget projection.

### Added

* **Opaque Context Codec Gateway (`tqr.sdk`):** Added the 19th `@hookspec` (`register_context_codecs`), `ContextCodecSpec`, and `PackGateway` so external packs dynamically mount domain context codecs, CLI subcommands, MCP tools, and Workbench tabs without coupling `tqr-core` to pack internals.
* **Generic Protocol, Kernel, Guard & SDK Primitives:** Added `tqr.protocols.toon`, `QUIPU/2.1` schema conformance (`QLAW_11_SCHEMA_CONFORMANCE`) and reference integrity (`QLAW_12_REF_INTEGRITY`) plus `quipu_to_openapi_31()`, `QLOOM/2.0` 6-plane SHA-256 sealing and L4-to-L0 progressive context projections, `tqr.kernel.fsm_pdd`, bounded path-jailed `tqr.kernel.fast_search`, `tqr.hooks.prevention_triad`, and `tqr.sdk.client.TqrClient`.
* **Rust `cdylib` Acceleration Expansion (`rust/tqr_core_rs`):** Added `#![forbid(unsafe_code)]` `fast_search_bytes`, `palace_ppr`, and `pulse_rollup` (`10` C-ABI exports total, ABI `v1`) with bit-identical Python stdlib fallbacks.
* **Bidirectional `agy <-> tqr` Web OS (`tqr.server.{app,agy_bridge,readiness,workbench_ui}`):** Added inbound read-only `/api/v1/agy/{status,sessions,budgets,hooks-telemetry}`, outbound dry-run/token-guarded `POST /api/v1/agy/sync`, Streamable HTTP MCP (`POST/GET/DELETE /api/v1/mcp` and `/mcp`), Agent Readiness (`/.well-known/agent.json`, `/.well-known/api-catalog`, `/.well-known/mcp/server-card.json`, OAS 3.1.0 `/api/v1/openapi.json`, RFC 8288/9727 headers), live SSE `/api/v1/events/stream`, `/api/v1/os/{profiles,gateway,telemetry,compute,compute/route,containers}`, `/api/v1/vaults{,/search}`, `/api/v1/search/{rg,rga}`, and a Zero-CDN WCAG 2.2 AA multi-pane `/os` shell.
* **Compute, Containers, Multi-Machine Profiles & `< 20,000`-Token Skill Budget:** Added `tqr.bridges.compute` (`tqr compute {status,route}`, MCP `compute_route` with `<= 2 GB` VRAM CPU-first and Colab CU zero-overage guards), white-labeled `infrastructure/{Dockerfile,compose.yaml,wsl_containers.toml}` + `tqr container {status,profiles}`, `--profile <name>` (`default`, `minimal`, `legacy-ai`, `home-private`, `work-clean`) on `tqr install`/`tqr update`, and `< 20,000`-token agy skill projection paired with `tqr skill {list,search,show,audit}` and MCP `skill_{list,search,show}` / `gateway_codecs`.

### Fixed

* **P0 `PreToolUse` Envelope Isolation & Rule Scoping (`tqr.hooks.middleware`):** Stopped `_extract_inspectable_text()` from scanning raw agy host envelope metadata (`cwd`, `workspacePaths`, `transcriptPath`, `artifactDirectoryPath`, `lastUserInput`) and file-location keys (`Path`, `file_path`, `TargetFile`, `AbsolutePath`); skipped `read_file` in `_cap_gate0_and_pack_rules`; limited orchestration tools (`swarm`, `invoke_subagent`, `send_message`, `update_steps`, `manage_task`, `manage_subagents`) to hard secret/BiDi leaks; added declarative PreToolUse rule scoping (`applies_to_tools`, `mcp_tool_prefixes`, `command_patterns`, `target_path_globs`, `exclude_path_globs`); and tightened `_targets_public_publish_asset()` strictly to public web-deploy targets.
* **Standalone Vault Precedence & `conf.d/*vault*.toml` Merging (`tqr.vaults.service`):** Merged `conf.d/*vault*.toml` drop-ins and prioritized standalone non-symlink index files in `indexes_dir` ahead of legacy fallbacks.

### Removed

* Removed domain-specific symbolic codec module from `tqr-core`; external packs now mount specialized codecs through `register_context_codecs` and `PackGateway`.

### Security

* Expanded `publish-audit --strict` opaque SHA-256 token digest firewall to `41` prohibited token digests with `0` plaintext leaks, and verified read-only agy introspection never opens host OAuth credential files.

## [2.1.1] - 2026-12-25

Patch release delivering zero-warning native Antigravity (`agy 1.6.4+`) plugin projection (`156` agents, `63` rules, `54+` skills, `assets/logo.svg`, root 6-stage `protojson` `hooks.json`, `mcp_config.json`), strict camelCase `protojson` `tqr-hook` parity without sandbox virtualenv crashes, and first-class `tqr install` and `tqr update` CLI commands.

### Added

* **First-Class `tqr install` and `tqr update` CLI (`tqr.installer.updater`, `tqr.cli`):** Expanded `CORE_COMMANDS` from `70` to `72` by promoting `tqr install` (delegating to the 7-step `tqr.installer.wizard`) and adding transactional `tqr update` (`--dry-run` default, `--apply`, `--check`, `--with-live-hosts`, `--json`). `tqr update` executes `migrate_config_schema()`, refreshes `packs.lock` SHA-256 digests while preserving `active|suspended|ignored` states, commits a Merkle-verified `gen-NNNN` generation (leaving `install-receipt.json` immutable), re-projects host adapters and shims, optionally runs `agy plugin validate --strict`, and invokes automatic `rollback_generation()` on post-update validation failure.

* **Zero-Warning Native `agy 1.6.4+` Plugin Bundle (`tqr.installer.planner`):** Upgraded staged and live `agy` plugin emission to include `plugin.json` (`version = "2.1.1"`, `license = "MIT"`, `logo = "assets/logo.svg"`), deterministic `< 2 KB` `assets/logo.svg`, all `156` normalized `agents/*.md` personas (`<= 24,000` bytes, non-reserved names, omitting interactive `ask_question`/`update_steps`), `1` compact L0 `always_on` rule (`00-<slug>-core-router.md`, `< 2,400` bytes) plus `62` `model_decision` pack rules (`63` total), `54+` slug-matched `skills/*/SKILL.md`, stdio `mcp_config.json` (`<slug>-mcp`), and root `hooks.json` (`<= 8,000` chars) wired across all `6` `agy 1.6.4` lifecycle events.

### Changed

* **Strict `agy 1.6.4+` `protojson` `tqr-hook` Runner (`tqr.hooks.runner`):** Aligned all `6` `agy` lifecycle events (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`) to strict camelCase `protojson` schemas with exit `0` compatibility (`PreInvocation` advisories gated strictly on `invocationNum == 0`, `PreToolUse` supporting `toolCall.{id,name,args}` plus `overwrite` windowing for large `read_file` and flash downshift for recon `invoke_subagent`, single deduplicated `PostToolUse` -> `PostInvocation` recovery cards, and `Stop` guarded on `continuationActive` and `NO_TOOL_CALL`).

* **Protected Boundary Compliance (`HOST_ADAPTER_SPEC["antigravity"]`):** Retargeted Antigravity adapter outputs strictly to `.gemini/config/` so host-managed `.gemini/antigravity-cli/{settings.json,hooks.json,mcp_config.json}` files are never mutated.

### Fixed

* Prevented `PreToolUse` hook handling from rewriting sandboxed `run_command` invocations to unmounted host virtualenv paths that triggered exit `126`/`127` failures inside standard sandboxes.
* Removed monolithic `rules/AGENTS.md` summary emission in favor of individual `rules/*.md` files so `agy plugin validate --strict` discovers all `63` plugin rules with `0` errors and `0` warnings.

## [2.1.0] - 2026-12-25

Waves 9 through 12 release upgrading `tqr-core` with a native Rust `cdylib` C-ABI kernel, `harness-pack/v1.1` (`18` `@hookspec` contracts), `tqr-hook` v2 (`15` events / `18` capabilities), read-only FTS5 `VaultMountService`, durable SQLite WAL control plane, Knowledge Palace v2, 13 `tqr://` MCP resources, `skills-lock.json` verification, runtime external plugin discovery (`active|suspended|ignored`), native `agy` plugin and full `Kilo AI` adapters, and companion `tqr-maintenance` integration.

### Added

* **Native Rust `cdylib` Dual-Kernel (`rust/tqr_core_rs`, `tqr.kernel.rust_bridge`):** Added `cdylib` build target alongside `rlib`, isolated `ffi.rs` (`#[deny(unsafe_op_in_unsafe_fn)]`) exposing 7 C-ABI functions (`tqr_rs_abi_version`, `tqr_rs_free_buf`, `tqr_rs_sha256_hex`, `tqr_rs_merkle_root`, `tqr_rs_scan_bytes`, `tqr_rs_kahn_toposort`, `tqr_rs_rrf_score`), and automatic `ctypes.CDLL` discovery (`TQR_RUST_LIB_PATH`, `~/.cache/tqr/native`, `~/.local/lib/tqr`, `rust/tqr_core_rs/target/`) while keeping `#![forbid(unsafe_code)]` on all Rust algorithms and 100% pure-Python stdlib fallback parity.

* **`harness-pack/v1.1` SDK Expansion (`tqr.sdk.{hookspecs,bridges,schemas}`):** Added 8 additive `@hookspec` contracts (`register_agents`, `register_skill_chains`, `register_pretool_middleware`, `register_posttool_verifiers`, `register_security_profiles`, `register_command_advisor`, `register_org_topology`, `register_mcp_resources`) bringing `HarnessPackSpec` to 18 total extension points with typed dataclasses and normalized `PackBridgeHub` collectors.

* **`tqr-hook` v2 Middleware Pipeline (`tqr.hooks.{middleware,runner}`):** Expanded lifecycle hooks to 15 events (`TaskCompleted` and `TeammateIdle` added; 6 blocking pre/gate events) and 18 zero-domain capabilities (`jit_siglum_router`, `skill_chain_planner`, `quota_compute_advisor`, `exec_compact_hint`, `inline_python_c_guard`, `read_file_window_guard`, `flash_subagent_downshift`, 15s TTL `flock` `bernstein_write_lock`, `sandbox_colab_guard`, `gate0_and_pack_rules`, `polyglot_posttool_verifiers`, `failure_streak_5whys`, `kaizen_recovery_hint`, `task_completed_gate`, `teammate_idle_gate`, `subagent_depth_guard`, `precompact_checkpoint`, `stop_unverified_latch`) strictly bounded to `<= 8000` characters with silent `{}` clean-allow output.

* **Read-Only FTS5 `VaultMountService` (`tqr.vaults`):** Added read-only vault materialization and SQLite FTS5 query engine opening every external or legacy index strictly via `mode=ro&immutable=1` (`0` WAL/SHM writes), supporting `bm25` ranking, exact/prefix fallback, `LIKE` fallback, and clean standalone empty results.

* **Durable SQLite WAL Control Plane (`tqr.server.{storage_sqlite,app}`):** Added `<state_dir>/control_plane.sqlite3` (WAL mode) persisting Kaizen ADRs, Forge orgs/repos, Factory work-orders, Andon holds, Enterprise issues, hash-chained Enterprise ledger entries, and EventSpine logs across restarts, plus dynamic `/api/v1/os/workforce/summary` agent pods and `/api/v1/os/maintenance/summary` (`32` core routes total, `0` domain routes).

* **Knowledge Palace v2 (`tqr.palace`):** Added `palace.tunnels/2.0` 8-field semantic tunnel normalization, wing alias normalization (`-` <-> `_`), disk-anchor resolution (`node_a`/`node_b`), deterministic Personalized PageRank (`ppr_traverse`), FSRS v5 spaced-repetition scheduler (`fsrs_schedule`), `corpus_lending` FTS5 search, and `/api/v1/palace/{wings,tunnels,traverse,search}` endpoints.

* **Optional Sibling Bridges & Extended Generic CLI Parity (`tqr.bridges`, `tqr.cli.commands_extended`):** Added `probe_sibling_bridges()` and `register_sibling_bridge()` covering 10 companion engines with pure-stdlib fallbacks, plus 55 extended generic `--json` CLI subcommands (`70` total `CORE_COMMANDS`, zero private tokens, zero collisions).

* **13 `tqr://` MCP Resources, `skills-lock.json` Verification & Profiles (`tqr.mcp.server`):** Added JSON-RPC `resources/list` and `resources/read` exposing 13 `tqr://` URIs (`identity`, `config`, `packs`, `batteries`, `generations`, `palace/wings`, `palace/tunnels`, `vaults`, `agents`, `skill-chains`, `hooks`, `factory/lines`, `maintenance/status`), `verify_skills_lock(data_dir)` SHA-256 tamper verification inside `harness_doctor`, and `--profile full|triad|minimal` plus `--shortlist` tool filtering.

* **External Runtime Plugins & Lifecycle States (`tqr.sdk.registry`):** Added automatic discovery of `~/.local/share/<slug>/plugins/*/pack.toml` sidecar plugins and companion Tier-0 `<slug>-maintenance/pack.toml`, plus per-pack `state = "active" | "suspended" | "ignored"` enforcement from `packs.lock` (`registry.list_pack_states()`).

* **Native `agy` Plugin Bundle, Full `Kilo AI` Adapter & Manifest-Driven Installer (`tqr.installer`):** Added native `agy` plugin bundle generation (`plugin.json`, root `hooks.json <= 8000c`, `mcp_config.json`, `rules/AGENTS.md`, `skills/`) with non-destructive `merge_agy_entries_json()`, full `Kilo AI` `.kilocode/` + `.kilocodemodes` custom-mode synthesis, dynamic fleet discovery from `WORKSPACE.toml` / fleet manifests, forward-compatible `migrate_config_schema()`, and the fourth `0755` shim (`<slug>-maintenance`).

### Changed

* Expanded `PackRegistry` protocol negotiation to accept `"harness-pack/v1.1"` automatically alongside `"harness-pack/v1"` and `<slug>-pack/v1`, preserving 100% compatibility with existing `v2.0.0` packs and white-label forks.
* Upgraded `publish-audit` with `--require-allowlist` and `--require-receipt` gates, dynamic private-fleet manifest scanning, and standalone quarantine hard-lock verification on `pack.toml` and `factory.yaml`.

### Security

* Verified `verify_skills_lock()` SHA-256 tamper detection on every projected `SKILL.md` file inside `harness_doctor`.
* Enforced CSRF checks on all mutating FastAPI control-plane POST routes and `mode=ro&immutable=1` read-only guarantees on every `VaultMountService` SQLite connection.

## [2.0.0] - 2026-12-24

Initial clean-genesis release of the zero-domain `tqr-core` AI agent microkernel.

### Added

* **White-Label Identity and Flat XDG Config (`tqr.identity`, `tqr.config`):** Added `BrandProfile` (with `for_slug()`), strict slug validation (`^[a-z][a-z0-9-]{1,23}$`), flat single-level XDG resolution (`~/.config/<slug>/`, `~/.local/{share,state}/<slug>/`, `~/.cache/<slug>/`), lexical `conf.d/*.toml` overrides, `profiles/{default,minimal,legacy-ai}.toml`, and Draft 2020-12 `config.schema.json` validation.

* **Hexagonal `pluggy` Pack SDK (`tqr.sdk`):** Added `HOOKSPEC_NAMESPACE = "harness_pack_v1"`, `HarnessPackSpec` with 10 foundational `@hookspec` extension hooks, `PackInfo`, and `PackRegistry.discover()` scanning PEP 621 entry points (`harness.packs.v1`, `<slug>.packs.v1`) plus local `pack.toml` directories.

* **Rust and Python Dual-Kernel (`tqr.kernel`, `rust/tqr_core_rs`):** Added a `#![forbid(unsafe_code)]` Rust crate implementing byte scanning, SHA-256 Merkle helpers, Kahn DAG topological sorting, and Reciprocal Rank Fusion scoring alongside a 100% pure-Python stdlib fallback (`tqr.kernel.fallback_py`).

* **Deterministic Governance Protocols (`tqr.protocols`):** Added `OKF` frontmatter validation (`author != verifier`), `QUIPU` SHA-256 attestations, `QLOOM` Kahn DAG and Bernstein write-set disjointness checks, and `Gate-0` scanning with `enforce_hook_budget(..., max_chars=8000)`.

* **7-Step Cross-Platform Installer (`install.py`, `tqr.installer`):** Added a zero-dependency Python 3.11+ bootstrapper with 1:1 interactive and `--non-interactive --preset` parity across Linux, WSL2, and macOS, 12 public-safe starter batteries, `--no-modify-path`, and non-destructive span-merged host IDE adapters (`antigravity`, `claude-code`, `cursor`, `windsurf`, `codex`, `kilo`).

* **Transactional OS Lifecycle Engine (`tqr.lifecycle`):** Added `ExecutionPlan`, `PlanAction`, `TransactionEngine`, universal `--dry-run` parity, staged `generations/tmp-gen-NNNN/`, hash-chained `wal.jsonl`, binary SHA-256 Merkle manifests, atomic `os.replace()` `current -> generations/gen-NNNN` commits, `install-receipt.json` rollback, `switch_profile()`, `relocate_paths()`, and `rebrand()`.

* **Composable Runtime Hosts (`tqr.cli`, `tqr.hooks`, `tqr.mcp`, `tqr.server`):** Added the `tqr` CLI microkernel, lifecycle `tqr-hook` runner, JSON-RPC 2.0 `stdio` and Streamable HTTP `tqr-mcp` server (8 core tools, MCP `2025-03-26`), and white-labeled `TQR Cognitive OS & Governance Server` FastAPI application with a Workbench shell on `<loopback>:8010/os`.

* **Factory Manifest and Diataxis Docs:** Added repo-native Open Factory Spec `factory.yaml` (mode `single`, deterministic scorers) and a 100% English documentation suite (`README.md`, `AGENTS.md`, `docs/*.md`).

### Changed

* Replaced double-nested runtime directory trees with flat single-level XDG roots paired with explicit profile files under `~/.config/<slug>/profiles/`.
* Parameterized wire-protocol discovery through `pack_protocol = "harness-pack/v1"` and `accepted_protocols = ["harness-pack/v1", "<slug>-pack/v1"]`.

### Removed

* Stripped all domain-specific modules, private identifiers, hardcoded production lines, private workflow definitions, and legacy domain HTTP routes and static UI scripts from core packages.

### Security

* Added the 5-layer `tqr publish-audit --strict` firewall enforcing allowlist membership, credential entropy checks, SHA-256 private-identifier digests, zero Cyrillic characters, clean-room zero-pack boot checks, and documentation publication receipts.
* Enforced WSL2 preflight rejection for hot state under `/mnt/<drive>`, APFS lowercase collision checks on macOS, `0700`/`0600` secret isolation, `preserve_legacy_ai = true` zero-deletion protection, and `escapeHtml()` plus `sanitizeUrl()` sanitization across Workbench UI views.
