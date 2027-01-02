# CLI, MCP, Hook v2, and OS API Reference (`v2.6.0`)

This reference specifies all `76` core `tqr` CLI subcommands (including `install`, `update`, `plugin`, `logs`, `services`, `audit-log`, `heal`, `evolve`, `compute`, and `container`), the four executable shims (`tqr`, `tqr-mcp`, `tqr-hook`, `tqr-maintenance`), `tqr-mcp` (`20` core tools, `13` `tqr://` resources, `skills-lock.json`, `--profile`/`--shortlist`), `tqr-hook` v2 with strict `agy 1.6.4+` envelope isolation and 6-stage `protojson` parity, bidirectional `agy <-> tqr` `<Display Name> OS` FastAPI routes (`76` unique routes / `91` handlers, including Streamable HTTP MCP, Agent Readiness, and SSE Event Spine), and the `14`-view Zero-CDN multi-pane Workbench shell.

Every interface derives its binary names, server name, and OpenAPI title dynamically from `BrandProfile`. Rebranding to `atlas` shifts all binaries to the `atlas` prefix while preserving every flag and JSON schema.

## 1. Console Entry Points, Shims, and Global Flags

| Role | Shim / Binary | Entrypoint |
| :--- | :--- | :--- |
| Root zero-domain CLI microkernel (`76` core cmds + packs) | `tqr` | `tqr.cli.main:main` |
| Composable JSON-RPC 2.0 MCP server (`20` tools + `13` resources) | `tqr-mcp` | `tqr.mcp.server:main` |
| `15`-event / `18`-capability hook v2 runner (`<= 8000` chars) | `tqr-hook` | `tqr.hooks.runner:main` |
| Companion Tier-0 ecosystem maintenance & plugin CLI | `tqr-maintenance` | `tqr_maintenance.cli:main` (or `tqr maintenance`) |
| White-label scoped Antigravity launcher shim | `<slug>-agy` | `tqr_maintenance.agy_launcher:main` (e.g., `tqr-agy`) |
| Manifest-driven 7-step cross-platform installer wizard | `tqr-installer` | `tqr.installer.wizard:main` |

Global flags accepted before any subcommand: `--config-dir <PATH>`, `--profile <NAME>` (`default`, `minimal`, `legacy-ai`, `home-private`, `work-clean`), and `--version`.

## 2. Core `tqr` CLI Subcommands (`76` Commands)

`CORE_COMMANDS` mounts `21` foundational lifecycle/observability/evolution commands (`doctor`, `configure`, `config`, `pack`, `plugin`, `battery`, `paths`, `rebrand`, `os`, `adapt`, `gate0`, `publish-audit`, `ofs-validate`, `mcp`, `hook`, `serve`, `logs`, `services`, `audit-log`, `heal`, `evolve`) plus `55` extended generic `--json` subcommands (`commands_extended.py`), and attaches pack and external plugin subcommands dynamically through `register_cli_commands(subparsers)` with zero collisions.

### 2.1 Foundational Lifecycle Commands (`17` Commands)

| Command Group | Subcommands | Key Flags |
| :--- | :--- | :--- |
| **Install & Update** | `install`, `update` | `--non-interactive`, `--preset`, `--dry-run` (default), `--apply`, `--check`, `--with-live-hosts`, `--json` |
| **Diagnostics & Config** | `doctor`, `configure`, `config {show,get,set,validate}` | `--dry-run`, `--json` |
| **Observability & Evolution** | `logs`, `services`, `audit-log`, `heal`, `evolve` | `--tail`, `--repair`, `--dry-run`, `--json` |
| **Packs, Plugins & Batteries** | `pack {list,add,link,unlink,update}`, `plugin ...`, `battery {list,enable,disable}` | `--dry-run`, `--json` |
| **Paths & Rebrand** | `paths {show,relocate}`, `rebrand --to <slug>` | `--display-name`, `--dry-run`, `--json` |
| **Transactional OS** | `os {status,install,migrate,update,backup,rollback,switch-profile}` | `--to gen-NNNN`, `--dry-run`, `--json` |
| **Adapters & Gates** | `adapt`, `gate0`, `publish-audit`, `ofs-validate` | `--host`, `--strict`, `--require-allowlist`, `--require-receipt`, `--json` |
| **Runtime Hosts** | `mcp`, `hook`, `serve` | `--profile`, `--shortlist`, `--event`, `--port`, `--dry-run` |

### 2.2 Extended Generic Subcommands (`55` Commands, All `--json` Enabled)

| Functional Group | Core Subcommands |
| :--- | :--- |
| **Knowledge, Vaults & Search** | `palace`, `vault`, `search`, `lexicon`, `ai-lexicon`, `it-lexicon`, `catalog`, `resources`, `mcp-resources`, `domain` |
| **Triad, Gates & Quality** | `triad`, `quipu`, `qloom`, `container`, `fsm`, `audit`, `secgate`, `security-gate`, `bench`, `test`, `pause-effect` |
| **Agents, Teams & Workflows** | `agent`, `roster`, `team`, `teams`, `enterprise`, `fleet`, `convoy`, `skill`, `skill-chain`, `workflow`, `concurrency` |
| **Ops, Compute & Bridges** | `advise`, `commands`, `bridge`, `compute`, `colab`, `quota`, `drive`, `wsl`, `exec-compact`, `maintain`, `harness`, `dashboard`, `server`, `info`, `status`, `version`, `init`, `install`, `migrate`, `update`, `rollback`, `switch-profile` |

## 3. Composable `tqr-mcp` Server (`20` Tools, `13` `tqr://` Resources, `skills-lock.json`)

`tqr-mcp` speaks JSON-RPC 2.0 over `stdio` and HTTP `POST /mcp` (`MCP_PROTOCOL_VERSION = "2025-03-26"`), advertising both `tools` and `resources` capabilities in `initialize`.

### 3.1 CLI Flags for Token-Bounded Tool Exposure

| Flag | Values | Purpose |
| :--- | :--- | :--- |
| `--profile <name>` | `full` (default), `triad`, `minimal` | Selects active MCP tool exposure tier |
| `--shortlist` | Boolean flag | Trims tool list to high-priority core + pack shortlist |
| `--list-tools` | Boolean flag | Prints discovered tools as JSON and exits |
| `--config-dir <path>` | Directory path | Overrides Flat-XDG configuration directory |

Setting `TQR_SESSION_SCOPE` in the environment enables per-session MCP tool and resource scoping with pack-source attribution (matched by `tqr-hook` `PreToolUse` `SESSION_SCOPE` guards).

### 3.2 All 20 Immutable Core Tools

`CORE_TOOL_NAMES` exposes `20` immutable core tools (`harness_status`, `harness_doctor`, `config_inspect`, `packs_list`, `plugin_manage`, `batteries_list`, `gate0_check`, `quipu_verify`, `qloom_verify`, `compute_route`, `skill_list`, `skill_search`, `skill_show`, `gateway_codecs`, `vault_search`, `palace_search`, `rg_search`, `rga_search`, `obs_monitor`, `evo_governor`), filtered deterministically by `--profile` (`full`, `triad`, `minimal`) and `--shortlist`.

| Tool Name | Input Properties | Returned `structuredContent` |
| :--- | :--- | :--- |
| `harness_status` | `{}` | Identity, profile, `current_generation`, `kernel_backend`, counts, `server_port` |
| `harness_doctor` | `{}` | Health checks across config, schema, dual-kernel, protocol, packs, and `verify_skills_lock()` |
| `config_inspect` | Optional `key: string` | Sanitized config (`secrets.redacted = true`) or dotted lookup |
| `packs_list` | `{}` | `{"packs": [PackInfo...], "total": int}` (plus lifecycle states) |
| `batteries_list` | `{}` | All 12 `PUBLIC_SAFE_BATTERIES` with enabled booleans |
| `gate0_check` | Required `text`, optional `allow_loopback` | `{"passed": bool, "violation_count": int, "violations": [...]}` |
| `quipu_verify` | `payload`, `digest`/`sha256`, `attestation`, or `records` | Verifies chain, attestation, or digest |
| `qloom_verify` | `nodes`, `edges`, `write_sets` (or `tasks`) | Kahn DAG order, waves, and Bernstein conflict diagnostics |

### 3.3 All 13 `tqr://` MCP Resources (`resources/list` and `resources/read`)

| URI | Payload Returned |
| :--- | :--- |
| `tqr://identity`, `tqr://config` | Active `BrandProfile` and redacted effective `TqrConfig` |
| `tqr://packs`, `tqr://batteries`, `tqr://generations` | Discovered packs & states, 12 starter batteries, `gen-NNNN` history |
| `tqr://palace/wings`, `tqr://palace/tunnels`, `tqr://vaults` | Knowledge Palace v2 wings, 109 8-field tunnels, read-only FTS5 vault mounts |
| `tqr://agents`, `tqr://skill-chains` | Registered `AgentPersonaSpec` personas and `SkillChainSpec` workflows |
| `tqr://hooks`, `tqr://factory/lines`, `tqr://maintenance/status` | 15 hook events + 18 capabilities, OFS lines, and maintenance readiness summary |

`verify_skills_lock(data_dir)` verifies SHA-256 checksums for every projected `SKILL.md` in `~/.local/share/<slug>/skills-lock.json` and surfaces missing or modified files directly inside `harness_doctor`.

## 4. `tqr-hook` v2 (`15` Lifecycle Events / `6`-Stage `agy 1.6.4+` `protojson` / `<= 8000` Chars)

`tqr-hook` evaluates `15` events across `18` zero-domain capabilities (`HOOK_V2_CAPABILITIES`), emitting strict camelCase `agy 1.6.4+` `protojson` on `stdout` (exit `0` by default for `agy` compatibility; silent `{}` on clean events; hard-capped to `<= 8000` characters).

| Category | Supported Events | Violation Policy |
| :--- | :--- | :--- |
| **Gated Blocking (`6`)** | `UserPromptSubmit`, `PreInvocation`, `PreToolUse`, `SubagentStart`, `TaskCompleted`, `Stop` | `agy` `protojson` (`decision: "deny"`, `terminationBehavior: "terminate"`, or `decision: "continue"`); explicit `--fail-closed` exits non-zero |
| **Advisory & Post (`9`)** | `SessionStart`, `PostToolUse`, `PostToolUseFailure`, `PostInvocation`, `Notification`, `PreCompact`, `SubagentStop`, `TeammateIdle`, `SessionEnd` | `fail-open` (`{}` when clean; `injectSteps` or `overwriteResult` only on actionable signals) |

`agy 1.6.4+` 6-stage `protojson` guarantees: `SessionStart` emits at most one `<= 600`-char orchestration summary per `conversationId`; `PreInvocation` returns `{}` immediately whenever `invocationNum > 0` and limits complex initial prompts to `<= 1,200` chars with zero unknown keys; `PreToolUse` parses camelCase `toolCall.{id,name,args}`, windows unpaged `read_file > 48 KB` via `overwrite`, downshifts recon `invoke_subagent` calls to `"flash"`, and never rewrites sandboxed `run_command` targets to unmounted virtualenvs; `PostToolUse` writes a single deduplicated recovery card on command error and returns `overwriteResult` only on real syntax/`24 KB` defects; `PostInvocation` consumes the recovery card once with a 3-strike 5-Whys breaker; and `Stop` returns `{}` immediately when `continuationActive` is `true` or `terminationReason != "NO_TOOL_CALL"`.

Built-in capabilities: `jit_siglum_router`, `skill_chain_planner`, `quota_compute_advisor`, `exec_compact_hint`, `inline_python_c_guard` (Rule 10), `read_file_window_guard` (`> 48KB`), `flash_subagent_downshift` (`> 3` files), `bernstein_write_lock` (15s TTL `flock` exact + parent/child overlap), `sandbox_colab_guard`, `gate0_and_pack_rules`, `polyglot_posttool_verifiers` (Python AST, JSON, TOML, YAML, Markdown), `failure_streak_5whys` (threshold `3`), `kaizen_recovery_hint`, `task_completed_gate`, `teammate_idle_gate`, `subagent_depth_guard` (`<= 2`), `precompact_checkpoint`, and `stop_unverified_latch`.

## 5. `<Display Name> OS` FastAPI REST API (`76` Core Routes / `91` Handlers, Durable SQLite WAL)

`create_app()` serves `76` unique core routes (`91` route handlers, `0` domain routes) backed by `<state_dir>/control_plane.sqlite3` on `<loopback>:8010` and mounts pack routers under `/api/v1/packs/<pack-slug>/*`.

### 5.1 Health, Workbench, MCP, OS Lifecycle, and Maintenance (`10` Routes)

| Route | Methods | Behavior |
| :--- | :---: | :--- |
| `/health`, `/os`, `/mcp` | `GET`, `GET`, `POST` | Service status, XSS-hardened Workbench shell, Streamable HTTP MCP |
| `/api/v1/os/overview`, `/api/v1/os/generations`, `/api/v1/os/backups` | `GET` | Identity, active generation, `gen-NNNN` manifests, receipt & WAL status |
| `/api/v1/os/rollback`, `/api/v1/os/switch-profile` | `POST` | CSRF-guarded atomic generation rollback and profile switch (`dry_run=true` default) |
| `/api/v1/os/events` | `GET`, `POST` | Durable SQLite EventSpine log |
| `/api/v1/os/maintenance/summary` | `GET` | Core Tier-0 maintenance & plugin summary (paired with `/api/v1/packs/tqr-maintenance/*`) |

### 5.2 Control Plane, Forge, Factory, Enterprise, Workflows (`14` Routes)

| Route | Methods | Behavior |
| :--- | :---: | :--- |
| `/api/v1/control-plane/{overview,ecosystem,hooks,hooks/simulate}` | `GET`, `POST` | Dual-kernel status, XDG topology, 15 events/18 caps, `<= 8000c` simulator |
| `/api/v1/batteries`, `/api/v1/packs`, `/api/v1/workflows` | `GET` | 12 batteries, packs & states (`active\|suspended\|ignored`), MEOW workflows |
| `/api/v1/forge/{orgs,repos}` | `GET`, `POST` | Durable SQLite Forge orgs & umbrella repo inventory (`36` git repos) |
| `/api/v1/factory/{lines,ofs/validate,work-orders,andon}` | `GET`, `POST` | OFS lines, `factory.yaml` validator, durable work-orders & Andon holds |
| `/api/v1/enterprise/{issues,ledger}` | `GET`, `POST` | Durable Enterprise issues and hash-chained financial/governance ledger |

### 5.3 Knowledge Palace v2, Kaizen, and Dynamic Workforce (`8` Routes)

| Route | Methods | Behavior |
| :--- | :---: | :--- |
| `/api/v1/palace/{wings,tunnels}` | `GET` | Dynamic wings (with aliases) and deduplicated 8-field `palace.tunnels/2.0` edges |
| `/api/v1/palace/{traverse,search}` | `GET`, `POST` | Deterministic Personalized PageRank (`ppr_traverse`) and `corpus_lending` FTS5 search |
| `/api/v1/os/kaizen/{overview,adr}` | `GET`, `POST` | Generation/WAL telemetry and durable SQLite Architecture Decision Records |
| `/api/v1/os/workforce/summary` | `GET` | Dynamic agent pods (`total_agents`, `pods`) grouped by pack/tier from `PackBridgeHub.agents()` |

## 6. Workbench Shell (`<loopback>:8010/os`, `14` Core Views)

`render_workbench_html()` serves a `14`-view XSS-hardened (`escapeHtml()`, `sanitizeUrl()`) dark-mode shell exposing core views (`forge-repos`, `agy-bridge`, `factory`, `workforce`, `framework`, `plugins`, `observability`, `evolution`, `os-gateway`, `os-compute`, `studio-palace`, `studio-vaults`, `studio-kaizen`, `event-spine`) alongside `#view=enterprise-hub` from `battery-enterprise-hub` and `#tqr-maintenance` from companion `tqr-maintenance`.

## When Not to Expose `/os` or `/mcp` on Public Interfaces

Never bind `tqr serve` to `0.0.0.0` or external interfaces without an authenticating reverse proxy. Core HTTP endpoints assume trusted loopback access on `<loopback>:8010`.
