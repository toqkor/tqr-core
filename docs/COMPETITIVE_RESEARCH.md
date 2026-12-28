# Competitive Research: `tqr-core` vs Plugin Microkernels & Agent Runtimes (2025–2026)

## Executive Summary

`tqr-core` (`v2.5.0`) is a zero-domain, white-label AI agent microkernel built on `pluggy` (`HOOKSPEC_NAMESPACE = "harness_pack_v1"`, `24` `@hookspec` contracts), flat single-level XDG configuration, atomic Merkle-verified generations (`gen-NNNN`), read-only SQLite FTS5 vaults (`mode=ro&immutable=1`), out-of-git WAL observability (`logs`, `audit`, `monitoring`, `evolution`), and a pure-safe Rust (`#![forbid(unsafe_code)]`) stdio co-process (`tqr-core-rs --serve-stdio`) with a bit-identical Python `3.11+` stdlib fallback.

Between late 2025 and April 2026, the multi-agent ecosystem underwent a major consolidation: `AutoGen` and `Semantic Kernel` transitioned to maintenance mode and merged into **Microsoft Agent Framework 1.0**, while `LangGraph` and `CrewAI` anchored stateful graphs and role-based Crews respectively. Simultaneously, `arXiv:2510.16558` and `arXiv:2602.01129` exposed severe security gaps in unverified Model Context Protocol (MCP) registries and `stdio` JSON-RPC 2.0 tool servers. `tqr-core` targets the orthogonal layer below domain prompts and cloud schedulers: **local-first, zero-leak plugin isolation with deterministic verification and atomic rollback**.

## Key Research Findings (2025–2026)

1. **Microsoft agent consolidation reshapes framework risk:** In late 2025, `microsoft/autogen` entered maintenance mode (with the community forking `AG2`), and by April 2026 `Semantic Kernel` was folded alongside `AutoGen` into **Microsoft Agent Framework 1.0**. Building greenfield infrastructure on legacy `AutoGen` or `Semantic Kernel` packages creates immediate migration debt — [Microsoft Agent Framework / LangGraph / CrewAI comparison](https://www.n-ix.com/), [AutoGen](https://github.com/microsoft/autogen), [Semantic Kernel](https://github.com/microsoft/semantic-kernel).
2. **`LangGraph` owns durable stateful execution, not local XDG/firewall governance:** `LangGraph` expanded with SQLite/Postgres checkpointing, time-travel debugging, and human-in-the-loop interrupts, making it the default runtime for cyclic agent graphs, yet it leaves host IDE adapter projection, XDG secrets isolation, and publication firewalls to adopters — [LangGraph](https://github.com/langchain-ai/langgraph).
3. **`CrewAI` added programmatic `Flows` and enterprise VPC/FedRAMP layers:** `CrewAI` addressed early determinism criticisms by pairing role-based Crews with event-driven `Flows`, but couples orchestration closely to task/agent definitions rather than zero-domain `@hookspec` microkernel contracts — [CrewAI](https://github.com/crewAIInc/crewAI).
4. **MCP `stdio` JSON-RPC 2.0 carries near-zero IPC latency but serious ecosystem risks:** Local `stdio` transports deliver ~0.01 ms p50 loopback overhead, yet *A First Look at the Security Issues in the Model Context Protocol Ecosystem* (`arXiv:2510.16558`) found weak registry vetting and tool-metadata poisoning risks — [arXiv:2510.16558](https://arxiv.org/abs/2510.16558), [Model Context Protocol Spec](https://modelcontextprotocol.info/).
5. **Capability attestation and audit logging are mandatory for multi-server MCP:** *SMCP: Secure Model Context Protocol* (`arXiv:2602.01129`) and `AttestMCP` argue for unified identity, capability attestation, policy enforcement, and immutable audit trails—capabilities `tqr-core` mirrors locally via `audit.sqlite3` hash chains, `verify_skills_lock()`, and 15-event `tqr-hook` v2 `PreToolUse` envelopes — [arXiv:2602.01129](https://arxiv.org/abs/2602.01129).
6. **Python microkernel loaders diverge on sync/async and discovery:** `stevedore` (OpenStack) excels at interchangeable driver classes, `apluggy` wraps `pluggy` for `asyncio`, `Yapsy` scans folder-local `.plugin` descriptors without `pip install`, and raw `importlib.metadata.entry_points()` eliminates framework dependencies altogether. `tqr-core` combines PEP 621 entry points with flat-XDG directory scanning (`~/.local/share/<slug>/plugins/*/pack.toml`) and `packs.lock` state gating (`active|suspended|ignored`) — [apluggy](https://github.com/tvyom/apluggy), [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk).

## Named Competitor Profiles

### `LangGraph` (`langchain-ai/langgraph`)
The industry-standard stateful graph orchestrator built around nodes, edges, and typed state schemas. Supports durable SQLite/Postgres checkpointing, time-travel debugging, and managed platform deployment. Does **not** provide flat XDG configuration, white-label `BrandProfile` rebranding, atomic POSIX `gen-NNNN` rollbacks, or a 5-layer publication firewall.

### `CrewAI` (`crewAIInc/crewAI`)
A high-level role-playing multi-agent framework (`Roles + Tasks`) augmented with event-driven `Flows` and enterprise compliance layers (VPC, FedRAMP High). Optimizes for rapid prototyping of content and research teams rather than zero-domain plugin microkernels or pure-safe Rust stdio acceleration.

### `AutoGen` / `AG2` & `Semantic Kernel` (Merged into Microsoft Agent Framework 1.0)
Legacy `microsoft/autogen` entered maintenance mode in late 2025 (with `AG2` continuing as an independent community fork), and `Semantic Kernel` was folded into **Microsoft Agent Framework 1.0** in April 2026. Strong enterprise .NET/Java/Python connectors, but lacks local-first `mode=ro&immutable=1` FTS5 vaults, `tqr-hook` v2 `<= 8000`-char ceilings, and Merkle-verified generation switching.

### `FastMCP` / `modelcontextprotocol/python-sdk`
The canonical decorator-driven MCP server SDK (`@mcp.tool`, `@mcp.resource`, `@mcp.prompt`) supporting `stdio`, SSE, and Streamable HTTP transports. Ideal for standalone MCP servers, but provides no plugin registry, no `packs.lock` state machine, no evolutionary homeostasis engine, and no local Web OS control plane.

### `stevedore` (OpenStack) & `apluggy`
Specialized Python extension loaders: `stevedore` focuses on driver/backend class loading via `entry_points`, while `apluggy` adds `asyncio` support to `pluggy`. Neither includes `BrandProfile` identity isolation, `harness-pack/v1.1` wire contracts, or out-of-git SQLite WAL observability.

## 10-Dimension Competitive Comparison Matrix

| Dimension | `tqr-core` (`v2.5.0`) | `LangGraph` | `CrewAI` | `AutoGen` / `AG2` | `Semantic Kernel` | `FastMCP` | `stevedore` | `apluggy` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Primary Architectural Layer** | Zero-domain microkernel + OS plane | Stateful graph runtime | Role-based Crews + Flows | Conversational agents | Enterprise SDK (MSAF 1.0) | MCP server SDK | Driver/plugin loader | Async hook wrapper |
| **2. Zero-Domain Plugin Separation** | **Yes** (`24` `@hookspec`, 0 literals) | Partial (custom nodes) | Partial (role templates) | No | Partial (connectors) | Partial (decorators) | **Yes** (drivers) | **Yes** (hooks) |
| **3. Safe Rust Stdio + Python Fallback** | **Yes** (`forbid(unsafe_code)`) | No | No | No | No | No | No | No |
| **4. Flat XDG + Atomic `gen-NNNN` WAL** | **Yes** (Merkle + `os.replace`) | No | No | No | No | No | No | No |
| **5. Native MCP Tools & URI Resources** | **Yes** (`20` tools, `13` URIs) | Via adapter | Via adapter | Via adapter | Via adapter | **Yes** (primary) | No | No |
| **6. `PreToolUse` Hook & 8KB Ceiling** | **Yes** (15 events, 18 caps) | No | No | No | No | No | No | No |
| **7. Read-Only FTS5 Vaults + Palace** | **Yes** (`mode=ro&immutable=1`) | No | No | No | No | No | No | No |
| **8. Out-of-Git SQLite WAL Observability** | **Yes** (4 DBs + self-heal) | Managed/external | Managed/external | No | OTel hooks | No | No | No |
| **9. 5-Layer Publication Firewall** | **Yes** (`publish-audit --strict`) | No | No | No | No | No | No | No |
| **10. 2026 Lifecycle Status** | **Active (`v2.5.0`)** | Active | Active | Maint. mode (`AG2` fork) | Merged (MSAF 1.0) | Active | Active | Active |

## When Competitors Are Strictly Superior

Choose a specialized alternative instead of `tqr-core` when your requirements fall squarely into its lane:

- **Durable cyclic LLM graphs with managed cloud checkpointing and time-travel debugging:** Choose **`LangGraph`** (`langchain-ai/langgraph`).
- **Rapid role-based multi-agent workflows with enterprise VPC/FedRAMP hosting:** Choose **`CrewAI`** (`crewAIInc/crewAI`).
- **Standalone MCP servers with Streamable HTTP/SSE and zero pack ecosystem:** Choose **`FastMCP`** (`modelcontextprotocol/python-sdk`).
- **Greenfield .NET/C#/Java enterprise agent stacks:** Target **Microsoft Agent Framework 1.0** (the successor to legacy `AutoGen` and `Semantic Kernel`).
- **Simple interchangeable storage/formatter drivers in Python:** Choose **`stevedore`**.
- **Async-first `pluggy` hook pipelines without XDG, MCP, or Rust acceleration:** Choose **`apluggy`** (or raw `importlib.metadata.entry_points()`).

## Verified Primary Sources

1. `LangGraph` — `https://github.com/langchain-ai/langgraph`
2. `CrewAI` — `https://github.com/crewAIInc/crewAI`
3. `AutoGen` (maintenance mode notice) — `https://github.com/microsoft/autogen`
4. `Semantic Kernel` — `https://github.com/microsoft/semantic-kernel`
5. `Model Context Protocol` specification — `https://modelcontextprotocol.info/`
6. `modelcontextprotocol/python-sdk` (`FastMCP`) — `https://github.com/modelcontextprotocol/python-sdk`
7. *A First Look at the Security Issues in the Model Context Protocol Ecosystem* — `https://arxiv.org/abs/2510.16558`
8. *SMCP: Secure Model Context Protocol* — `https://arxiv.org/abs/2602.01129`
9. `apluggy` (async `pluggy` wrapper) — `https://github.com/tvyom/apluggy`
10. Agent framework lifecycle comparison (2025–2026) — `https://www.n-ix.com/`

## Architectural Differentiation Summary

`tqr-core` intentionally refuses to compete with `LangGraph` on cloud-managed workflow graphs, with `CrewAI` on prebuilt role-play prompts, or with `FastMCP` on standalone HTTP/SSE tool servers. Its defensible wedge is **single-host, zero-domain operational integrity**:

- **Zero static domain imports:** `PackRegistry.discover()` dynamically mounts `harness-pack/v1.1` batteries, public packs, companion `tqr-maintenance`, and sidecar external plugins from `packs.lock`.
- **Tamper-evident local state:** `TransactionEngine` stages changes into `tmp-gen-NNNN/`, appends hash-chained `wal.jsonl` entries, verifies binary SHA-256 Merkle roots, and swaps `current` via POSIX `os.replace()`.
- **Bounded agent interfaces:** `tqr-hook` v2 enforces an `8000`-character output ceiling, and `tqr-mcp` supports `--profile full|triad|minimal` filtering alongside SHA-256 `verify_skills_lock()` tamper checks.

## Detailed Evaluation Rubric (Domain Fit & Operational Risk)

| Evaluation Axis | Weight | `tqr-core` | `LangGraph` | `CrewAI` | `AutoGen` / `AG2` | `Semantic Kernel` | `FastMCP` |
| :--- | :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| **Local-First Security Boundary** | High | Flat XDG + `0600` secrets + Gate-0 | External / app-layer | Enterprise VPC | External / app-layer | Enterprise IAM | Host-dependent |
| **Zero-Domain Microkernel Purity** | High | `0` hardcoded plugin literals | Custom graph nodes | Role templates | Agent definitions | Connector plugins | Tool decorators |
| **MCP Security Hardening** | High | `verify_skills_lock()` + `audit.sqlite3` | Client-side | Client-side | Client-side | Client-side | Transport-focused |
| **Rollback & Recovery** | High | Merkle `gen-NNNN` + `os.replace()` | Checkpoint replay | Flow retry | None built-in | App-level | Stateless |
| **Language / Runtime Footprint** | Medium | Python `3.11+` + optional Safe Rust | Python / JS | Python | Python / .NET | .NET / Java / Python | Python |
| **Plugin Discovery Model** | Medium | PEP 621 + XDG dir + `packs.lock` | Code registration | Code registration | Code registration | DI / plugins | Decorators |
| **State Storage Backend** | Medium | SQLite WAL (`4` DBs) + `mode=ro` FTS5 | SQLite / Postgres | Memory / DB | In-memory | External store | Stateless |
| **IDE / Host Projection** | Medium | `agy`, `Kilo AI`, 6 host adapters | None built-in | None built-in | None built-in | VS Code extensions | `mcp install` |
| **Public/Private Split Governance** | High | 5-layer `publish-audit --strict` | Manual | Manual | Manual | Manual | Manual |
| **Long-Horizon Maintenance Risk** | High | Low (`v2.5.0`, zero domain debt) | Low (active) | Low (active) | High (maint. mode) | Medium (MSAF 1.0) | Low (active) |

## Migration Guidance from Alternative Stacks

- **From `AutoGen` / `Semantic Kernel`:** Keep existing domain logic in isolated `harness-pack/v1.1` adapters rather than rewriting inside a single vendor SDK. This insulates packs from future framework mergers.
- **From standalone `FastMCP`:** Wrap existing `@mcp.tool` handlers behind `register_mcp_tools()` so they inherit `--profile full|triad|minimal` filtering, `audit.sqlite3` logging, and `packs.lock` pause/resume states without rewriting domain logic.
- **From `LangGraph` / `CrewAI`:** Use `LangGraph` or `CrewAI` inside a domain pack for complex cyclic LLM workflows while delegating local XDG config, secrets, read-only FTS5 vaults, `tqr-hook` v2 ceilings, and publication audits to `tqr-core`.

## Open Research Questions (2026+)

- **Cross-host MCP attestation:** How to pair `SMCP` (`arXiv:2602.01129`) mutual capability attestation with local `stdio` JSON-RPC 2.0 shims without hurting sub-millisecond startup latency.
- **Async hook dispatch:** Whether adopting `apluggy`-style async `@hookimpl` semantics inside `tqr.server` would reduce latency on concurrent REST/Workbench requests while keeping CLI startup synchronous.
- **Sandboxed sidecar plugin execution:** Evaluating OS-level seccomp/namespace wrappers for untrusted external sidecar plugins attached under `~/.local/share/<slug>/plugins/`.
- **Portable `gen-NNNN` snapshots:** Exporting Merkle-verified generation diffs across machines with zero secret leakage.
- **Automated `publish-audit` fuzzing:** Expanding `tests/fuzz/` to continuously probe `publish_audit.py` against obfuscated credential and path-leak encodings.
- **Federation scale:** Benchmarking `PackRegistry.discover()` and `LazyPackRegistry` beyond `100+` concurrent sidecar plugins.
- **Multi-agent budget enforcement:** Tightening `PreToolUse` token and latency ceilings across nested subagent fan-outs.
- **Read-only vault sharding:** Partitioning multi-gigabyte FTS5 corpora across independent `mode=ro&immutable=1` handles to preserve sub-10ms BM25 p95 latency.
- **Standardized `tqr://` URI caching:** Adding conditional ETag validation to read-only MCP resources exposed by `tqr-mcp`.
- **Zero-downtime `tqr-core-rs` upgrades:** Swapping the persistent stdio co-process binary atomically during live `tqr serve` sessions.
- **White-label protocol negotiation:** Formalizing `accepted_protocols` deprecation windows between `harness-pack/v1` and `harness-pack/v1.1`.
- **Deterministic replay:** Recording sanitized `audit.sqlite3` event streams to replay failing hook chains offline.
- **Cross-OS APFS/WSL2 parity:** Continuous matrix testing of `os.replace()` and `flock` semantics on macOS APFS and WSL2 `ext4` vs `/mnt/c`.
- **Minimalist core footprint:** Auditing `CORE_PYTHON_ALLOWLIST` quarterly to keep `tqr-core` strictly zero-domain.
- **Ecosystem observability:** Standardizing OpenTelemetry trace export alongside existing 8-format local exporters.
- **Community plugin signing:** Optional Sigstore/cosign verification for public `catalog.toml` entries.
- **Schema evolution safety:** Automating `migrate_config_schema()` property tests across historical `v2.0..v2.5` configs.
- **Documentation drift immunity:** Running `pytest -q` alongside `compile_genome.py --check` before minor releases.
- **Clean-room reproducibility:** Tracking byte-level determinism of `tqr-core-rs` builds across compiler versions.
- **Operator UX:** Expanding `#view=plugins` and `#view=observability` diagnostics for one-click drift triage.
- **Governance transparency:** Publishing quarterly ecosystem compatibility matrices tied to `VERSIONS.toml`.
- **Failure-mode drills:** Periodically running mutant fault-injection suites (`tests_runtime/`) to verify rollback guarantees.
- **Privacy guarantees:** Ensuring zero telemetry leaves localhost without explicit operator opt-in.
- **Interop with `pluggy` ecosystem:** Maintaining clean compatibility with standard `pytest`-style `@hookspec` / `@hookimpl` decorators.
- **Standards tracking:** Monitoring upcoming 2026 MCP specification revisions for OAuth Resource Server and capability discovery updates.
- **Standards alignment:** Track `ISO/IEC/IEEE 29148` and `MCP` revisions before each minor bump.
- **Verification discipline:** Re-run `pytest -q` after every competitive matrix edit.
