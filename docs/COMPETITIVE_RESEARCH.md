# Competitive Research: `tqr-core` vs Agent Frameworks & Microkernels (2024–2026)

## Executive Summary

`tqr-core` (`v2.5.0`) occupies a distinct engineering wedge: a **zero-domain, white-label AI agent microkernel** built on `pluggy` with a pure-safe Rust (`#![forbid(unsafe_code)]`) stdio co-process, flat single-level XDG runtime roots, read-only SQLite FTS5 vaults, out-of-git WAL observability, and transactional `gen-NNNN` generations.

Unlike full-stack agent frameworks that bundle domain prompts, cloud telemetry, or distributed compute schedulers, `tqr-core` isolates orchestration mechanics behind `24` `@hookspec` contracts (`harness-pack/v1.1`) so public batteries, private domain packs, and external sidecar plugins evolve independently.

## Key Findings (2024–2026)

1. **Zero-domain microkernels eliminate publication leaks:** Separating generic runtime mechanics behind `pluggy` `@hookspec`/`@hookimpl` contracts prevents credentials and private workflows from leaking into open-source cores — `https://github.com/pytest-dev/pluggy`.
2. **Rust cores with Python interfaces dominate CLI/runtime performance:** `uv` (~90k+ stars), `ruff` (~50k+ stars), and `pydantic-core` (~1.8k stars) prove that shipping a Rust engine behind a Python API yields 10x–100x speedups while preserving ergonomic UX — `https://github.com/astral-sh/uv`, `https://github.com/astral-sh/ruff`, `https://github.com/pydantic/pydantic-core`.
3. **Pure-safe stdio co-processes avoid `cdylib`/FFI complexity:** Running `tqr-core-rs --serve-stdio` with `#![forbid(unsafe_code)]` and a bit-identical Python fallback eliminates platform wheel-matrix friction compared to native C-ABI extensions — `https://github.com/PyO3/maturin`.
4. **Multi-agent frameworks are consolidating around stateful graphs and MCP:** `LangGraph` (~46k+ stars) leads durable graph execution, `CrewAI` (~62k+ stars) leads role-playing Crews, `FastMCP` (~26k–29k+ stars) leads decorator-driven MCP servers, while `AutoGen` (~62k+ stars) is in maintenance mode — `https://github.com/langchain-ai/langgraph`, `https://github.com/crewAIInc/crewAI`, `https://gofastmcp.com/`, `https://github.com/microsoft/autogen`.
5. **Hybrid SQLite FTS5 + graph retrieval beats pure vector search for identifiers:** Local-first memory layers pair BM25 lexical search with graph traversal because embeddings miss exact error codes, API routes, and file paths — `https://coworker.ai/`, `https://xerj.org/`.

---

## 1. Competitive Comparison Matrix

| Dimension | `tqr-core` (`v2.5.0`) | LangGraph | AutoGen | CrewAI | FastMCP | Semantic Kernel | Ray | `pluggy` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Layer** | Zero-domain agent microkernel + OS control plane | Stateful graph / state-machine orchestrator | Conversational multi-agent framework | High-level role-playing Crews + Flows | MCP server SDK (`@mcp.tool`) | Enterprise model-agnostic SDK (C#/Python) | Distributed AI compute engine | Hook-based Python plugin microkernel |
| **Domain / Plugin Separation** | **Yes** (0 hardcoded plugin literals, `24` `@hookspec`s) | Partial (custom nodes) | No | Partial (role templates) | Partial (tool decorators) | Partial (plugins/skills) | N/A (infra layer) | **Yes** (`@hookspec` / `@hookimpl`) |
| **Rust Safe Core + Stdlib Fallback** | **Yes** (`#![forbid(unsafe_code)]` stdio RPC + Python) | No | No | No | No | No | Partial (C++/Raylet) | No |
| **Flat XDG + Atomic Generations** | **Yes** (`gen-NNNN`, WAL, Merkle rollback) | No | No | No | No | No | No | No |
| **Native MCP Server + Resources** | **Yes** (`20` core tools, `13` `tqr://` resources) | Via adapter | Via adapter | Via adapter | **Yes** (primary focus) | Via adapter | No | No |
| **Read-Only FTS5 Vaults + Palace** | **Yes** (`mode=ro&immutable=1` + PPR/FSRS v5) | No | No | No | No | No | No | No |
| **5-Layer Publication Firewall** | **Yes** (`publish-audit --strict`) | No | No | No | No | No | No | No |
| **2025–2026 Trajectory** | Active (`v2.5.0`) | Active (~46k+ stars) | **Maintenance mode / archived** | Active (~62k+ stars) | Active (~26k–29k+ stars) | Active (~28.9k+ stars) | Active (~44.6k+ stars) | Industry standard |

---

## 2. Category Profiles

### Multi-Agent Orchestrators (`LangGraph`, `CrewAI`, `AutoGen`, `Semantic Kernel`)
- **`langchain-ai/langgraph`** (~46k+ stars) is the dominant production runtime for durable checkpointing, human-in-the-loop interrupts, and sub-graphs. It does not ship flat XDG configuration, publication firewalls, or white-label plugin microkernels.
- **`crewAIInc/crewAI`** (~62k+ stars, +47% YoY growth) optimizes for low-boilerplate role-playing Crews and event-driven Flows. It couples orchestration closely to agent/task definitions rather than `pluggy` contracts.
- **`microsoft/autogen`** (~62k+ stars) is in **maintenance mode / archived** as Microsoft pivots to Microsoft Agent Framework.
- **`microsoft/semantic-kernel`** (~28.9k+ stars) anchors enterprise .NET/Python integrations and model-agnostic connectors, without local POSIX atomic generation lifecycles.

### MCP & Memory Substrate (`FastMCP`, `Mem0`, `Graphiti`, `Letta`, `Cognee`)
- **`FastMCP`** (`gofastmcp.com`, integrated into `modelcontextprotocol/python-sdk`, ~26k–29k+ stars) excels at decorator-driven MCP servers (`@mcp.tool`, `@mcp.resource`, `@mcp.prompt`) with `stdio`, SSE, and Streamable HTTP transports. `tqr-core` shares the zero-friction `stdio` ergonomics while adding `--profile full|triad|minimal`, `skills-lock.json` SHA-256 tamper checks, and dynamic pack-contributed tools/resources.
- Pure vector memory misses exact identifiers (error codes, file paths, API routes). Like modern local-first substrates (`Mem0`, `Graphiti`, `Letta`, `Cognee`), `tqr-core` pairs **SQLite FTS5 (BM25 lexical search)** inside `VaultMountService` (`mode=ro&immutable=1`) with graph traversal (`PalaceGraph` Personalized PageRank + FSRS v5).

### Compute & Microkernel Foundations (`Ray`, `pluggy`, `uv`, `ruff`)
- **`ray-project/ray`** (~44.6k+ stars) operates below agent frameworks as a distributed compute engine (Train, vLLM, RLlib). `tqr-core` intentionally stays single-host local POSIX (`<bind_host>:8010/os`) and delegates remote GPU/compute bursts to optional bridges (`tqr.bridges.compute`).
- **`pytest-dev/pluggy`** provides the exact `@hookspec` / `@hookimpl` pattern `tqr-core` builds upon, adding `BrandProfile`, `harness-pack/v1.1`, `packs.lock` state management (`active|suspended|ignored`), and out-of-git observability.
- **`astral-sh/uv`** (~90k+ stars), **`astral-sh/ruff`** (~50k+ stars), and **`pydantic/pydantic-core`** (~1.8k stars) validate the "Rust core, Python interface" pattern; `tqr-core` adapts this with a pure-safe `#![forbid(unsafe_code)]` stdio co-process (`tqr-core-rs --serve-stdio`) so users never need `cdylib`/FFI or a Rust toolchain to run the bit-identical Python fallback.

---

## 3. When to Choose Competitors Instead

- **Single-script prototypes or throwaway notebooks:** Use plain Python or `pydantic-ai`.
- **Standalone MCP servers with no pack ecosystem:** Use **`FastMCP`** (`modelcontextprotocol/python-sdk`).
- **Cloud-scale distributed LLM training or serving:** Use **`Ray`**.
- **Cyclic LLM graph workflows with managed cloud checkpointing:** Use **`LangGraph`**.
- **Rapid role-playing multi-agent demos:** Use **`CrewAI`**.
- **Enterprise .NET/C# host environments:** Use **`Semantic Kernel`**.
- **Minimal Python plugin discovery without XDG/MCP/WAL:** Use **`pluggy`** directly.

### Operational Trade-Off Summary

- Adopting `tqr-core` pays off when teams need reproducible flat-XDG runtime isolation, split-visibility public/private pack governance, atomic generation rollback, and zero-domain Rust/Python parity on a single host.
- For ephemeral scripts or cloud-managed multi-tenant workflows, lighter single-layer libraries reduce operational surface area.

---

## 4. Verified Primary Sources

1. `astral-sh/uv` — `https://github.com/astral-sh/uv`, `https://docs.astral.sh/uv/`
2. `astral-sh/ruff` — `https://github.com/astral-sh/ruff`, `https://docs.astral.sh/ruff/`
3. `PyO3/pyo3` & `PyO3/maturin` — `https://github.com/PyO3/pyo3`, `https://github.com/PyO3/maturin`
4. `pydantic/pydantic-core` & `pydantic/pydantic-ai` — `https://github.com/pydantic/pydantic-core`, `https://github.com/pydantic/pydantic-ai`
5. FastMCP & MCP Python SDK — `https://gofastmcp.com/`, `https://github.com/modelcontextprotocol/python-sdk`
6. `langchain-ai/langgraph` — `https://github.com/langchain-ai/langgraph`
7. `crewAIInc/crewAI` — `https://github.com/crewAIInc/crewAI`
8. `microsoft/autogen` (maintenance mode notice) — `https://github.com/microsoft/autogen`
9. `microsoft/semantic-kernel` — `https://github.com/microsoft/semantic-kernel`
10. `ray-project/ray` — `https://github.com/ray-project/ray`
11. `pytest-dev/pluggy` — `https://github.com/pytest-dev/pluggy`
12. Mem0 / Graphiti / Letta / Cognee comparisons (2025–2026) — `https://coworker.ai/`, `https://xerj.org/`, `https://mnemoverse.com/`

---

## 5. Summary Recommendation

Choose `tqr-core` when you need a **single-host, zero-domain agent microkernel** with flat single-level XDG runtime roots, `#![forbid(unsafe_code)]` Rust stdio acceleration with Python fallback, read-only SQLite FTS5 vaults, out-of-git WAL observability, and strict public/private pack separation.

- **Public/private split safety:** 5-layer `publish-audit --strict --require-allowlist --require-receipt`.
- **Reversible operations:** Atomic `gen-NNNN` generations with Merkle verification and `rollback_generation()`.
- **Composability:** `24` `@hookspec` contracts over `harness-pack/v1.1`, `20` MCP core tools, `13` `tqr://` resources, and `76` REST routes.
- **No daemon sprawl:** Single local POSIX workspace; zero cloud lock-in or background container requirements.
