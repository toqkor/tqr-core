# Testing, Fuzzing, and Mutation Verification (`v2.3.0`)

*Diataxis register: Reference and How-To.*

`tqr-core` enforces a 4-tier verification pyramid across Python (`src/tqr/**`) and Rust (`rust/tqr_core_rs/**`) with zero workspace cache pollution (all caches routed to `/tmp`).

## 1. The 4-Tier Verification Pyramid

| Tier | Scope | Tooling / Entrypoint |
| :--- | :--- | :--- |
| **Tier 1: Unit & Contract** | Core microkernel, hooks, CLI, MCP, OS server | `pytest --import-mode=importlib -p no:randomly` |
| **Tier 2: Property-Based** | Algebraic invariants & Rust-vs-Python parity | `tqr-core/tests/property/test_prop_*.py` (Hypothesis `database=None`) |
| **Tier 3: Greybox & Stdio Wire Fuzz** | `sys.monitoring` PEP-669 + Atheris + `31,200+` wire frames | `python3 ci/run_fuzz_gate.py --include-private --mode ci --json` |
| **Tier 4: Dual-Engine Mutation** | 7-op in-memory AST (`>=90%`) + isolated `/tmp` `mutmut` | `python3 ci/run_mutation_gate.py --engine ast --max-mutants 40 --json` |

## 2. Greybox & Stdio Wire Fuzzing (`ci/run_fuzz_gate.py`)

- **Core 8-Target Suite (`tqr-core/tests/fuzz/fuzz_runner.py`):** Exercises dual-kernel parity, Gate-0 & 8,000-char hook ceilings, Triad protocols (`TOON`, `OFS`, `OKF`, `QUIPU`, `QLOOM`), MCP JSON-RPC 2.0, transactions/WAL, RO SQLite/FTS5 vaults, CLI/adapters, observability/evolution, plus `rule_fuzz.py` and `plan_fuzz.py`.
- **Genesis Bare-Stdlib (`python3 -S`):** `tqr-genesis/tests/fuzz/fuzz_genesis_ast_and_sanitizer.py` runs with zero third-party dependencies.
- **Rust Stdio Frame Fuzzer (`tqr-core/rust/tqr_core_rs/tests/fuzz_and_prop_kernels.rs`):** Executes `SplitMix64` property proofs and `31,200+` malformed wire frames across `dispatch_stdio_frame` and `--serve-stdio` (`cargo test --locked --test fuzz_and_prop_kernels`).

## 3. Dual-Engine Mutation Testing (`ci/run_mutation_gate.py`)

- **AST 7-Operator In-Memory Engine (`--engine ast`):** Mutates target ASTs in memory across `AOR`, `ROR`, `COR`, `UOI`, `BCR`, `RVR`, and `EHR` with a `250 ms` `SIGALRM` infinite-loop guard, plus `tqr-core/tests/mutation/rule_mutator.py` (`100%` rule/OKF/Gate-0 defect kill check).
- **`mutmut` Isolated Sandbox (`--engine mutmut`):** Stages target `src/`, `tests/`, and `pyproject.toml` into `/tmp/tqr_mutation_sandbox/` so zero `mutants/` directories ever appear in Git repositories.
