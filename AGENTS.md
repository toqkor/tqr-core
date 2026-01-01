# Agent Router for `tqr-core`

*Diataxis register: Reference.*

This router directs AI coding agents inside `tqr-core` to strict repository invariants, module ownership boundaries, and verification commands.

`tqr-core` ships as a public, zero-domain microkernel, so any leak of private domain logic or personal paths breaks publication gates immediately. Read the relevant module and follow these contracts before editing files.

## Mandatory Repository Invariants

1. **Enforce Zero-Domain Purity:** Never import, register, or name external vertical or private domains inside `tqr-core`. Attach domain commands, MCP tools, HTTP routes, and workflows solely through `harness-pack/v1` packs.

2. **Keep 100% English Text:** Author all code, comments, schemas, tests, and Markdown files in English with zero Cyrillic characters.

3. **Compute Paths Dynamically:** Resolve runtime roots via `Path.home()`, `os.environ`, and `tqr.config.load_config()`. Never hardcode personal home paths or literal loopback IPv4 strings in source or docs; write `<bind_host>:8010` or `loopback port 8010` in documentation.

4. **Preserve Dual-Kernel Parity:** Keep `rust/tqr_core_rs` (`#![forbid(unsafe_code)]` crate-wide `rlib` + persistent `--serve-stdio` worker binary `tqr-core-rs`) and `tqr.kernel.fallback_py` behaviorally identical, because installations without `cargo` run pure Python.

5. **Route Mutations Through `TransactionEngine`:** Implement `--dry-run` with zero disk writes on every config, relocation, rebrand, and generation command, and commit changes through atomic `os.replace()`.

6. **Guard Hooks, Subprocesses, and UI:** Cap hook payloads at `8000` characters via `enforce_hook_budget()`, pass argument lists to subprocesses without shell mode, and wrap dynamic UI strings in `escapeHtml()` and `sanitizeUrl()`.

7. **Maintain `author != verifier`:** Never self-certify release readiness. An independent verifier runs tests, linting, security scans, and `tqr publish-audit --strict` before committing.

## Repository Module Map

Core code splits into foundation modules and host runtime modules with clear interfaces.

| Path | Responsibility |
| :--- | :--- |
| `src/tqr/identity.py`, `config.py` | White-label `BrandProfile`, slug validation, flat XDG loader |
| `src/tqr/sdk/` | `HarnessPackSpec` (19 `@hookspec` contracts), `PackGateway`, `PackRegistry`, `TqrClient` |
| `src/tqr/protocols/` | `OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, and `Gate-0` engines |
| `src/tqr/kernel/`, `rust/tqr_core_rs/` | Safe Rust acceleration crate and pure-Python stdlib fallback |
| `install.py`, `src/tqr/installer/` | 7-step cross-platform installer, 12 starter batteries, adapters |

Runtime hosts and lifecycle commands build on the foundation interfaces above.

| Path | Responsibility |
| :--- | :--- |
| `src/tqr/lifecycle/` | `TransactionEngine`, atomic `gen-NNNN`, rebrand, `publish-audit` |
| `src/tqr/cli/` | `tqr` CLI microkernel and dynamic pack subcommand mounting |
| `src/tqr/hooks/` | 15-event `tqr-hook` lifecycle runner with envelope isolation and `8000`-char ceiling |
| `src/tqr/mcp/` | JSON-RPC 2.0 `stdio` and Streamable HTTP `tqr-mcp` server |
| `src/tqr/server/` | Bidirectional `agy <-> tqr` FastAPI OS server and multi-pane Workbench shell |

## Verification Gate Sequence

Run every check below from the `tqr-core` root after code or documentation edits.

```bash
# Unit tests and linter
pytest -q tests
ruff check .

# Optional Rust kernel tests when cargo is installed
cargo test --manifest-path rust/tqr_core_rs/Cargo.toml

# Live CLI, schema, and zero-leakage publication checks
tqr doctor --json
tqr config validate
tqr publish-audit --strict . --json
```

## Documentation Cascade

Read only the guide matching your task before drafting changes:

* Operational skill and quick onboarding: [SKILL.md](SKILL.md) and [docs/QUICKSTART_AND_ONBOARDING.md](docs/QUICKSTART_AND_ONBOARDING.md)

* Architecture rationale and normative contracts: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SPECIFICATION.md](docs/SPECIFICATION.md)

* Installer, configuration, and troubleshooting: [docs/INSTALL_AND_OPERATIONS.md](docs/INSTALL_AND_OPERATIONS.md), [docs/CONFIGURATION_REFERENCE.md](docs/CONFIGURATION_REFERENCE.md), and [docs/TROUBLESHOOTING_AND_DEBUGGING.md](docs/TROUBLESHOOTING_AND_DEBUGGING.md)

* Pack SDK, CLI/MCP/OS API, and examples: [docs/PACK_SDK_REFERENCE.md](docs/PACK_SDK_REFERENCE.md), [docs/CLI_MCP_AND_OS_API_REFERENCE.md](docs/CLI_MCP_AND_OS_API_REFERENCE.md), and [docs/USAGE_AND_EXAMPLES.md](docs/USAGE_AND_EXAMPLES.md)

* Security firewall, contribution rules, and releases: [docs/SECURITY_AND_PUBLICATION_FIREWALL.md](docs/SECURITY_AND_PUBLICATION_FIREWALL.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md)

## When NOT to Edit `tqr-core`

Do not edit `tqr-core` to add domain-specific prompts, proprietary API routes, private corpora, or custom operational workflows. Author an external `harness-pack/v1` repository instead, and mount it through `tqr pack link`.
