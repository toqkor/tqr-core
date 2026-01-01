# Contributing to `tqr-core`

*Diataxis register: How-To.*

Contributors keep `tqr-core` fast, strictly typed, and free of private domain logic. Read these rules before opening a pull request, because the 5-layer publication firewall blocks any commit that violates zero-domain purity.

## Scope and the Zero-Domain Boundary

Contribute directly to `tqr-core` when improving white-label `BrandProfile` loading, Flat-XDG config validation, `HarnessPackSpec` contracts, dual-kernel algorithms, `TransactionEngine` atomicity, core CLI/MCP/Hook/Server runtimes, or generic starter documentation.

Place domain-specific tools, vertical workflows, proprietary API integrations, or private corpora in external `harness-pack/v1` repositories instead. Never add static imports matching `harness_pack_*` or `tqr_pack_*`, and never add pack packages to `pyproject.toml` dependencies.

## Local Development Setup

Install editable development dependencies in an isolated Python `3.11+` virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

If you modify `rust/tqr_core_rs/`, verify that `cargo` builds and passes unit tests with zero warnings.

## Mandatory Verification Gate

Run the complete local verification suite from the `tqr-core` repository root before submitting a pull request:

```bash
# 1. Unit, integration, CLI, MCP, server, and lifecycle tests
pytest -W error tests

# 2. Linting and strict static typing
ruff check .
mypy --strict src/tqr

# 3. Pure Safe Rust kernel tests (when cargo is available)
cargo test --manifest-path rust/tqr_core_rs/Cargo.toml

# 4. Live Gate-0 scan and 5-layer zero-leakage publication audit
tqr gate0 . --json
tqr publish-audit --strict . --json
```

Every check above must exit `0` with zero findings. If you add or update runnable examples under `examples/`, execute each script against `PYTHONPATH=src` and verify that it leaves zero files behind outside temporary directories.

## Engineering and Dual-Kernel Standards

Follow these invariants across all code changes:

- **Minimal Core Dependencies:** Keep `[project].dependencies` restricted to `pluggy>=1.5.0`. Place optional integrations under `[project.optional-dependencies]` with clean pure-Python fallbacks.

- **Strict Typing and Style:** Start Python modules with `from __future__ import annotations`, pass `mypy --strict`, and follow `ruff` rules (`E`, `F`, `W`, `I`, `UP`, `B`, `SIM`, `C4`, `PIE`, `RUF`, line length `100`).

- **Dual-Kernel Parity:** Keep `rust/tqr_core_rs/src/lib.rs` (`#![forbid(unsafe_code)]`) and `src/tqr/kernel/fallback_py.py` bit-for-bit identical across `scan_bytes`, `sha256_hex`, `merkle_root`, `kahn_toposort`, and `rrf_score`.

- **Transactional Dry-Run Parity:** Route filesystem mutations through `TransactionEngine`, implement `--dry-run` with strict zero disk writes, and preserve legacy workspaces via `legacy_guard_paths`.

- **Safe Subprocess and Hook Ceilings:** Pass explicit argument lists without shell mode, enforce `<= 8000` characters on all hook outputs, and sanitize dynamic HTML with `escapeHtml()` and `sanitizeUrl()`.

## Documentation and Pull Request Checklist

Check every item below before requesting review:

1. **100% English Text:** Confirm zero Cyrillic characters appear anywhere in code, tests, comments, or Markdown.

2. **Zero Personal or Private Leaks:** Confirm zero personal home paths, zero private domain identifiers, zero raw credentials, and zero literal loopback IPv4 addresses appear in committed files. Write `<bind_host>:8010` or `loopback port 8010` in documentation.

3. **Diataxis Isolation and Active Voice:** Match the document's Diataxis quadrant, keep paragraphs concise, use concrete technical subjects, and omit metasyntactic placeholders (`foo`, `bar`, `baz`).

4. **Independent Verification (`author != verifier`):** Record clear test commands and let an independent reviewer verify the diff before merging.

5. **Curated Changelog Entry:** Add user-facing changes under `[Unreleased]` in `CHANGELOG.md` following Keep a Changelog format.

## When Not to Open a Core Pull Request

Do not open a pull request against `tqr-core` to bundle a company-specific workflow, add a private pack name to starter batteries, or bypass `publish-audit` rules. Build a standalone `harness-pack/v1` pack and register it through machine-local `packs.lock` instead.
