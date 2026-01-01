# Security Policy

*Diataxis register: Reference.*

`tqr-core` enforces defense-in-depth security across configuration, plugins, lifecycle hooks, local HTTP services, and public releases. Treat any bypass of these guards as a security vulnerability and report it privately.

## Supported Versions

Only the active `2.x` release line receives security fixes and firewall digest updates.

| Version | Security Support |
| :--- | :--- |
| `2.0.x` | Supported |
| `< 2.0.0` | Unsupported |

## Reporting a Vulnerability

Do not open public GitHub issues or pull requests for unpatched security vulnerabilities. Public disclosure before remediation exposes downstream white-label forks and local developer workstations.

Report vulnerabilities privately through GitHub Security Advisories for this repository. Include the following details in every report:

1. Affected module path, CLI subcommand, MCP tool, or HTTP endpoint.
2. Minimal reproduction steps or failing test case using synthetic data with zero real credentials.
3. Observed security impact and expected invariant behavior.
4. Platform details (`linux`, `wsl2`, or `macos`) and Python version.

Maintainers acknowledge private reports within 48 hours and coordinate a fix before public advisory publication.

## Architectural Security Guarantees

`tqr-core` builds seven mechanical security boundaries into the zero-domain microkernel:

- **Minimal Runtime Dependency Surface:** Core requires only `pluggy>=1.5.0` at runtime, keeping supply-chain exposure narrow.

- **Pure Safe Rust Kernel:** The optional `tqr_core_rs` crate enforces `#![forbid(unsafe_code)]` with zero external crate dependencies, while `tqr.kernel.fallback_py` mirrors every operation in Python 3.11+ stdlib.

- **Constant-Time Cryptographic Comparisons:** WAL chain checks, generation Merkle verification, and QUIPU attestation checks compare digests with `hmac.compare_digest()` to prevent timing leaks.

- **Subprocess and DOM Injection Defenses:** Core code avoids shell execution mode in subprocess calls, scans for Unicode BiDi Trojan Source controls, and guards Workbench HTML strings with `escapeHtml()`, `sanitizeUrl()`, and script-safe JSON escaping.

- **Hard Hook Character Ceiling:** `tqr-hook` and `enforce_hook_budget()` cap every hook manifest and runtime response at `<= 8000` characters.

- **Loopback-Only Default Control Plane:** `tqr serve` refuses non-loopback bind hosts unless an operator passes `--allow-non-loopback` explicitly.

- **Strict Secret Permissions and Quarantine:** Secrets directories enforce `0700`, credential files enforce `0600`, `config_inspect` redacts secret values, and private packs lock `allow_public_release = false`.

## Private Pack Quarantine Contract

`PackInfo` and `load_pack_manifest()` enforce a hard invariant on private packs. Any `pack.toml` declaring `tier = "private"` sets `private_quarantined = true` and rejects `allow_public_release = true` with `ValueError`. Likewise, `/api/v1/factory/ofs/validate` rejects any Open Factory Spec (`factory.yaml`) combining `private_quarantined: true` with `allow_public_release: true`.

Before any public commit, run `tqr publish-audit --strict . --json` to execute all five firewall layers: allowlist gating, secret and Shannon entropy scanning, opaque SHA-256 private-identifier plus zero-Cyrillic checks, clean-room zero-pack validation, and documentation hygiene checks. Read [docs/SECURITY_AND_PUBLICATION_FIREWALL.md](docs/SECURITY_AND_PUBLICATION_FIREWALL.md) for the full threat model and rule catalog.

## When Not to Rely Solely on Core Guards

Core guards protect local workstations and public release pipelines, yet they do not replace host OS isolation or asymmetric cryptography. Pair `tqr-core` with container sandboxes when running untrusted third-party packs, and add external code-signing envelopes when distributing binaries across untrusted networks.
