# Security Architecture and Publication Firewall (`v2.3.0`)

*Diataxis register: Reference and Explanation.*

This guide details the threat model, Gate-0 and `tqr-hook` v2 security invariants (including PreToolUse envelope isolation and declarative rule scoping), `<= 8000`-character hook guard, `skills-lock.json` integrity verification, read-only FTS5 vault isolation, private pack quarantine locks, and the 5-layer `tqr publish-audit --strict --require-allowlist --require-receipt` firewall enforced by `tqr-core v2.3.0`.

Open-core agent workspaces face a sharp hazard: one stray private domain name, personal path, tampered skill file, or unredacted credential inside a public commit exposes proprietary context permanently in Git history. `tqr-core` neutralizes that risk mechanically through deterministic, fail-closed gates.

## 1. Threat Model and Trust Boundaries

| Threat Vector | Attack Surface | Mechanical Defense |
| :--- | :--- | :--- |
| **Private Domain or PII Leakage** | Core source, docs, tests, `pyproject.toml` | 5-layer `run_publish_audit()` with 41 opaque SHA-256 token digests, 7 path digests, dynamic private-fleet scanning, and 0-Cyrillic gate |
| **Credential Exposure** | Source files, `.env` staging, `config_inspect` | `SEC-001`..`SEC-007`, Shannon entropy (`>= 3.8`), `0600`/`0700` perms, automatic redaction |
| **Trojan Source, Inline `python -c` & Shell Injection** | Prompt inputs, hook payloads, external plugins | Pure-safe `tqr-core-rs`/Python BiDi scan (`CWE_1333_TROJAN_BIDI`), Gate-0 Rule 10 `inline_python_c_guard`, `CWE_78_SHELL_INJECTION` |
| **Projected Skill Tampering** | `~/.local/share/<slug>/skills/*/SKILL.md` | SHA-256 `skills-lock.json` verified by `verify_skills_lock()` and `harness_doctor` |
| **Accidental Source Index Mutation** | External/legacy SQLite FTS5 databases | `VaultMountService` strictly opens `file:<path>?mode=ro&immutable=1` (`0` WAL/SHM writes) |
| **Workbench DOM XSS & CSRF** | Dynamic pack tabs, mutating POST endpoints | `escapeHtml()`, `sanitizeUrl()`, loopback host guard, CSRF protection on all mutating routes |
| **Context Bomb / Hook Overflow** | Oversized hook JSON across 15 events | `enforce_hook_budget()` and 4-stage `format_hook_output()` (`<= 8000` chars) |
| **Concurrent Write Collision** | Parallel agents mutating overlapping paths | 15s TTL `flock` `bernstein_write_lock` blocking exact-file AND parent/child path overlaps |

## 2. Gate-0 and `tqr-hook` v2 Invariants

`tqr-hook` evaluates `15` lifecycle events across `18` capabilities within `MAX_HOOK_OUTPUT_CHARS = 8000`. Six gated events (`UserPromptSubmit`, `PreInvocation`, `PreToolUse`, `SubagentStart`, `TaskCompleted`, `Stop`) block (`decision = "deny"`, `continue = false`) on any violation; clean allow emits silent `{}`. Under `--fail-closed`, malformed stdin JSON exits `1` and policy denials exit `2`.

Built-in Gate-0 rules (`CWE_1333_TROJAN_BIDI`, `RULE_07_SECRET_LEAK`, `RULE_10_INLINE_PYTHON_C`, `RULE_13_NO_LOCALHOST`, `CWE_78_SHELL_INJECTION`, `CWE_79_DOM_XSS`) combine with pack extensions returned by `register_gate0_rules()`, `register_pretool_middleware()`, `register_posttool_verifiers()`, and `register_security_profiles()`.

## 3. Private Pack Quarantine Hard Lock

`tqr-core` isolates private operational packs through four independent locks:

- **Starter Battery Allowlist:** `validate_batteries()` accepts strictly the 12 IDs in `PUBLIC_SAFE_BATTERIES`.
- **Manifest Lock (`tqr.sdk.pack_manifest`):** Setting `tier = "private"` locks `private_quarantined = True` and raises `ValueError` if `allow_public_release = true`.
- **Standalone Firewall Quarantine Lock (`QUARANTINE-LOCK-001`):** `publish_audit.py` inspects `pack.toml` and `factory.yaml` directly and hard-blocks any private pack even when audited outside an umbrella workspace.
- **Machine-Local Attachment Only:** Private packs attach exclusively through local `~/.config/<slug>/packs.lock`, never through core `pyproject.toml`.

## 4. Five-Layer `tqr publish-audit --strict` Firewall

```mermaid
flowchart LR
  Target["Target Repository"] --> L1["Layer 1: Allowlist\nPUBLISH_ALLOWLIST.toml"]
  L1 --> L2["Layer 2: Secrets & Entropy\nSEC-001..007 + >=3.8 bits"]
  L2 --> L3["Layer 3: Privacy & Language\nSHA-256 Digests + Dynamic Fleet + 0 Cyrillic"]
  L3 --> L4["Layer 4: Clean-Room Core\nBoundaryImportGuard AST Check"]
  L4 --> L5["Layer 5: Docs & Receipts\nXSS Check + PUBLISH_RECEIPT.json"]
  L5 --> Verdict{"strict=True &\n0 Findings?"}
  Verdict -->|"Yes"| Pass["PASS (exit 0)"]
  Verdict -->|"No"| Fail["FAIL (exit 1)"]
```

| Layer | Enforced Rules | Defense Summary |
| :--- | :--- | :--- |
| **1. Allowlist** | `ALLOW-001`..`003` | Verifies every tracked file against `PUBLISH_ALLOWLIST.toml` (`--require-allowlist`) |
| **2. Secrets & Entropy** | `SEC-001`..`007`, `SEC-ENV`, `SEC-ENTROPY` | Blocks non-example `.env` files, token prefixes, PEM keys, and `>= 3.8`-bit secrets |
| **3. Privacy & Language** | `LANG-001`, `PRIV-PATH`, `PRIV-TOKEN`, `QUARANTINE-LOCK-001` | Blocks Cyrillic, opaque SHA-256 token/path digests, dynamic private-fleet names, and quarantined packs |
| **4. Clean-Room Core** | `CLEAN-001`..`004` | AST check blocking static `harness_pack_*`/`tqr_pack_*`/`tqr_private_*` imports and pack deps |
| **5. Docs & Receipts** | `DOC-001`..`005` | Blocks raw script tags in Markdown and validates `PUBLISH_RECEIPT.json` (`--require-receipt`, score `>= 80.0`) |

## 5. Constant-Time Cryptography and Permissions Hygiene

- `verify_wal_chain()`, `verify_generation_merkle()`, `verify_attestation()`, `verify_quipu_chain()`, and `PackRegistry` `packs.lock` SHA-256 checks compare digests strictly via `hmac.compare_digest()`.
- `TransactionEngine` enforces mode `0700` on `~/.config/<slug>`, `secrets/`, `~/.local/state/<slug>`, `generations/`, and `backups/`, and mode `0600` on credential `.env` files.
- `tqr serve` binds strictly to `<loopback>:8010` unless `--allow-non-loopback` is passed explicitly.

## When Not to Bypass `publish-audit`

Never disable `--strict`, `--require-allowlist`, or `--require-receipt` to push a public commit. Replace flagged private tokens with neutral synthetic identifiers (`atlas`, `acme-diagnostics`), update `PUBLISH_ALLOWLIST.toml`, and move secrets into `0600` `~/.config/<slug>/secrets/credentials.env`.
