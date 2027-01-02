---
type: How-To
title: "Zero-Egress Static Web and Cross-Runtime Verification Guide"
description: "Guide for normative PDF compilation, tri-runtime Python/Rust/JS bisimulation, zero-egress CSP/SRI security, and LXC deploy guards."
tags: [tqr, static-web, csp, sri, unicode, rust, python, javascript, verification, swarm]
status: stable
generated: { by: "agent:umbrella-docs", at: "2026-12-31T09:50:00Z" }
verified: []
stale_after: "2027-06-30"
ccm_layer: umbrella-docs
tqr_version: "2.5.0"
---

# Zero-Egress Static Web and Cross-Runtime Verification Guide

Compile normative PDF standards into deterministic rule bundles that execute identically across Python, Rust, and browser JavaScript. Deliver client-only static apps with zero network egress, strict CSP, and hardened container deploy wrappers.

---

## Quick Navigation

| Section | Focus Area | Verification Target |
| :--- | :--- | :--- |
| [1. PDF & Unicode Hygiene](#1-normative-pdf-standard-compilation-and-unicode-normalization-hygiene) | Normative PDF compilation | SHA-256 pins, TOC state machines, NFC parity |
| [2. Tri-Runtime Bisimulation](#2-tri-runtime-deterministic-rule-engine-bisimulation-python---pure-safe-rust---vanilla-es6) | Python <-> Rust <-> ES6+ | Scalar offsets, safe auto-fix, `< 15 ms` WCET |
| [3. Zero-Egress Static Security](#3-zero-egress-client-only-static-web-security-csp-sri-zero-cssom) | Browser isolation | Strict CSP, SHA-384 SRI, zero CSSOM, zero-FS |
| [4. Contract-First Swarm & LXC](#4-contract-first-bernstein-disjoint-swarm-upstream-first-delivery-and-lxc-subshell-deploy-guards) | Delivery & deploys | Frozen contracts, `ENC*` aliases, `bash -ceu` |

---

## 1. Normative PDF Standard Compilation and Unicode Normalization Hygiene

Published standards often ship only as typeset PDF files with font quirks and split columns. Treat each PDF as an untrusted binary input and compile it through deterministic, hash-verified stages.

### 1.1 Pin Primary PDF Sources with SHA-256

Record the exact SHA-256 digest of every primary standard PDF inside a versioned manifest before running any parser. Fail the build immediately when actual bytes diverge from the pinned digest.

```python
import hashlib
from pathlib import Path

def verify_source_pdf(pdf_path: Path, expected_sha256: str) -> bytes:
    payload = pdf_path.read_bytes()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: {actual} != {expected_sha256}")
    return payload
```

### 1.2 Anchor Section State Machines to the Table of Contents

Regex-only heading scanners drift across chapter boundaries whenever page footers or stray numerals match section patterns. Parse the Table of Contents first to build an authoritative `(section_id, chapter_id, page_start)` index.

Flush the active section buffer inside `_flush()` strictly before mutating chapter or section state variables. This flush-before-advance order prevents the final lines of section `N` from leaking into section `N+1`.

```python
class TocAnchoredCompiler:
    def __init__(self, toc_index: dict[int, str]) -> None:
        self.toc_index = toc_index
        self.current_sec: int | None = None
        self.current_chap: str = ""
        self.buffer: list[str] = []
        self.records: list[dict[str, object]] = []

    def _flush(self) -> None:
        if self.current_sec is not None and self.buffer:
            self.records.append({
                "section": self.current_sec,
                "chapter": self.current_chap,
                "body": "\n".join(self.buffer).strip(),
            })
        self.buffer.clear()

    def on_heading(self, section_num: int) -> None:
        if section_num not in self.toc_index:
            return
        self._flush()
        self.current_sec = section_num
        self.current_chap = self.toc_index[section_num]
```

### 1.3 Unwrap Two-Column Lexicons Geometrically

Raw PDF text extractors interleave left and right columns on the same horizontal baseline. Extract word blocks with `(x0, y0, x1, y1)` coordinates and partition each page around the column gutter midpoint.

Sort the left column top-to-bottom before the right column. Join soft-hyphenated line wraps inside one column while preserving hard entry breaks between distinct dictionary headwords.

### 1.4 Repair Precomposed Latin-Acute Homoglyphs and Recompose NFC

PDF font-subset encoders sometimes emit precomposed Latin-acute letters (`U+00E1`, `U+00E9`, `U+00ED`, `U+00F3`, `U+00FA`) inside non-Latin words to render stressed glyphs. Run a script-context repair table that maps these homoglyphs back to the target script before accent removal.

Strip combining acute stress marks (`U+0301`) by decomposing with `NFD`, filtering `U+0301`, and recomposing immediately with `NFC`. Skipping `NFC` leaves split base-plus-combining graphemes that break equality checks and Trie lookups across runtimes.

```python
import unicodedata

def strip_stress_marks_nfc(text: str, repair_map: dict[int, str]) -> str:
    repaired = text.translate(repair_map)
    decomposed = unicodedata.normalize("NFD", repaired)
    without_acute = "".join(ch for ch in decomposed if ch != "\u0301")
    return unicodedata.normalize("NFC", without_acute)
```

| Stage | Failure Mode | Deterministic Guard |
| :--- | :--- | :--- |
| Source intake | Silent upstream PDF edit | Pin SHA-256 digest in build manifest |
| Section parser | Off-by-one `_flush()` chapter drift | Anchor headings to TOC; flush before advance |
| Column unwrap | Interleaved two-column rows | Partition blocks by `x0` gutter before `y0` sort |
| Accent strip | Split decomposed graphemes | Repair Latin-acute homoglyphs; end with `NFC` |

---

## 2. Tri-Runtime Deterministic Rule Engine Bisimulation (Python <-> Pure-Safe Rust <-> Vanilla ES6+)

Compile one canonical JSON ruleset for three runtimes: Python (`orthography-engine`), Pure-Safe Rust (`#![forbid(unsafe_code)]`), and Vanilla ES6+ (`window.RuleEngineContract`). Run a shared golden corpus in CI to prove byte-for-byte diagnostic parity.

```mermaid
flowchart LR
  Data["Compiled Ruleset\n(Canonical NFC JSON)"] --> Py["Python Stdlib\n(orthography-engine)"]
  Data --> Rs["Pure-Safe Rust\n(#!forbid unsafe_code)"]
  Data --> Js["Vanilla ES6+\n(window.RuleEngineContract)"]
  Py --> Test["Golden Bisimulation Harness\n(rule_id, scalar_start, scalar_end, fix)"]
  Rs --> Test
  Js --> Test
```

### 2.1 Quarantine Homographs and Promote Unambiguous Collocations

Never insert context-dependent single-token homographs into unconditional `SAFE` auto-fix tables. Ambiguous words change meaning by syntax and corrupt user prose during automatic replacement.

Quarantine ambiguous single tokens into advisory diagnostics that require human review. Promote only unambiguous multi-token collocations (two-word or three-word phrases with fixed grammatical cues) into `SAFE` auto-fix rules.

### 2.2 Enforce UTF-16 Code-Unit vs UTF-8 Scalar Offset Parity

Each runtime indexes strings differently once astral code points (`> U+FFFF`, such as emoji) appear in input text. Python counts Unicode scalars, Rust slices UTF-8 bytes, and JavaScript counts UTF-16 code units where astral symbols occupy two slots.

Standardize every rule diagnostic on Unicode scalar indices `(start_scalar, end_scalar)`. Convert Rust byte offsets via `.char_indices()`. Project JavaScript offsets through an explicit lookup map so highlights never drift after astral glyphs.

```javascript
function buildUtf16ToScalarMap(text) {
  const map = new Int32Array(text.length + 1);
  let scalar = 0;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    map[i] = scalar;
    if (step === 2) map[i + 1] = scalar;
    scalar += 1;
    i += step;
  }
  map[text.length] = scalar;
  return map;
}
```

### 2.3 Replace ASCII `\b` and Guard Compounds, Dotfiles, and Links

JavaScript's ASCII `\b` anchor recognizes only `[A-Za-z0-9_]` and misfires on non-Latin scripts, diacritics, and internal apostrophes. Replace `\b` with explicit Unicode property scanners (`\p{L}`, `\p{M}`, `\p{N}` with the `u` flag) across every token rule.

Scan hyphenated compounds by splitting into subatoms while tracking full-token offsets. Flag mixed-script lookalikes inside one subatom without false-flagging valid dual-script technical tokens such as `UTF-8` or `API-v2`.

Guard period-spacing rules against dotfiles (`.env`, `.gitignore`), file extensions (`report.pdf`, `app.min.js`), version tags (`v2.5.0`), and hostnames. Isolate Markdown and wiki links by distinguishing piped links from unpiped links.

In piped links (`[[target|display]]` or `[display](target)`), shield the target span while linting the display label. In unpiped links (`[[target]]` or bare URLs), shield the entire span so rewrites never break navigation targets.

| Scanner Hazard | Failure Behavior | Deterministic Guard |
| :--- | :--- | :--- |
| ASCII `\b` in JS | Breaks non-Latin word edges | Scan `\p{L}`, `\p{M}`, `\p{N}` boundaries |
| Astral emoji offsets | Highlight shifts by `+1` | Use scalar wire offsets + UTF-16 map |
| Dotfiles & extensions | Splits `.env` or `app.js` | Exempt dotfiles, extensions, SemVer |
| Piped vs unpiped links | Corrupts link targets | Shield piped target; shield all unpiped |

### 2.4 Preserve Active Cursor Tokens and Linear `O(N)` WCET Budgets

Live auto-fix frustrates writers when it mutates the word currently under the caret. Implement `protectActiveTokenAtCursor(text, cursor, edits)` to drop `SAFE` edits intersecting `[cursor.start, cursor.end]` and shift the caret by cumulative delta offsets from earlier edits.

```javascript
function protectActiveTokenAtCursor(text, cursor, safeEdits) {
  const active = findTokenBoundsAt(text, cursor.start, cursor.end);
  const kept = [];
  let delta = 0;
  for (const edit of safeEdits) {
    if (edit.start < active.end && edit.end > active.start) continue;
    kept.push(edit);
    if (edit.end <= cursor.start) {
      delta += edit.replacement.length - (edit.end - edit.start);
    }
  }
  return { edits: kept, nextStart: cursor.start + delta, nextEnd: cursor.end + delta };
}
```

Enforce linear `O(N)` worst-case execution time across all three runtimes with a strict `< 15 ms` budget at `100,000` characters. Ban backtracking regular expressions, precompile Trie or prefix-bucket tables, and cap collocation lookahead at a constant window `k`.

---

## 3. Zero-Egress Client-Only Static Web Security (CSP, SRI, Zero-CSSOM)

Client-only rule engines process sensitive manuscripts completely inside browser memory without transmitting user drafts to any server. Lock down asset integrity, browser policies, DOM sinks, and third-party extension hooks together.

### 3.1 Sign Self-Contained Bundles with SHA-384 SRI and Strict CSP

Compile the rule dataset and ES6+ engine into immutable, self-contained static files with zero external CDN dependencies. Append content-addressed cache versions (`?v=<sha256[:10]>`) and emit `integrity="sha384-..."` Subresource Integrity digests automatically during the build.

Serve strict HTTP Content Security Policy headers. Cut off all network egress vectors and lock DOM sinks via Trusted Types.

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
```

Verify that every static bundle manifest records both the `?v=<sha256[:10]>` cache key and the matching `sha384-...` SRI hash. Fail CI immediately when any rendered page references an unsigned or stale bundle version.

### 3.2 Eliminate CSSOM Writes and Block CWE-601 Protocol-Relative URLs

Strict `style-src 'self'` without `'unsafe-inline'` rejects inline style attributes and discourages runtime `.style.*` CSSOM writes. Control visibility with the native `[hidden]` attribute, switch UI states through `element.classList`, and scale charts using SVG `viewBox` attributes.

Validate every dynamic reference link through `sanitizeUrl()` before binding an anchor `href`. Allowlist explicit `https:` (and optional `mailto:`) schemes and strip control bytes. Explicitly reject protocol-relative `'//'` and backslash-normalized `'/\\'` prefixes to stop CWE-601 open redirects.

```javascript
function sanitizeUrl(raw, origin) {
  const trimmed = String(raw || "").trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("/\\")) {
    return null;
  }
  if (/[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed, origin);
    if (parsed.protocol !== "https:" && parsed.protocol !== "mailto:") return null;
    return parsed.href;
  } catch {
    return null;
  }
}
```

### 3.3 Block Browser Exfiltration, Storage Leaks, Clickjacking, and Context Leakage

Browser cloud-spellcheckers and grammar extensions silently upload textarea contents to remote vendor APIs. Harden every editable input and textarea with `spellcheck="false"`, `autocorrect="off"`, `autocapitalize="off"`, `autocomplete="off"`, `data-gramm="false"`, and `data-enable-grammarly="false"`.

Keep user manuscripts strictly in volatile RAM with `0` writes to `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or URL fragments. Verify RAM-only isolation in headless browser tests by asserting zero persisted storage keys after typing and refreshing.

Defend standalone pages against UI redressing by pairing `frame-ancestors 'none'` with a declarative frame guard. When `window.top !== window.self` outside an approved `portal-adapter` origin, set `document.documentElement.dataset.framed = "true"` and conceal interactive controls via `html[data-framed="true"] body` CSS rules.

Build standalone false-positive report cards strictly around one isolated token. Include only `{rule_id, matched_token, engine_version, bundle_hash}` with zero surrounding sentences, zero user identifiers, and manual copy-to-clipboard handoff instead of background telemetry.

| Security Layer | Threat Blocked | Verification Probe |
| :--- | :--- | :--- |
| CSP + SHA-384 SRI | XSS, tampering, network egress | Assert `connect-src 'none'`; `0` requests |
| Zero-CSSOM + `sanitizeUrl` | CSP faults, CWE-601 redirects | Reject `'//'`, `'/\\'`; ban `.style.` writes |
| Spellcheck + RAM-only | Extension and disk draft leaks | Assert `data-gramm="false"`; `0` storage keys |
| `data-framed` + 1-token card | Clickjacking, context leaks | Test `html[data-framed="true"] body` |

### 3.4 Enforce Zero Local-Filesystem Coupling

Zero-egress static apps must also eliminate every browser-to-disk ingress and egress path. Keep user text strictly inside volatile RAM through direct typing and explicit clipboard copy or paste.

Remove `<input type="file">` pickers, `FileReader` calls, and File System Access APIs (`showOpenFilePicker`, `showSaveFilePicker`) from static bundles. Omit `Blob` and `URL.createObjectURL` `.txt` downloads so the app writes zero files to user devices.

Attach `dragover` and `drop` listeners on `window` or the editor root. Block OS file drops whenever `event.dataTransfer.types` includes `"Files"`. This guard blocks local-disk binding and accidental `file://` tab navigation.

```javascript
function blockOsFileDrop(event) {
  const types = event.dataTransfer && event.dataTransfer.types;
  if (!types || !Array.from(types).includes("Files")) return;
  event.preventDefault();
  event.stopPropagation();
  if (event.dataTransfer) event.dataTransfer.dropEffect = "none";
}

window.addEventListener("dragover", blockOsFileDrop, true);
window.addEventListener("drop", blockOsFileDrop, true);
```

| Filesystem Vector | Blocked API or Event | Runtime Guard |
| :--- | :--- | :--- |
| File upload | `<input type="file">`, `FileReader` | `0` picker nodes; `0` reader calls |
| Native FS API | `showOpenFilePicker`, `showSaveFilePicker` | Ban picker APIs in static audit |
| Local export | `Blob`, `URL.createObjectURL` `.txt` | Clipboard copy only; `0` disk writes |
| OS file drop | `dragover`, `drop` (`"Files"`) | Prevent default; block `file://` load |

---

## 4. Contract-First Bernstein-Disjoint Swarm, Upstream-First Delivery, and LXC Subshell Deploy Guards

Parallel agent teams and production container releases fail when interfaces shift mid-flight or shell pipelines swallow errors. Freeze narrow contracts first, separate upstream packages from adapters, and wrap container commands defensively.

### 4.1 Freeze Global Contracts and Enforce Bernstein-Disjoint Waves

Define and freeze a narrow global interface such as `window.RuleEngineContract` before launching Wave-0 parallel agents. Pin method signatures (`version`, `analyze`, `applySafeFixes`, `ruleCatalog`, `engineDigest`) so engine, UI, security, and `portal-adapter` authors never block each other.

Partition every swarm wave into Bernstein-disjoint file sets so concurrent authors never share write targets. Route verification peer-to-peer (`@author -> @verifier -> @author`) with a strictly read-only verifier, waking `@coordinator` only on final sign-off or true blockers.

### 4.2 Keep Upstream Rule IDs Generic and Stage `ONE_WAY_DOOR` Releases

Assign domain-neutral rule codes (`ENC001..ENC006`) inside the canonical upstream `orthography-engine`. Map `ENC*` IDs inside each thin `portal-adapter` instead of duplicating rule logic or JS engines.

Execute releases as sequential `ONE_WAY_DOOR` gates: tag, test, and verify the upstream engine package first. Build and deploy downstream `portal-adapter` bundles only against an immutable upstream release commit and digest.

### 4.3 Harden LXC Subshell Wrappers and Eliminate Bash Precedence Traps

Never execute container-local paths or service commands directly on the outer LXD/LXC host shell. Always invoke container operations via `lxc exec <container> -- bash -ceu '...' < /dev/null` so stdin redirection prevents hangs and `-ceu` aborts on errors or unset variables.

Never chain snapshot or cleanup helpers using unbraced `cmd || true && next_cmd`. Bash parses `||` and `&&` left-to-right with equal precedence. A failed `cmd` triggers `true` (status `0`) and executes `next_cmd` with an empty `$SNAP`, expanding `"$SNAP/target"` to `"/target"`.

Replace short-circuit chains with explicit `if ...; then ...; else ...; fi` blocks and non-empty variable assertions. Verify live deploys locally against `<loopback>` with an explicit `Host` header, and flush reverse-proxy microcache between apply and final verification.

```bash
lxc exec app-container -- bash -ceu '
  SNAP="$(mktemp -d /var/backups/app/snap.XXXXXX)"
  if [[ -z "${SNAP:-}" || ! -d "$SNAP" ]]; then
    echo "snapshot directory missing" >&2
    exit 1
  fi
  if deploy_ctl apply --bundle /srv/releases/current --snapshot "$SNAP"; then
    flush_proxy_microcache /var/cache/proxy/microcache
    deploy_ctl verify --origin-url "<scheme>://<loopback>" --host-header "app.example.org"
  else
    deploy_ctl rollback --snapshot "$SNAP"
    exit 1
  fi
' < /dev/null
```

| Delivery Guard | Failure Prevented | Gate Check |
| :--- | :--- | :--- |
| Frozen `RuleEngineContract` | Cross-agent merge conflicts | Contract schema test before Wave-0 fan-out |
| Generic `ENC*` + aliases | Forked duplicate rule engines | Upstream `ONE_WAY_DOOR` tag before adapter build |
| `bash -ceu ... < /dev/null` | Host-shell path leaks and hangs | Reject host-side container paths in deploy lint |
| Explicit `if` vs `\|\| true &&` | Unset `$SNAP` root expansion | Require `set -ceu` and zero unbraced `\|\| true &&` |

---

## When NOT to Use This Pattern

* **Collaborative Cloud Editors:** Skip `connect-src 'none'` when real-time CRDT sync or server persistence defines the product.
* **Single-Runtime Throwaway Scripts:** Skip tri-runtime bisimulation for internal one-off scripts that never run inside browsers.
* **Third-Party Widget Dashboards:** Skip `trusted-types 'none'` and static SRI bundles when admin portals load dynamic external plugins.
* **Probabilistic LLM Rewriters:** Skip `O(N)` Trie engines when generative style rewriting replaces exact deterministic rule diagnostics.
