"""Domain-agnostic Gate-0 text scanner and hook budget enforcer."""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tqr.kernel import get_kernel
from tqr.kernel.rust_bridge import try_rust_gate0_scan_batch

DEFAULT_MAX_HOOK_CHARS = 8000

# Build security regexes cleanly without literal trigger patterns in source.
_IPV4_LOOPBACK_RE = re.compile(
    r"\b" + "127" + r"\." + "0" + r"\." + "0" + r"\." + "1" + r"\b"
)
_LOCALHOST_RE = re.compile(r"\blocal" + r"host\b", re.IGNORECASE)
_RFC1918_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
_SHELL_TRUE_RE = re.compile(r"\bshell\s*" + r"=\s*True\b")
_OS_SYSTEM_RE = re.compile(r"\bos\." + r"system\s*\(")
_PRIVATE_KEY_RE = re.compile(
    r"-----" + r"BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    + "gh" + "p_[A-Za-z0-9]{20,}"
    + "|"
    + "github_" + "pat_[A-Za-z0-9_]{20,}"
    + "|"
    + "AK" + "IA[0-9A-Z]{16}"
    + "|"
    + "sk" + "-[A-Za-z0-9]{20,}"
    + r")\b"
)
_RAW_DOM_SINK_RE = re.compile(
    r"(?:\." + "inner" + r"HTML\s*=|\bdocument\." + r"write\s*\()"
)
_BIDI_BYTES: tuple[bytes, ...] = tuple(
    ch.encode("utf-8")
    for ch in "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)

_CORE_PREFILTER_NO_LOOPBACK_RE = re.compile(
    r"-----"
    + r"BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
    + r"|\b(?:"
    + "gh" + "p_[A-Za-z0-9]{20,}"
    + "|"
    + "github_" + "pat_[A-Za-z0-9_]{20,}"
    + "|"
    + "AK" + "IA[0-9A-Z]{16}"
    + "|"
    + "sk" + "-[A-Za-z0-9]{20,}"
    + r")\b"
    + r"|\bshell\s*" + r"=\s*True\b"
    + r"|\bos\." + r"system\s*\("
    + r"|(?:\." + "inner" + r"HTML\s*=|\bdocument\." + r"write\s*\()"
)
_CORE_PREFILTER_WITH_LOOPBACK_RE = re.compile(
    _CORE_PREFILTER_NO_LOOPBACK_RE.pattern
    + r"|\b" + "127" + r"\." + "0" + r"\." + "0" + r"\." + "1" + r"\b"
    + r"|\blocal" + r"host\b"
    + r"|\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    + r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
    re.IGNORECASE,
)


@functools.lru_cache(maxsize=512)
def _compile_extra_pattern(pattern_spec: str, flags: int) -> re.Pattern[str]:
    return re.compile(pattern_spec, flags)


@dataclass(frozen=True, slots=True)
class Gate0Violation:
    """Single Gate-0 invariant violation found in scanned text."""

    rule_id: str
    message: str
    line: int | None = None
    severity: str = "HIGH"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "message": self.message,
            "line": self.line,
            "severity": self.severity,
        }


def _apply_extra_rule(rule: Any, text: str) -> list[Gate0Violation]:
    """Execute one pack-supplied Gate-0 rule (callable or regex mapping)."""
    violations: list[Gate0Violation] = []
    if callable(rule):
        raw = rule(text)
        if not raw:
            return violations
        for item in raw:
            if isinstance(item, Gate0Violation):
                violations.append(item)
            elif isinstance(item, dict):
                violations.append(
                    Gate0Violation(
                        rule_id=str(item.get("rule_id", "PACK_CUSTOM_RULE")),
                        message=str(item.get("message", "Pack Gate-0 rule violation")),
                        line=item.get("line"),
                        severity=str(item.get("severity", "HIGH")),
                    )
                )
        return violations

    if isinstance(rule, dict):
        rule_id = str(rule.get("rule_id", "PACK_CUSTOM_RULE"))
        message = str(rule.get("message", f"Matched prohibited pattern ({rule_id})"))
        severity = str(rule.get("severity", "HIGH"))
        pattern_spec = rule.get("pattern")
        if isinstance(pattern_spec, str):
            raw_flags = rule.get("flags", 0)
            flags = int(raw_flags) if isinstance(raw_flags, int) else 0
            compiled = _compile_extra_pattern(pattern_spec, flags)
        elif isinstance(pattern_spec, re.Pattern):
            compiled = pattern_spec
        else:
            return violations

        if not compiled.search(text):
            return violations

        for line_no, line_text in enumerate(text.splitlines(), start=1):
            if compiled.search(line_text):
                violations.append(
                    Gate0Violation(
                        rule_id=rule_id,
                        message=message,
                        line=line_no,
                        severity=severity,
                    )
                )
    return violations


def scan_text(
    text: str,
    *,
    allow_loopback: bool = False,
    extra_rules: list[Any] | None = None,
) -> list[Gate0Violation]:
    """Scan text against domain-agnostic Gate-0 invariants and optional pack rules."""
    violations: list[Gate0Violation] = []
    if not text:
        return violations

    # Fast byte-level BiDi Trojan Source detection via dual-kernel (skip ASCII-only text).
    if not text.isascii():
        kernel = get_kernel()
        bidi_hits = kernel.scan_bytes(text.encode("utf-8"), _BIDI_BYTES)
        seen_bidi_lines: set[int] = set()
        for _pat_idx, _offset, line_no in bidi_hits:
            if line_no not in seen_bidi_lines:
                seen_bidi_lines.add(line_no)
                violations.append(
                    Gate0Violation(
                        rule_id="CWE_1333_TROJAN_BIDI",
                        message="Prohibited Unicode BiDi control character detected",
                        line=line_no,
                        severity="CRITICAL",
                    )
                )

    prefilter = (
        _CORE_PREFILTER_NO_LOOPBACK_RE if allow_loopback else _CORE_PREFILTER_WITH_LOOPBACK_RE
    )
    if prefilter.search(text):
        for line_no, line_text in enumerate(text.splitlines(), start=1):
            if not prefilter.search(line_text):
                continue
            if _PRIVATE_KEY_RE.search(line_text) or _TOKEN_PREFIX_RE.search(line_text):
                violations.append(
                    Gate0Violation(
                        rule_id="RULE_07_SECRET_LEAK",
                        message="Potential unredacted secret or private key material detected",
                        line=line_no,
                        severity="CRITICAL",
                    )
                )

            if not allow_loopback and (
                _IPV4_LOOPBACK_RE.search(line_text)
                or _LOCALHOST_RE.search(line_text)
                or _RFC1918_RE.search(line_text)
            ):
                violations.append(
                    Gate0Violation(
                        rule_id="RULE_13_NO_LOCALHOST",
                        message="Loopback or RFC1918 private network address detected",
                        line=line_no,
                        severity="HIGH",
                    )
                )

            if _SHELL_TRUE_RE.search(line_text) or _OS_SYSTEM_RE.search(line_text):
                violations.append(
                    Gate0Violation(
                        rule_id="CWE_78_SHELL_INJECTION",
                        message="Unsafe shell execution pattern detected",
                        line=line_no,
                        severity="HIGH",
                    )
                )

            if _RAW_DOM_SINK_RE.search(line_text):
                violations.append(
                    Gate0Violation(
                        rule_id="CWE_79_DOM_XSS",
                        message="Unsanitized DOM sink assignment detected",
                        line=line_no,
                        severity="HIGH",
                    )
                )

    if extra_rules:
        for rule in extra_rules:
            violations.extend(_apply_extra_rule(rule, text))

    return violations


def scan_files_batch(
    files: Sequence[tuple[Path, bool]],
    *,
    extra_rules_per_file: Sequence[list[Any] | None] | None = None,
) -> list[tuple[bool, list[Gate0Violation]]]:
    """Batch-scan files using Opcode 15 Rust accelerator when available, else Python fallback."""
    if not files:
        return []

    rust_items = [(True, bool(allow_lb), str(fp)) for fp, allow_lb in files]
    rust_res = try_rust_gate0_scan_batch(rust_items)
    if rust_res is not None and len(rust_res) == len(files):
        out: list[tuple[bool, list[Gate0Violation]]] = []
        for idx, (read_ok, raw_hits) in enumerate(rust_res):
            if not read_ok:
                out.append((False, []))
                continue
            viols = [
                Gate0Violation(
                    rule_id=rule_id,
                    message=msg,
                    line=line_no,
                    severity=sev,
                )
                for rule_id, msg, line_no, sev in raw_hits
            ]
            scoped = (
                extra_rules_per_file[idx]
                if extra_rules_per_file is not None and idx < len(extra_rules_per_file)
                else None
            )
            if scoped:
                try:
                    text = files[idx][0].read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    out.append((False, []))
                    continue
                for rule in scoped:
                    viols.extend(_apply_extra_rule(rule, text))
            out.append((True, viols))
        return out

    fallback_out: list[tuple[bool, list[Gate0Violation]]] = []
    for idx, (fp, allow_lb) in enumerate(files):
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            fallback_out.append((False, []))
            continue
        scoped = (
            extra_rules_per_file[idx]
            if extra_rules_per_file is not None and idx < len(extra_rules_per_file)
            else None
        )
        fallback_out.append(
            (True, scan_text(text, allow_loopback=allow_lb, extra_rules=scoped or None))
        )
    return fallback_out


def enforce_hook_budget(payload: str, max_chars: int = DEFAULT_MAX_HOOK_CHARS) -> str:
    """Enforce Gate-0 Rule 21 hook output character ceiling strictly (<= max_chars)."""
    if max_chars <= 0:
        raise ValueError(f"max_chars must be positive, got {max_chars}")
    if len(payload) <= max_chars:
        return payload

    # If payload is a JSON object, emit a compact valid JSON envelope within budget.
    stripped = payload.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            envelope: dict[str, Any] = {
                "truncated": True,
                "original_chars": len(payload),
                "max_chars": max_chars,
                "preview": "",
            }
            base_len = len(json.dumps(envelope, ensure_ascii=True, separators=(",", ":")))
            avail = max_chars - base_len
            if avail > 0:
                envelope["preview"] = payload[:avail]
                encoded = json.dumps(envelope, ensure_ascii=True, separators=(",", ":"))
                while len(encoded) > max_chars and avail > 0:
                    avail -= max(1, len(encoded) - max_chars)
                    envelope["preview"] = payload[: max(0, avail)]
                    encoded = json.dumps(envelope, ensure_ascii=True, separators=(",", ":"))
                if len(encoded) <= max_chars:
                    return encoded
            compact_min = json.dumps({"truncated": True}, separators=(",", ":"))
            if len(compact_min) <= max_chars:
                return compact_min

    marker = f"\n...[TRUNCATED to <= {max_chars} chars]"
    if max_chars <= len(marker):
        return payload[:max_chars]
    return payload[: max_chars - len(marker)] + marker
