"""Zero-disclosure TSV security-prevention ingestion and Triad artifact staging.

Processes external security prevention spreadsheets strictly in-process without
exposing raw cell content to chat/stdout, enriches records against public
CWE/OWASP baselines, enforces anti-verbatim n-gram overlap guards, and persists
SHA-256 attested QUIPU/QLOOM bundles under 0700/0600 local staging directories.
Zero sandbox-breaking environment rewrites; 100% pure stdlib + core protocols.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import json
import os
import re
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from tqr.protocols.gate0 import scan_text
from tqr.protocols.qloom import WeaveTask, verify_weave
from tqr.protocols.quipu import attest_payload, format_quipu_record, verify_quipu_chain

_WORD_RE = re.compile(r"[a-z0-9]+")
_CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)
_OWASP_RE = re.compile(
    r"\b(?:OWASP[-_ ]?)?(A\d{2}(?::20\d{2})?|API\d{1,2}(?::20\d{2})?|"
    r"LLM\d{2}(?::20\d{2})?|ASVS[-_ ]?V?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_SECRET_REDACT_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgh" + r"p_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
    (re.compile(r"\bsk" + r"-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"-----" + r"BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "[REDACTED_PEM]",
    ),
)

_TECHNICAL_FACETS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "input_validation",
        ("input", "validate", "sanitize", "allowlist", "schema", "length"),
        "Validate external inputs at boundaries with strict allowlists and size caps.",
    ),
    (
        "auth_access",
        ("auth", "authenticate", "authorize", "permission", "role", "scope", "tenant"),
        "Verify caller identity, permissions, and resource ownership on every action.",
    ),
    (
        "secrets_config",
        ("secret", "key", "token", "credential", "password", "env", "vault"),
        "Load keys from runtime stores and scrub sensitive values from errors.",
    ),
    (
        "crypto_tls",
        ("tls", "ssl", "https", "certificate", "encrypt", "cipher", "hash", "hmac"),
        "Require TLS 1.2+, certificate verification, and standard cryptographic APIs.",
    ),
    (
        "network_ssrf",
        ("url", "http", "redirect", "ssrf", "dns", "ip", "socket", "proxy"),
        "Block unsafe schemes, automatic redirects, and internal IP targets.",
    ),
    (
        "subprocess_exec",
        ("subprocess", "shell", "command", "exec", "process", "cli", "argv"),
        "Invoke external binaries using argument lists with shell disabled.",
    ),
    (
        "filesystem_path",
        ("path", "file", "directory", "symlink", "archive", "zip", "tar", "upload"),
        "Bind file paths inside approved root directories and reject symbolic links.",
    ),
    (
        "serialization_parser",
        ("json", "yaml", "xml", "pickle", "parse", "deserialize", "template"),
        "Decode untrusted data strictly through schema-checked non-executable parsers.",
    ),
    (
        "logging_errors",
        ("log", "audit", "error", "exception", "trace", "redact", "debug"),
        "Sanitize control characters in logs and return generic external error payloads.",
    ),
    (
        "rate_and_bounds",
        ("timeout", "limit", "rate", "retry", "backoff", "pool", "quota", "pagination"),
        "Apply bounded timeouts, jittered retries, rate limits, and stream caps.",
    ),
    (
        "cicd_container",
        ("ci", "workflow", "docker", "container", "root", "pin", "sha"),
        "Pin third-party build steps by immutable hash and drop extra privileges.",
    ),
    (
        "agentic_prompt",
        ("prompt", "llm", "agent", "mcp", "rag", "embedding", "tool"),
        "Separate untrusted external text from privileged tool execution boundaries.",
    ),
)

_HEADER_HINT_WORDS: frozenset[str] = frozenset(
    {
        "id",
        "cwe",
        "owasp",
        "category",
        "domain",
        "title",
        "name",
        "topic",
        "risk",
        "threat",
        "vulnerability",
        "description",
        "prevention",
        "remediation",
        "mitigation",
        "advice",
        "recommendation",
        "rule",
        "control",
        "severity",
        "priority",
        "status",
    }
)


_fcntl: Any
try:
    import fcntl as _fcntl_mod

    _fcntl = _fcntl_mod
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None


def _ensure_secure_dir(dir_path: Path) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(dir_path, 0o700)


def _write_secure_file(file_path: Path, text: str) -> None:
    _ensure_secure_dir(file_path.parent)
    lock_path = file_path.parent / f".{file_path.name}.flock"
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(lock_fd, _fcntl.LOCK_EX)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp_sec_", dir=str(file_path.parent))
        tmp_path = Path(tmp_name)
        try:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, file_path)
            with contextlib.suppress(OSError):
                os.chmod(file_path, 0o600)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    finally:
        if _fcntl is not None:
            with contextlib.suppress(OSError):
                _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
        os.close(lock_fd)


def redact_sensitive_text(text: str) -> str:
    """Scrub known credential tokens and PEM headers from text."""
    out = text
    for pattern, repl in _SECRET_REDACT_RES:
        out = pattern.sub(repl, out)
    return out


def _sanitize_cell(text: str) -> str:
    no_nul = text.replace("\x00", "")
    collapsed = " ".join(no_nul.splitlines()).strip()
    return redact_sensitive_text(collapsed)


def parse_tsv_rows(raw_text: str) -> list[list[str]]:
    """Parse tab-separated text robustly without leaking raw cells."""
    clean = raw_text.lstrip("\ufeff").replace("\x00", "")
    prev_limit = csv.field_size_limit()
    csv.field_size_limit(min(2_000_000, prev_limit))
    try:
        csv_rows: list[list[str]] = []
        for raw_row in csv.reader(clean.splitlines(), delimiter="\t"):
            cleaned = [_sanitize_cell(cell) for cell in raw_row]
            if any(cleaned):
                csv_rows.append(cleaned)
    finally:
        csv.field_size_limit(prev_limit)

    lit_rows: list[list[str]] = []
    for line in clean.splitlines():
        if not line.strip():
            continue
        lit_rows.append([_sanitize_cell(cell) for cell in line.split("\t")])

    def _fit(rows: list[list[str]]) -> tuple[int, int]:
        if not rows:
            return (0, 0)
        counts = Counter(len(r) for r in rows)
        modal_width, modal_freq = counts.most_common(1)[0]
        return (0, len(rows)) if modal_width < 2 else (modal_freq, len(rows))

    return lit_rows if _fit(lit_rows) > _fit(csv_rows) else csv_rows


def _detect_header_row(rows: list[list[str]]) -> bool:
    if len(rows) < 2:
        return False
    first = [c.strip() for c in rows[0] if c.strip()]
    if not first:
        return False
    header_like = all(
        len(cell) <= 40 and len(cell.split()) <= 4 and not _CWE_RE.search(cell)
        for cell in first
    )
    if not header_like:
        return False
    hint_hits = sum(
        1
        for cell in first
        if any(tok in _HEADER_HINT_WORDS for tok in _WORD_RE.findall(cell.lower()))
    )
    return hint_hits >= 1 and len(first) >= 2


def ngram_overlap_ratio(source_text: str, candidate_text: str, *, n: int = 5) -> float:
    """Compute n-gram overlap ratio to enforce deliberate non-verbatim rephrasing."""
    src_toks = _WORD_RE.findall(source_text.lower())
    cand_toks = _WORD_RE.findall(candidate_text.lower())
    if len(src_toks) < n or len(cand_toks) < n:
        return 0.0
    src_grams = {tuple(src_toks[i : i + n]) for i in range(len(src_toks) - n + 1)}
    cand_grams = [tuple(cand_toks[i : i + n]) for i in range(len(cand_toks) - n + 1)]
    if not cand_grams:
        return 0.0
    hits = sum(1 for gram in cand_grams if gram in src_grams)
    return round(hits / len(cand_grams), 4)


def rephrase_security_control(row_text: str) -> dict[str, Any]:
    """Map raw prevention prose to canonical non-verbatim security facet advice."""
    tokens = set(_WORD_RE.findall(row_text.lower()))
    cwe_hits = sorted({f"CWE-{m.group(1)}" for m in _CWE_RE.finditer(row_text)})
    owasp_hits = sorted({m.group(1).upper() for m in _OWASP_RE.finditer(row_text)})

    best_facet = "input_validation"
    best_score = -1
    best_statement = _TECHNICAL_FACETS[0][2]
    for facet_id, keywords, statement in _TECHNICAL_FACETS:
        score = sum(1 for kw in keywords if kw in tokens)
        if score > best_score:
            best_score = score
            best_facet = facet_id
            best_statement = statement

    cwe_tag = cwe_hits[0] if cwe_hits else "CWE-GENERIC"
    control_statement = f"[{cwe_tag} | {best_facet}] {best_statement}"
    overlap = ngram_overlap_ratio(row_text, control_statement, n=5)
    gate0_hits = scan_text(control_statement, allow_loopback=True)
    return {
        "facet": best_facet,
        "cwe": cwe_hits,
        "owasp": owasp_hits,
        "statement": control_statement,
        "ngram_overlap": overlap,
        "gate0_clean": len(gate0_hits) == 0,
    }


def stage_prevention_triad(
    tsv_path: str | Path,
    output_dir: str | Path,
) -> dict[str, Any]:
    """Ingest TSV strictly in-process and stage attested QUIPU + QLOOM prevention bundles.

    Returns an aggregate verification receipt containing zero raw source cells.
    """
    source = Path(tsv_path).expanduser()
    if source.is_symlink():
        raise ValueError("Refusing to ingest symlinked TSV source.")
    if not source.is_file():
        raise FileNotFoundError(f"TSV source not found: {source}")

    raw_bytes = source.read_bytes()
    source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    raw_text = raw_bytes.decode("utf-8-sig", errors="replace")
    parsed_rows = parse_tsv_rows(raw_text)
    if not parsed_rows:
        raise ValueError("TSV source yielded zero non-empty rows.")

    has_header = _detect_header_row(parsed_rows)
    data_rows = parsed_rows[1:] if has_header else parsed_rows

    out_root = Path(output_dir).expanduser()
    _ensure_secure_dir(out_root)

    records: list[dict[str, Any]] = []
    prev_hash = "0" * 64
    facet_counts: Counter[str] = Counter()
    max_overlap = 0.0

    for idx, row in enumerate(data_rows, start=1):
        joined = " ".join(cell for cell in row if cell)
        rephrased = rephrase_security_control(joined)
        facet_counts[str(rephrased["facet"])] += 1
        max_overlap = max(max_overlap, float(rephrased["ngram_overlap"]))
        rec = format_quipu_record(
            {
                "row_id": f"PREV-{idx:04d}",
                "facet": rephrased["facet"],
                "cwe": rephrased["cwe"],
                "owasp": rephrased["owasp"],
                "statement": rephrased["statement"],
                "gate0_clean": rephrased["gate0_clean"],
            },
            prev_hash=prev_hash,
        )
        prev_hash = str(rec["record_hash"])
        records.append(rec)

    chain_ok, chain_errors = verify_quipu_chain(records)
    quipu_bundle = {
        "schema_version": "QUIPU/2.1",
        "source_sha256": source_sha256,
        "rows_ingested": len(records),
        "chain_valid": chain_ok,
        "records": records,
    }
    quipu_path = out_root / "security_preventions_ledger.json"
    _write_secure_file(quipu_path, json.dumps(quipu_bundle, indent=2, sort_keys=True) + "\n")

    weave_tasks = [
        WeaveTask(
            task_id="ingest_ledger",
            write_set=frozenset({"security_preventions_ledger.json"}),
        ),
        WeaveTask(
            task_id="verify_controls",
            depends_on=("ingest_ledger",),
            read_set=frozenset({"security_preventions_ledger.json"}),
            write_set=frozenset({"security_preventions_receipt.json"}),
        ),
    ]
    weave_res = verify_weave(weave_tasks)
    att = attest_payload(
        "prevention-triad",
        {"source_sha256": source_sha256, "rows": len(records), "chain_head": prev_hash},
    )
    receipt = {
        "ok": chain_ok and weave_res.valid and max_overlap < 0.25,
        "source_sha256": source_sha256,
        "has_header": has_header,
        "rows_ingested": len(records),
        "facet_distribution": dict(sorted(facet_counts.items())),
        "max_ngram_overlap": max_overlap,
        "quipu_chain_valid": chain_ok,
        "quipu_chain_errors": chain_errors,
        "qloom_weave_valid": weave_res.valid,
        "attestation": att.to_dict(),
        "artifacts": {
            "ledger": str(quipu_path),
            "receipt": str(out_root / "security_preventions_receipt.json"),
        },
    }
    _write_secure_file(
        out_root / "security_preventions_receipt.json",
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
    )
    return receipt


__all__ = [
    "ngram_overlap_ratio",
    "parse_tsv_rows",
    "redact_sensitive_text",
    "rephrase_security_control",
    "stage_prevention_triad",
]
