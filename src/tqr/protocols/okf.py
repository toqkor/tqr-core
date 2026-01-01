"""Open Knowledge Format (OKF v0.2 / v0.3) frontmatter parser and author != verifier validator."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

ISO_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISO_TIMESTAMP_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$"
)
SUPPORTED_OKF_VERSIONS: frozenset[str] = frozenset({"0.2", "0.3"})
VALID_OKF_STATUSES: frozenset[str] = frozenset({"draft", "review", "stable", "deprecated"})
REQUIRED_OKF_FIELDS: tuple[str, ...] = ("type", "title", "status", "generated")
REQUIRED_BUNDLE_ROOT_FIELDS: tuple[str, ...] = ("okf_version", "title", "description", "license")

_YAML_KEY_VAL_RE = re.compile(r'^([A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')\s*:(?:\s+(.*)|\s*)$')
_INT_SCALAR_RE = re.compile(r"-?\d+")


@dataclass(frozen=True, slots=True)
class OkfValidationResult:
    """Validation outcome for an OKF frontmatter header."""

    valid: bool
    frontmatter: dict[str, Any]
    errors: tuple[str, ...] = ()


def _normalize_yaml_value(value: Any, *, key_name: str | None = None) -> Any:
    """Recursively normalize PyYAML datetime/date scalars and version tokens to strings."""
    if isinstance(value, datetime):
        if value.tzinfo is not None and value.utcoffset() == timedelta(0):
            return value.strftime("%Y-%m-%dT%H:%M:%SZ")
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if key_name == "okf_version" and isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, dict):
        return {
            k: _normalize_yaml_value(v, key_name=str(k) if isinstance(k, str) else None)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_normalize_yaml_value(item) for item in value]
    return value


def _is_valid_iso_date(value: str) -> bool:
    """Validate that value is a real ISO-8601 calendar date (YYYY-MM-DD)."""
    if not ISO_DATE_PATTERN.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _is_valid_iso_timestamp(value: str) -> bool:
    """Validate that value is a real ISO-8601 date or RFC 3339 timestamp."""
    raw = value.strip()
    if not raw or not ISO_TIMESTAMP_PATTERN.fullmatch(raw):
        return False
    if ISO_DATE_PATTERN.fullmatch(raw):
        return _is_valid_iso_date(raw)
    try:
        datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    lower = val.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in {"null", "none", "~"}:
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return _split_inline_items(inner)
    if val.startswith("{") and val.endswith("}"):
        return _parse_inline_mapping(val[1:-1])
    if _INT_SCALAR_RE.fullmatch(val):
        return int(val)
    return val


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            buf.append(ch)
        elif ch in "{[":
            depth += 1
            buf.append(ch)
        elif ch in "}]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _split_inline_items(inner: str) -> list[Any]:
    return [_parse_scalar(part) for part in _split_top_level(inner, ",")]


def _parse_inline_mapping(inner: str) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for entry in _split_top_level(inner, ","):
        if ":" not in entry:
            continue
        key, value = entry.split(":", 1)
        mapping[key.strip().strip('"').strip("'")] = _parse_scalar(value)
    return mapping


def _parse_yaml_key_val(line: str) -> tuple[str, str] | None:
    """Split a YAML mapping line (`key: value`) without confusing URLs (`https://...`)."""
    match = _YAML_KEY_VAL_RE.match(line)
    if match is None:
        return None
    key = match.group(1).strip().strip('"').strip("'")
    val = (match.group(2) or "").strip()
    return key, val


def _parse_block_list(nested_lines: list[str]) -> list[Any]:
    """Parse an indented YAML block list including multi-line list-of-dict entries."""
    items: list[Any] = []
    base_indent = len(nested_lines[0]) - len(nested_lines[0].lstrip(" "))
    sub_idx = 0
    total = len(nested_lines)

    while sub_idx < total:
        cur_line = nested_lines[sub_idx]
        cur_indent = len(cur_line) - len(cur_line.lstrip(" "))
        cur_trim = cur_line.strip()
        if cur_indent != base_indent or not (cur_trim == "-" or cur_trim.startswith("- ")):
            sub_idx += 1
            continue

        after_dash = cur_trim[1:].strip()
        sub_idx += 1

        cont_lines: list[str] = []
        while sub_idx < total:
            next_line = nested_lines[sub_idx]
            next_indent = len(next_line) - len(next_line.lstrip(" "))
            if next_indent > base_indent:
                cont_lines.append(next_line.strip())
                sub_idx += 1
            else:
                break

        first_kv = (
            _parse_yaml_key_val(after_dash)
            if after_dash
            and not (
                (after_dash.startswith("{") and after_dash.endswith("}"))
                or (after_dash.startswith("[") and after_dash.endswith("]"))
                or (after_dash.startswith('"') and after_dash.endswith('"'))
                or (after_dash.startswith("'") and after_dash.endswith("'"))
            )
            else None
        )

        if first_kv is not None:
            item_map: dict[str, Any] = {first_kv[0]: _parse_scalar(first_kv[1])}
            for cline in cont_lines:
                parsed_kv = _parse_yaml_key_val(cline)
                if parsed_kv is not None:
                    item_map[parsed_kv[0]] = _parse_scalar(parsed_kv[1])
            items.append(item_map)
        elif not after_dash and cont_lines:
            parsed_cont = [_parse_yaml_key_val(cline) for cline in cont_lines]
            if all(entry is not None for entry in parsed_cont):
                item_map = {
                    entry[0]: _parse_scalar(entry[1])
                    for entry in parsed_cont
                    if entry is not None
                }
                items.append(item_map)
            else:
                items.append(_parse_scalar(" ".join(cont_lines)))
        else:
            items.append(_parse_scalar(after_dash))

    return items


def _fallback_parse_yaml_block(block: str) -> dict[str, Any]:
    """Minimal stdlib YAML subset parser for OKF v0.2/v0.3 frontmatter headers."""
    result: dict[str, Any] = {}
    lines = block.splitlines()
    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if ":" not in stripped or raw_line.startswith(" "):
            idx += 1
            continue
        key, rest = stripped.split(":", 1)
        key = key.strip().strip('"').strip("'")
        rest = rest.strip()
        if rest:
            result[key] = _parse_scalar(rest)
            idx += 1
            continue

        # Collect indented block children (either list or nested map).
        idx += 1
        nested_lines: list[str] = []
        while idx < len(lines) and (lines[idx].startswith(" ") or not lines[idx].strip()):
            if lines[idx].strip() and not lines[idx].strip().startswith("#"):
                nested_lines.append(lines[idx])
            idx += 1
        if not nested_lines:
            result[key] = None
            continue
        first_trimmed = nested_lines[0].strip()
        if first_trimmed == "-" or first_trimmed.startswith("- "):
            result[key] = _parse_block_list(nested_lines)
        else:
            submap: dict[str, Any] = {}
            for nline in nested_lines:
                parsed_kv = _parse_yaml_key_val(nline.strip())
                if parsed_kv is not None:
                    submap[parsed_kv[0]] = _parse_scalar(parsed_kv[1])
            result[key] = submap
    return result


def parse_frontmatter(markdown_text: str) -> tuple[dict[str, Any], str]:
    """Split YAML frontmatter and body from an OKF Markdown document."""
    normalized = markdown_text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return {}, normalized

    end_match = re.search(r"\n---[ \t]*(?:\n|$)", normalized[4:])
    if end_match is None:
        return {}, normalized

    yaml_block = normalized[4 : 4 + end_match.start()]
    body = normalized[4 + end_match.end() :]

    try:
        import importlib

        yaml_mod: Any = importlib.import_module("yaml")
        loaded = yaml_mod.safe_load(yaml_block)
        frontmatter = _normalize_yaml_value(loaded) if isinstance(loaded, dict) else {}
    except ImportError:
        frontmatter = _fallback_parse_yaml_block(yaml_block)

    return frontmatter, body


def _extract_verifiers(verified_field: Any) -> list[str]:
    verifiers: list[str] = []
    if isinstance(verified_field, str) and verified_field.strip():
        verifiers.append(verified_field.strip())
    elif isinstance(verified_field, dict):
        by_val = verified_field.get("by")
        if isinstance(by_val, str) and by_val.strip():
            verifiers.append(by_val.strip())
    elif isinstance(verified_field, list):
        for entry in verified_field:
            if isinstance(entry, str) and entry.strip():
                verifiers.append(entry.strip())
            elif isinstance(entry, dict):
                by_val = entry.get("by")
                if isinstance(by_val, str) and by_val.strip():
                    verifiers.append(by_val.strip())
    return verifiers


def validate_okf_frontmatter(frontmatter: dict[str, Any]) -> OkfValidationResult:
    """Validate OKF v0.2/v0.3 metadata invariants including strict author != verifier separation."""
    errors: list[str] = []

    if not isinstance(frontmatter, dict) or not frontmatter:
        return OkfValidationResult(
            valid=False,
            frontmatter={},
            errors=("Missing or empty OKF YAML frontmatter",),
        )

    normalized_fm: dict[str, Any] = _normalize_yaml_value(dict(frontmatter))

    okf_version = normalized_fm.get("okf_version")
    if okf_version is not None:
        ver_str = str(okf_version).strip()
        if ver_str.lower().startswith("v"):
            ver_str = ver_str[1:]
        if ver_str not in SUPPORTED_OKF_VERSIONS:
            errors.append(
                f"Unsupported okf_version {okf_version!r}: "
                f"expected one of {sorted(SUPPORTED_OKF_VERSIONS)}"
            )
        else:
            normalized_fm["okf_version"] = ver_str

    is_bundle_root = "okf_version" in normalized_fm and "type" not in normalized_fm
    required_fields = REQUIRED_BUNDLE_ROOT_FIELDS if is_bundle_root else REQUIRED_OKF_FIELDS
    for required_key in required_fields:
        if required_key not in normalized_fm or normalized_fm[required_key] in (None, ""):
            errors.append(f"Missing required OKF field: {required_key}")

    status = normalized_fm.get("status")
    if status is not None and str(status) not in VALID_OKF_STATUSES:
        errors.append(
            f"Invalid OKF status {status!r}: expected one of {sorted(VALID_OKF_STATUSES)}"
        )

    author_id: str | None = None
    generated = normalized_fm.get("generated")
    if isinstance(generated, dict):
        gen_by = generated.get("by")
        gen_at = generated.get("at")
        if not isinstance(gen_by, str) or not gen_by.strip():
            errors.append("OKF generated.by must be a non-empty actor identifier")
        else:
            author_id = gen_by.strip()
        if not isinstance(gen_at, str) or not _is_valid_iso_timestamp(gen_at):
            errors.append("OKF generated.at must be a non-empty valid ISO timestamp")
    elif generated is not None:
        errors.append("OKF generated must be a mapping with 'by' and 'at' fields")

    if author_id is None and isinstance(normalized_fm.get("author"), str):
        author_id = normalized_fm["author"].strip()

    verified_raw = normalized_fm.get("verified")
    if isinstance(verified_raw, list):
        for entry in verified_raw:
            if isinstance(entry, dict) and entry.get("at") is not None:
                v_at = entry.get("at")
                if not isinstance(v_at, str) or not _is_valid_iso_timestamp(v_at):
                    errors.append(
                        f"OKF verified.at must be a valid ISO timestamp, got {v_at!r}"
                    )

    verifiers = _extract_verifiers(verified_raw)
    if author_id is not None:
        norm_author = author_id.casefold()
        for verifier_id in verifiers:
            if verifier_id.casefold() == norm_author:
                errors.append(
                    f"OKF author != verifier violated: {author_id!r} cannot self-verify"
                )

    stale_after = normalized_fm.get("stale_after")
    if stale_after is not None:
        stale_str = str(stale_after).strip()
        if not _is_valid_iso_date(stale_str):
            errors.append(
                f"OKF stale_after must be a valid ISO calendar date (YYYY-MM-DD), got {stale_after!r}"
            )

    tags = normalized_fm.get("tags")
    if tags is not None and (
        not isinstance(tags, list) or not all(isinstance(t, str) for t in tags)
    ):
        errors.append("OKF tags must be a list of strings")

    return OkfValidationResult(
        valid=len(errors) == 0,
        frontmatter=normalized_fm,
        errors=tuple(errors),
    )


def validate_okf_document(markdown_text: str) -> OkfValidationResult:
    """Parse and validate an OKF Markdown document."""
    frontmatter, _ = parse_frontmatter(markdown_text)
    return validate_okf_frontmatter(frontmatter)
