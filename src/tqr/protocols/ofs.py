"""Open Factory Spec (`ofs/v1`) validator and pure-stdlib YAML subset parser."""

from __future__ import annotations

import importlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

OFS_API_VERSION = "ofs/v1"
OFS_VALID_KINDS: frozenset[str] = frozenset({"SoftwareFactory", "FactoryFleet"})

_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_REPOS_INLINE_RE = re.compile(r"^repos\s*:\s*\[")
_REPOS_BLOCK_RE = re.compile(r"^repos\s*:\s*$")
_BLOCK_SCALAR_MARKERS: frozenset[str] = frozenset({">", ">-", ">+", "|", "|-", "|+"})


def strip_yaml_quotes(value: str) -> str:
    """Strip matching surrounding single or double quotes from a YAML token."""
    cleaned = value.strip()
    if len(cleaned) >= 2 and (
        (cleaned[0] == '"' and cleaned[-1] == '"') or (cleaned[0] == "'" and cleaned[-1] == "'")
    ):
        return cleaned[1:-1].strip()
    return cleaned


def parse_yaml_frontmatter(raw: str) -> tuple[dict[str, Any], str]:
    """Parse flat YAML frontmatter fields using pure stdlib (python -S compatible)."""
    normalized = raw.replace("\r\n", "\n")
    lines = normalized.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, normalized

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, normalized

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :]).lstrip("\n")
    fields: dict[str, Any] = {}
    i = 0
    while i < len(fm_lines):
        line = fm_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or line.startswith((" ", "\t")) or ":" not in stripped:
            i += 1
            continue
        key, rest = stripped.split(":", 1)
        key_clean = key.strip()
        rest_clean = rest.strip()
        if rest_clean in {">", ">-", "|", "|-"}:
            i += 1
            block_parts: list[str] = []
            while i < len(fm_lines):
                nxt = fm_lines[i]
                if nxt.startswith((" ", "\t")) or not nxt.strip():
                    if nxt.strip():
                        block_parts.append(nxt.strip())
                    i += 1
                else:
                    break
            fields[key_clean] = " ".join(block_parts).strip()
            continue
        if rest_clean.startswith("[") and rest_clean.endswith("]"):
            inner = rest_clean[1:-1].strip()
            fields[key_clean] = (
                [strip_yaml_quotes(item) for item in inner.split(",") if item.strip()]
                if inner
                else []
            )
            i += 1
            continue
        if not rest_clean:
            i += 1
            items: list[str] = []
            while i < len(fm_lines):
                nxt = fm_lines[i]
                nxt_s = nxt.strip()
                if not nxt_s or nxt_s.startswith("#"):
                    i += 1
                    continue
                if not nxt.startswith((" ", "\t")):
                    break
                if nxt_s.startswith("- "):
                    items.append(strip_yaml_quotes(nxt_s[2:]))
                i += 1
            fields[key_clean] = items
            continue
        fields[key_clean] = strip_yaml_quotes(rest_clean)
        i += 1
    return fields, body


def parse_fleet_repos_yaml(yaml_text: str) -> list[str]:
    """Extract `metadata.repos` items from a fleet factory.yaml manifest using pure stdlib."""
    repos: list[str] = []
    in_repos = False
    repos_indent = -1
    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if _REPOS_INLINE_RE.match(stripped):
            bracket_inner = stripped.split("[", 1)[1].rsplit("]", 1)[0]
            for part in bracket_inner.split(","):
                cleaned = part.strip().strip("\"'")
                if cleaned:
                    repos.append(cleaned)
            in_repos = False
            continue
        if _REPOS_BLOCK_RE.match(stripped):
            in_repos = True
            repos_indent = indent
            continue
        if in_repos:
            if indent <= repos_indent:
                in_repos = False
                continue
            if stripped.startswith("- "):
                item = stripped[2:].strip().strip("\"'")
                if item:
                    repos.append(item)
    return repos


def _strip_inline_comment(line: str) -> str:
    """Strip YAML `#` comments occurring outside single/double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if (
            ch == "#"
            and not in_single
            and not in_double
            and (idx == 0 or line[idx - 1] in (" ", "\t"))
        ):
            return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, delimiter: str) -> list[str]:
    """Split flow YAML sequence/mapping text on delimiter outside quotes and nested brackets."""
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if not in_single and not in_double:
            if ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth -= 1
            elif ch == delimiter and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if in_single or in_double or depth != 0:
        raise ValueError(f"Unbalanced quotes or brackets in YAML flow expression: {text!r}")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value(line: str) -> tuple[str, str] | None:
    """Split a `key: value` mapping line outside quotes, returning None if not a mapping."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if (
            ch == ":"
            and not in_single
            and not in_double
            and (idx + 1 == len(line) or line[idx + 1] in (" ", "\t"))
        ):
            raw_key = line[:idx].strip()
            raw_val = line[idx + 1 :].strip()
            if not raw_key:
                return None
            if (
                len(raw_key) >= 2
                and raw_key[0] == raw_key[-1]
                and raw_key[0] in ("'", '"')
            ):
                raw_key = raw_key[1:-1]
            return raw_key, raw_val
    return None


def _parse_scalar(raw: str) -> Any:
    """Parse a YAML scalar or inline flow list/dict into native Python values."""
    text = raw.strip()
    if not text:
        return None

    if text.startswith("["):
        if not text.endswith("]"):
            raise ValueError(f"Unclosed YAML inline sequence: {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_top_level(inner, ",")]

    if text.startswith("{"):
        if not text.endswith("}"):
            raise ValueError(f"Unclosed YAML inline mapping: {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for entry in _split_top_level(inner, ","):
            kv = _split_key_value(entry)
            if kv is None:
                raise ValueError(f"Invalid inline mapping entry: {entry!r}")
            k, v = kv
            out[k] = _parse_scalar(v)
        return out

    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        out_chars: list[str] = []
        idx = 0
        n = len(inner)
        esc_map = {
            '"': '"',
            "\\": "\\",
            "/": "/",
            "b": "\b",
            "f": "\f",
            "n": "\n",
            "r": "\r",
            "t": "\t",
            "0": "\0",
        }
        while idx < n:
            ch = inner[idx]
            if ch == "\\" and idx + 1 < n:
                nxt = inner[idx + 1]
                if nxt in esc_map:
                    out_chars.append(esc_map[nxt])
                    idx += 2
                    continue
                if nxt == "u" and idx + 6 <= n:
                    hex_part = inner[idx + 2 : idx + 6]
                    if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        out_chars.append(chr(int(hex_part, 16)))
                        idx += 6
                        continue
            out_chars.append(ch)
            idx += 1
        return "".join(out_chars)
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if text[0] in ('"', "'"):
        raise ValueError(f"Unclosed quoted YAML scalar: {text!r}")

    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    if _INT_RE.match(text):
        return int(text)
    if _FLOAT_RE.match(text):
        return float(text)
    return text


def _next_content_line(lines: list[str], start_idx: int) -> tuple[int, int, str] | None:
    """Find next non-blank, non-comment line returning (idx, indent, stripped_content)."""
    idx = start_idx
    total = len(lines)
    while idx < total:
        raw = lines[idx]
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise ValueError(f"Tabs are not permitted for YAML indentation (line {idx + 1}).")
        cleaned = _strip_inline_comment(raw)
        stripped = cleaned.strip()
        if stripped and stripped not in ("---", "..."):
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            return idx, indent, stripped
        idx += 1
    return None


def _parse_block_scalar(
    lines: list[str], start_idx: int, parent_indent: int, marker: str
) -> tuple[str, int]:
    """Consume a folded (`>`, `>-`) or literal (`|`, `|-`) multi-line scalar block."""
    folded = marker.startswith(">")
    strip_trailing = marker.endswith("-")
    keep_trailing = marker.endswith("+")

    idx = start_idx
    total = len(lines)
    collected: list[str] = []
    block_indent: int | None = None

    while idx < total:
        raw = lines[idx]
        if not raw.strip():
            collected.append("")
            idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= parent_indent:
            break
        if block_indent is None:
            block_indent = indent
        collected.append(raw[min(indent, block_indent) :])
        idx += 1

    while collected and collected[-1] == "" and not keep_trailing:
        collected.pop()

    if folded:
        paragraphs: list[str] = []
        current: list[str] = []
        for item in collected:
            if item == "":
                if current:
                    paragraphs.append(" ".join(current))
                    current = []
                else:
                    paragraphs.append("")
            else:
                current.append(item.strip())
        if current:
            paragraphs.append(" ".join(current))
        result = "\n".join(paragraphs)
    else:
        result = "\n".join(collected)

    if not strip_trailing and result and not result.endswith("\n"):
        result += "\n"
    return result, idx


def _parse_sequence(lines: list[str], start_idx: int, seq_indent: int) -> tuple[list[Any], int]:
    """Parse a YAML block sequence starting at `seq_indent`."""
    items: list[Any] = []
    idx = start_idx

    while True:
        nxt = _next_content_line(lines, idx)
        if nxt is None:
            break
        line_idx, indent, content = nxt
        if indent < seq_indent:
            break
        if indent > seq_indent:
            raise ValueError(
                f"Unexpected indentation {indent} inside YAML sequence at line {line_idx + 1}."
            )
        if not (content == "-" or content.startswith("- ")):
            break

        rest = content[2:].strip() if content.startswith("- ") else ""
        idx = line_idx + 1

        if not rest:
            child = _next_content_line(lines, idx)
            if child is not None and child[1] > seq_indent:
                val, idx = _parse_node(lines, child[0], child[1])
                items.append(val)
            else:
                items.append(None)
            continue

        kv = _split_key_value(rest)
        if kv is not None:
            key, val_str = kv
            entry: dict[str, Any] = {}
            inline_indent = seq_indent + 2
            val, idx = _parse_mapping_value(lines, idx, inline_indent, val_str)
            entry[key] = val

            while True:
                cont = _next_content_line(lines, idx)
                if cont is None:
                    break
                c_idx, c_indent, c_content = cont
                if c_indent <= seq_indent:
                    break
                if c_content == "-" or c_content.startswith("- "):
                    raise ValueError(
                        f"Unexpected sequence item inside mapping at line {c_idx + 1}."
                    )
                c_kv = _split_key_value(c_content)
                if c_kv is None:
                    raise ValueError(f"Invalid YAML mapping line at line {c_idx + 1}: {c_content!r}")
                ck, cv_str = c_kv
                c_val, idx = _parse_mapping_value(lines, c_idx + 1, c_indent, cv_str)
                entry[ck] = c_val
            items.append(entry)
        else:
            items.append(_parse_scalar(rest))

    return items, idx


def _parse_mapping_value(
    lines: list[str], next_idx: int, key_indent: int, val_str: str
) -> tuple[Any, int]:
    """Parse the value side of a YAML mapping entry."""
    if val_str in _BLOCK_SCALAR_MARKERS:
        return _parse_block_scalar(lines, next_idx, key_indent, val_str)
    if val_str:
        return _parse_scalar(val_str), next_idx

    child = _next_content_line(lines, next_idx)
    if child is None:
        return None, next_idx
    c_idx, c_indent, c_content = child
    if c_indent > key_indent:
        return _parse_node(lines, c_idx, c_indent)
    if c_indent == key_indent and (c_content == "-" or c_content.startswith("- ")):
        return _parse_sequence(lines, c_idx, c_indent)
    return None, next_idx


def _parse_mapping(lines: list[str], start_idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
    """Parse a YAML block mapping starting at `map_indent`."""
    mapping: dict[str, Any] = {}
    idx = start_idx

    while True:
        nxt = _next_content_line(lines, idx)
        if nxt is None:
            break
        line_idx, indent, content = nxt
        if indent < map_indent:
            break
        if indent > map_indent:
            raise ValueError(
                f"Unexpected indentation {indent} inside YAML mapping at line {line_idx + 1}."
            )
        if content == "-" or content.startswith("- "):
            break

        kv = _split_key_value(content)
        if kv is None:
            raise ValueError(f"Invalid YAML mapping syntax at line {line_idx + 1}: {content!r}")
        key, val_str = kv
        val, idx = _parse_mapping_value(lines, line_idx + 1, map_indent, val_str)
        mapping[key] = val

    return mapping, idx


def _parse_node(lines: list[str], start_idx: int, indent: int) -> tuple[Any, int]:
    nxt = _next_content_line(lines, start_idx)
    if nxt is None:
        return None, start_idx
    line_idx, actual_indent, content = nxt
    if content == "-" or content.startswith("- "):
        return _parse_sequence(lines, line_idx, actual_indent)
    if _split_key_value(content) is not None:
        return _parse_mapping(lines, line_idx, actual_indent)
    return _parse_scalar(content), line_idx + 1


def parse_yaml_subset(yaml_text: str) -> Any:
    """Parse nested YAML mappings, lists, and block scalars using Python stdlib only."""
    lines = yaml_text.splitlines()
    first = _next_content_line(lines, 0)
    if first is None:
        return {}
    node, next_idx = _parse_node(lines, first[0], first[1])
    trailing = _next_content_line(lines, next_idx)
    if trailing is not None:
        raise ValueError(
            f"Unexpected trailing YAML content at line {trailing[0] + 1}: {trailing[2]!r}"
        )
    return node


def load_yaml_document(yaml_text: str) -> dict[str, Any]:
    """Load a YAML mapping document using PyYAML when available or stdlib parser fallback."""
    loaded: Any
    try:
        yaml_mod = importlib.import_module("yaml")
    except ImportError:
        loaded = parse_yaml_subset(yaml_text)
    else:
        try:
            loaded = yaml_mod.safe_load(yaml_text)
        except Exception as exc:
            raise ValueError(f"Invalid YAML: {exc}") from exc

    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError("OFS document must be a YAML mapping at the root.")
    return loaded


def _validate_component_list(
    doc: Mapping[str, Any],
    field_name: str,
    errors: list[str],
    *,
    required_id: bool = True,
) -> list[dict[str, Any]]:
    raw = doc.get(field_name)
    if not isinstance(raw, list) or len(raw) == 0:
        errors.append(f"Missing or empty required list: '{field_name}'.")
        return []
    items: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            errors.append(f"Entry {field_name}[{idx}] must be a mapping.")
            continue
        item_dict = dict(entry)
        if required_id and not str(item_dict.get("id", "")).strip():
            errors.append(f"Entry {field_name}[{idx}] is missing a non-empty 'id'.")
        items.append(item_dict)
    return items


def validate_ofs_document(
    doc_or_path: Mapping[str, Any] | Path | str,
) -> dict[str, Any]:
    """Validate canonical `apiVersion: ofs/v1` or legacy flat `ofs_version` factory specs.

    Accepts a parsed mapping, a `Path` to a `factory.yaml` file (or directory containing one),
    or raw YAML text / path string.
    """
    source_label = "<mapping>"
    doc: Mapping[str, Any]

    if isinstance(doc_or_path, Mapping):
        doc = doc_or_path
    elif isinstance(doc_or_path, Path):
        target = doc_or_path / "factory.yaml" if doc_or_path.is_dir() else doc_or_path
        source_label = str(target)
        if not target.is_file():
            return {
                "valid": False,
                "source": source_label,
                "schema_format": "unknown",
                "private_quarantined": False,
                "allow_public_release": False,
                "errors": [f"OFS manifest file not found: {target}"],
                "warnings": [],
            }
        try:
            doc = load_yaml_document(target.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return {
                "valid": False,
                "source": source_label,
                "schema_format": "unknown",
                "private_quarantined": False,
                "allow_public_release": False,
                "errors": [str(exc)],
                "warnings": [],
            }
    else:
        stripped = doc_or_path.strip()
        cand_path = Path(stripped).expanduser() if "\n" not in stripped and stripped else None
        if cand_path is not None and (cand_path.is_file() or cand_path.is_dir()):
            return validate_ofs_document(cand_path)
        source_label = "<yaml>"
        try:
            doc = load_yaml_document(doc_or_path)
        except ValueError as exc:
            return {
                "valid": False,
                "source": source_label,
                "schema_format": "unknown",
                "private_quarantined": False,
                "allow_public_release": False,
                "errors": [str(exc)],
                "warnings": [],
            }

    errors: list[str] = []
    warnings: list[str] = []

    is_canonical = "apiVersion" in doc or isinstance(doc.get("metadata"), Mapping)
    if is_canonical:
        api_version = str(doc.get("apiVersion", "")).strip()
        if api_version != OFS_API_VERSION:
            errors.append(
                f"Invalid or missing apiVersion: expected {OFS_API_VERSION!r}, got {api_version!r}."
            )

        kind = str(doc.get("kind", "")).strip()
        if not kind:
            errors.append("Missing required field: kind (expected 'SoftwareFactory').")
        elif kind not in OFS_VALID_KINDS:
            warnings.append(f"Unrecognized OFS kind {kind!r}; expected one of {sorted(OFS_VALID_KINDS)}.")

        metadata_raw = doc.get("metadata")
        if not isinstance(metadata_raw, Mapping):
            errors.append("Missing required mapping: metadata.")
            metadata: Mapping[str, Any] = {}
        else:
            metadata = metadata_raw

        name = str(metadata.get("name", "")).strip()
        if not name:
            errors.append("Missing required field: metadata.name.")

        if "private_quarantined" not in metadata:
            errors.append("Missing required boolean: metadata.private_quarantined.")
        elif not isinstance(metadata.get("private_quarantined"), bool):
            errors.append("metadata.private_quarantined must be a boolean.")
        private_quarantined = bool(metadata.get("private_quarantined", False))

        if "allow_public_release" not in metadata:
            errors.append("Missing required boolean: metadata.allow_public_release.")
        elif not isinstance(metadata.get("allow_public_release"), bool):
            errors.append("metadata.allow_public_release must be a boolean.")
        allow_public_release = bool(metadata.get("allow_public_release", False))

        if private_quarantined and allow_public_release:
            errors.append(
                "Conflict: metadata.private_quarantined=true cannot coexist with "
                "metadata.allow_public_release=true."
            )

        workers = _validate_component_list(doc, "workers", errors)
        stages = _validate_component_list(doc, "stages", errors)
        scorers = _validate_component_list(doc, "scorers", errors)

        has_deterministic = any(
            str(s.get("type", "")).strip().lower() == "deterministic" for s in scorers
        )
        if scorers and not has_deterministic:
            warnings.append(
                "No deterministic scorer declared under scorers; recommended for release safety."
            )

        return {
            "valid": len(errors) == 0,
            "source": source_label,
            "schema_format": "ofs/v1",
            "api_version": api_version,
            "kind": kind,
            "name": name,
            "private_quarantined": private_quarantined,
            "allow_public_release": allow_public_release,
            "workers_count": len(workers),
            "stages_count": len(stages),
            "scorers_count": len(scorers),
            "errors": errors,
            "warnings": warnings,
        }

    # Legacy flat ofs_version / version compatibility format.
    ofs_version = doc.get("ofs_version") or doc.get("version")
    if not ofs_version:
        errors.append("Missing required field: apiVersion ('ofs/v1') or legacy ofs_version.")

    private_quarantined = bool(doc.get("private_quarantined", False))
    allow_public_release = bool(doc.get("allow_public_release", False))
    if private_quarantined and allow_public_release:
        errors.append(
            "Conflict: private_quarantined=true cannot coexist with allow_public_release=true."
        )

    gates = doc.get("deterministic_gates") or doc.get("gates")
    if gates is not None and (not isinstance(gates, list) or len(gates) == 0):
        errors.append("deterministic_gates must be a non-empty list when provided.")
    elif gates is None:
        warnings.append("No deterministic_gates declared; recommended for release safety.")

    return {
        "valid": len(errors) == 0,
        "source": source_label,
        "schema_format": "legacy-flat",
        "name": str(doc.get("pack_name") or doc.get("name") or ""),
        "private_quarantined": private_quarantined,
        "allow_public_release": allow_public_release,
        "errors": errors,
        "warnings": warnings,
    }
