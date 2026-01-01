"""Token-Oriented Object Notation (TOON) compact lossless serializer.

Pure-stdlib tabular serializer preserving exact Python scalar and nested JSON
types (`None`, `bool`, `int`, `float`, `str`, `list`, `dict`, and missing keys)
while minimizing token overhead for LLM agent context exchange.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

_MISSING = object()
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_SPECIAL_STRING_LITERALS = frozenset(
    {
        "true",
        "false",
        "null",
        "~",
        "nan",
        "inf",
        "+inf",
        "-inf",
        "infinity",
        "+infinity",
        "-infinity",
    }
)


def _escape_cell(text: str) -> str:
    """Escape backslashes, pipes, and newlines for single-line TOON cells."""
    out: list[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "|":
            out.append("\\|")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        else:
            out.append(ch)
    return "".join(out)


def _unescape_cell(text: str) -> str:
    """Reverse `_escape_cell` in a single left-to-right pass."""
    out: list[str] = []
    idx = 0
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch == "\\" and idx + 1 < n:
            nxt = text[idx + 1]
            if nxt == "\\":
                out.append("\\")
                idx += 2
                continue
            if nxt == "|":
                out.append("|")
                idx += 2
                continue
            if nxt == "n":
                out.append("\n")
                idx += 2
                continue
            if nxt == "r":
                out.append("\r")
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _split_unescaped_pipes(line: str) -> list[str]:
    """Split a TOON row or header line on unescaped `|` delimiters."""
    cells: list[str] = []
    buf: list[str] = []
    idx = 0
    n = len(line)
    while idx < n:
        ch = line[idx]
        if ch == "\\" and idx + 1 < n:
            buf.append(ch)
            buf.append(line[idx + 1])
            idx += 2
            continue
        if ch == "|":
            cells.append("".join(buf))
            buf.clear()
            idx += 1
            continue
        buf.append(ch)
        idx += 1
    cells.append("".join(buf))
    return cells


def _is_ambiguous_string(value: str) -> bool:
    """Return True when a plain string must be JSON-quoted to preserve type fidelity."""
    if value == "":
        return True
    if value.startswith(('"', "[", "{")):
        return True
    stripped = value.strip()
    if stripped.lower() in _SPECIAL_STRING_LITERALS:
        return True
    try:
        float(stripped)
    except ValueError:
        return False
    return True


def _encode_value(value: Any) -> str:
    """Encode a cell value into compact TOON cell representation."""
    if value is _MISSING:
        return "~"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        if _is_ambiguous_string(value):
            return _escape_cell(json.dumps(value, ensure_ascii=False))
        return _escape_cell(value)
    if isinstance(value, (list, dict)):
        return _escape_cell(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
    raise TypeError(f"Unsupported TOON value type: {type(value).__name__}")


def _decode_value(raw_cell: str) -> Any:
    """Decode a raw TOON cell string back to its original Python value."""
    unescaped = _unescape_cell(raw_cell)
    if unescaped == "~":
        return _MISSING
    if unescaped == "null":
        return None
    if unescaped == "true":
        return True
    if unescaped == "false":
        return False
    if unescaped.startswith(('"', "[", "{")):
        return json.loads(unescaped)
    lowered = unescaped.lower()
    if lowered in {"nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}:
        return float(unescaped)
    if _INT_RE.match(unescaped):
        return int(unescaped)
    if _FLOAT_RE.match(unescaped):
        return float(unescaped)
    return unescaped


def encode_toon(records: list[dict[str, Any]]) -> str:
    """Encode a list of dictionaries into Token-Oriented Object Notation (TOON)."""
    if not isinstance(records, list):
        raise TypeError("records must be a list of dicts")
    if not records:
        return "@cols:"

    cols: list[str] = []
    seen: set[str] = set()
    for rec in records:
        if not isinstance(rec, dict):
            raise TypeError("Each item in records must be a dict")
        for key in rec:
            skey = str(key)
            if skey not in seen:
                seen.add(skey)
                cols.append(skey)

    header = f"@cols: {'|'.join(_escape_cell(c) for c in cols)}" if cols else "@cols:"
    rows: list[str] = []
    for rec in records:
        if not cols:
            rows.append("")
        else:
            cells = [_encode_value(rec.get(col, _MISSING)) for col in cols]
            rows.append("|".join(cells))
    return "\n".join([header, *rows])


def decode_toon(toon_text: str) -> list[dict[str, Any]]:
    """Decode a TOON string back into a list of dictionaries."""
    if not isinstance(toon_text, str):
        raise TypeError("toon_text must be a str")
    if not toon_text:
        return []

    normalized = toon_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    header = lines[0]
    if header.startswith("@cols: "):
        raw_cols = header[7:]
        cols = [_unescape_cell(c) for c in _split_unescaped_pipes(raw_cols)]
    elif header.startswith("@cols:"):
        raw_cols = header[6:]
        cols = [_unescape_cell(c) for c in _split_unescaped_pipes(raw_cols)] if raw_cols else []
    else:
        raise ValueError("Invalid TOON header: expected '@cols:' on first line")

    row_lines = lines[1:]
    if cols and row_lines and row_lines[-1] == "":
        row_lines = row_lines[:-1]
    if not row_lines:
        return []

    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(row_lines, start=2):
        if not cols:
            if line != "":
                raise ValueError(f"Line {line_no}: expected empty row for 0-column TOON table")
            records.append({})
            continue
        raw_cells = _split_unescaped_pipes(line)
        if len(raw_cells) != len(cols):
            raise ValueError(
                f"Line {line_no}: expected {len(cols)} columns, found {len(raw_cells)}"
            )
        rec: dict[str, Any] = {}
        for col, raw_cell in zip(cols, raw_cells, strict=True):
            val = _decode_value(raw_cell)
            if val is not _MISSING:
                rec[col] = val
        records.append(rec)
    return records


__all__ = ["decode_toon", "encode_toon"]
