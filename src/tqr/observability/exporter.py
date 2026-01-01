"""Multi-format observability exporter supporting 8 formats with CSV formula & HTML XSS guards."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from tqr.config import utc_now_z as _utc_now_z
from tqr.observability.formatter import (
    format_audit_ansi,
    format_logs_ansi,
    format_service_table_ansi,
)

SUPPORTED_EXPORT_FORMATS: tuple[str, ...] = (
    "json",
    "jsonl",
    "ndjson",
    "csv",
    "tsv",
    "txt",
    "ansi",
    "md",
    "markdown",
    "html",
)

_FORMAT_META: dict[str, tuple[str, str]] = {
    "json": ("application/json; charset=utf-8", "json"),
    "jsonl": ("application/x-ndjson; charset=utf-8", "jsonl"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "tsv": ("text/tab-separated-values; charset=utf-8", "tsv"),
    "txt": ("text/plain; charset=utf-8", "txt"),
    "ansi": ("text/plain; charset=utf-8", "ansi.log"),
    "md": ("text/markdown; charset=utf-8", "md"),
    "html": ("text/html; charset=utf-8", "html"),
}

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")

_DEFAULT_COLUMNS_BY_KIND: dict[str, tuple[str, ...]] = {
    "logs": (
        "id",
        "ts_utc",
        "level",
        "service",
        "component",
        "trace_id",
        "event_code",
        "duration_ms",
        "message",
        "context_json",
    ),
    "audit": (
        "seq",
        "audit_id",
        "ts_utc",
        "actor",
        "action",
        "target",
        "category",
        "outcome",
        "severity",
        "prev_hash",
        "record_hash",
    ),
    "services": (
        "service_id",
        "label",
        "kind",
        "source",
        "state",
        "enabled",
        "healthy",
        "latency_ms",
        "endpoint_or_path",
        "last_error",
    ),
}

_HTML_PILL_COLORS: dict[str, tuple[str, str]] = {
    "TRACE": ("#8b949e", "rgba(139,148,158,0.16)"),
    "DEBUG": ("#39d0d8", "rgba(57,208,216,0.16)"),
    "INFO": ("#58a6ff", "rgba(88,166,255,0.16)"),
    "AUDIT": ("#d2a8ff", "rgba(210,168,255,0.18)"),
    "WARN": ("#f0b429", "rgba(240,180,41,0.18)"),
    "WARNING": ("#f0b429", "rgba(240,180,41,0.18)"),
    "ERROR": ("#ff7b72", "rgba(255,123,114,0.18)"),
    "CRITICAL": ("#ffffff", "#b91c1c"),
    "SECURITY": ("#ffffff", "#991b1b"),
    "HEAL": ("#0b0f14", "#3fb950"),
    "ACTIVE": ("#3fb950", "rgba(63,185,80,0.16)"),
    "ENABLED": ("#58a6ff", "rgba(88,166,255,0.16)"),
    "AVAILABLE": ("#39d0d8", "rgba(57,208,216,0.16)"),
    "DEACTIVATED": ("#f0b429", "rgba(240,180,41,0.18)"),
    "BROKEN": ("#ff7b72", "rgba(255,123,114,0.22)"),
    "REPAIRED": ("#3fb950", "rgba(63,185,80,0.25)"),
}


def normalize_export_format(fmt: str) -> str:
    """Normalize format alias (`ndjson` -> `jsonl`, `markdown` -> `md`) and validate."""
    cleaned = str(fmt or "json").strip().lower()
    if cleaned == "ndjson":
        cleaned = "jsonl"
    elif cleaned == "markdown":
        cleaned = "md"
    if cleaned not in _FORMAT_META:
        raise ValueError(
            f"Unsupported export format {fmt!r}; expected one of {list(SUPPORTED_EXPORT_FORMATS)}."
        )
    return cleaned


def _cell_to_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return str(value)


def neutralize_formula_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection by prefixing `'` on dangerous leading characters."""
    text = _cell_to_str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _determine_columns(rows: list[dict[str, Any]], kind: str) -> list[str]:
    preferred = list(_DEFAULT_COLUMNS_BY_KIND.get(kind, ()))
    if not rows:
        return preferred or ["record"]
    discovered: list[str] = []
    for row in rows:
        for key in row:
            if key not in discovered:
                discovered.append(key)
    ordered = [col for col in preferred if col in discovered]
    for col in discovered:
        if col not in ordered and col != "context" and col != "details":
            ordered.append(col)
    return ordered or discovered


def _render_delimited(rows: list[dict[str, Any]], columns: list[str], *, delimiter: str) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\r\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([neutralize_formula_cell(row.get(col)) for col in columns])
    return buf.getvalue()


def _render_text_or_ansi(rows: list[dict[str, Any]], kind: str, *, color: bool) -> str:
    if kind == "logs":
        return format_logs_ansi(rows, color=color) + "\n"
    if kind == "audit":
        return format_audit_ansi(rows, color=color) + "\n"
    if kind == "services":
        return format_service_table_ansi(rows, color=color) + "\n"
    if not rows:
        return "No records found.\n"
    lines = [
        " ".join(f"{k}={_cell_to_str(v)}" for k, v in row.items())
        for row in rows
    ]
    return "\n".join(lines) + "\n"


def _escape_md_cell(value: Any) -> str:
    return _cell_to_str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", "")


def _render_markdown(
    rows: list[dict[str, Any]],
    columns: list[str],
    *,
    kind: str,
    exported_at: str,
    metadata: Mapping[str, Any],
) -> str:
    lines: list[str] = [
        f"# Observability Export ({kind})",
        "",
        f"- **Exported At**: `{exported_at}`",
        f"- **Record Count**: `{len(rows)}`",
    ]
    for mk, mv in sorted(metadata.items()):
        lines.append(f"- **{mk}**: `{_cell_to_str(mv)}`")
    lines.append("")
    if not rows:
        lines.append("_No records matched the query._")
        return "\n".join(lines) + "\n"

    lines.append("| " + " | ".join(columns) + " |")
    lines.append("| " + " | ".join("---" for _ in columns) + " |")
    for row in rows:
        cells = [_escape_md_cell(row.get(col)) for col in columns]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def _render_html_pill(raw_value: Any) -> str:
    text = _cell_to_str(raw_value)
    key = text.strip().upper()
    fg, bg = _HTML_PILL_COLORS.get(key, ("#e6edf3", "#212b3b"))
    return (
        f'<span class="pill" style="color:{fg};background:{bg};">'
        f"{html.escape(text, quote=True)}</span>"
    )


def _render_html(
    rows: list[dict[str, Any]],
    columns: list[str],
    *,
    kind: str,
    exported_at: str,
    metadata: Mapping[str, Any],
) -> str:
    safe_kind = html.escape(kind, quote=True)
    safe_ts = html.escape(exported_at, quote=True)
    meta_chips = [
        f'<span class="chip">kind: {safe_kind}</span>',
        f'<span class="chip">count: {len(rows)}</span>',
        f'<span class="chip">exported: {safe_ts}</span>',
    ]
    for mk, mv in sorted(metadata.items()):
        meta_chips.append(
            f'<span class="chip">{html.escape(str(mk), quote=True)}: '
            f'{html.escape(_cell_to_str(mv), quote=True)}</span>'
        )

    header_cells = "".join(f"<th>{html.escape(col, quote=True)}</th>" for col in columns)
    body_rows: list[str] = []
    pill_cols = {"level", "state", "severity", "outcome"}
    for row in rows:
        tds: list[str] = []
        for col in columns:
            val = row.get(col)
            if col in pill_cols and val is not None and str(val).strip():
                tds.append(f"<td>{_render_html_pill(val)}</td>")
            else:
                tds.append(f"<td>{html.escape(_cell_to_str(val), quote=True)}</td>")
        body_rows.append("<tr>" + "".join(tds) + "</tr>")

    if not body_rows:
        body_html = f'<tr><td colspan="{max(1, len(columns))}" class="muted">No records found.</td></tr>'
    else:
        body_html = "\n".join(body_rows)

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8" />\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f"  <title>Observability Export - {safe_kind}</title>\n"
        "  <style>\n"
        "    body{margin:0;padding:24px;background:#0b0f14;color:#e6edf3;"
        "font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;font-size:14px;}\n"
        "    h1{margin:0 0 12px;font-size:20px;color:#f3f7fb;}\n"
        "    .meta{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px;}\n"
        "    .chip{padding:3px 10px;border-radius:999px;background:#1a2230;"
        "border:1px solid #2a3444;color:#93a0b2;font-size:12px;}\n"
        "    .wrap{overflow-x:auto;border:1px solid #2a3444;border-radius:8px;background:#121821;}\n"
        "    table{width:100%;border-collapse:collapse;font-size:13px;}\n"
        "    th,td{padding:8px 10px;border-bottom:1px solid #1e2633;text-align:left;"
        "vertical-align:top;word-break:break-word;}\n"
        "    th{background:#1a2230;color:#93a0b2;font-weight:600;}\n"
        "    .pill{display:inline-block;padding:2px 8px;border-radius:999px;"
        "font-family:ui-monospace,monospace;font-size:11px;font-weight:700;}\n"
        "    .muted{color:#93a0b2;font-style:italic;}\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        f"  <h1>Observability Export ({safe_kind})</h1>\n"
        f'  <div class="meta">{"".join(meta_chips)}</div>\n'
        '  <div class="wrap">\n'
        "    <table>\n"
        f"      <thead><tr>{header_cells}</tr></thead>\n"
        f"      <tbody>\n{body_html}\n      </tbody>\n"
        "    </table>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )


def export_records(
    records: Sequence[Mapping[str, Any]],
    *,
    fmt: str = "json",
    kind: str = "logs",
    output_path: Path | str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Export structured observability records to any of the 8 supported formats."""
    norm_fmt = normalize_export_format(fmt)
    norm_kind = str(kind or "logs").strip().lower() or "logs"
    exported_at = _utc_now_z()
    meta_dict = dict(metadata) if metadata else {}
    rows: list[dict[str, Any]] = [dict(rec) for rec in records]
    columns = _determine_columns(rows, norm_kind)

    if norm_fmt == "json":
        records_digest = hashlib.sha256(
            json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).hexdigest()
        envelope = {
            "format": "json",
            "kind": norm_kind,
            "count": len(rows),
            "exported_at": exported_at,
            "metadata": meta_dict,
            "sha256": records_digest,
            "records": rows,
        }
        content = json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    elif norm_fmt == "jsonl":
        content = "".join(
            json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
            for row in rows
        )
    elif norm_fmt == "csv":
        content = _render_delimited(rows, columns, delimiter=",")
    elif norm_fmt == "tsv":
        content = _render_delimited(rows, columns, delimiter="\t")
    elif norm_fmt == "txt":
        content = _render_text_or_ansi(rows, norm_kind, color=False)
    elif norm_fmt == "ansi":
        content = _render_text_or_ansi(rows, norm_kind, color=True)
    elif norm_fmt == "md":
        content = _render_markdown(
            rows, columns, kind=norm_kind, exported_at=exported_at, metadata=meta_dict
        )
    else:
        content = _render_html(
            rows, columns, kind=norm_kind, exported_at=exported_at, metadata=meta_dict
        )

    content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    mime_type, ext = _FORMAT_META[norm_fmt]
    stamp = exported_at.replace(":", "").replace("-", "")
    filename = f"observability-{norm_kind}-{stamp}.{ext}"

    written_path: str | None = None
    if output_path is not None:
        dest = Path(output_path).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        written_path = str(dest.resolve())

    return {
        "ok": True,
        "format": norm_fmt,
        "kind": norm_kind,
        "mime_type": mime_type,
        "filename": filename,
        "count": len(rows),
        "sha256": content_sha256,
        "content": content,
        "output_path": written_path,
    }
