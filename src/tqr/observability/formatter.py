"""Rich ANSI colorful terminal formatting for logs, audit chains, and 6-state service tables."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence
from typing import Any

_RESET = "\x1b[0m"
_DIM = "\x1b[2m"
_BOLD = "\x1b[1m"
_CYAN = "\x1b[36m"
_BLUE = "\x1b[34m"
_GREEN = "\x1b[32m"
_BRIGHT_GREEN = "\x1b[92m"
_MAGENTA = "\x1b[35m"
_BOLD_AMBER = "\x1b[1;33m"
_YELLOW = "\x1b[33m"
_BOLD_BRIGHT_RED = "\x1b[1;91m"
_RED = "\x1b[31m"
_INVERSE_CRIMSON = "\x1b[1;7;31m"
_INVERSE_EMERALD = "\x1b[1;7;32m"
_BRIGHT_CYAN = "\x1b[96m"
_BRIGHT_BLUE = "\x1b[94m"

_LEVEL_STYLES: dict[str, str] = {
    "TRACE": f"{_DIM}{_CYAN}",
    "DEBUG": _CYAN,
    "INFO": _BRIGHT_BLUE,
    "AUDIT": f"{_BOLD}{_MAGENTA}",
    "WARN": _BOLD_AMBER,
    "WARNING": _BOLD_AMBER,
    "ERROR": _BOLD_BRIGHT_RED,
    "CRITICAL": _INVERSE_CRIMSON,
    "SECURITY": _INVERSE_CRIMSON,
    "HEAL": _INVERSE_EMERALD,
}

_SERVICE_STATE_STYLES: dict[str, str] = {
    "active": f"{_BOLD}{_GREEN}",
    "enabled": f"{_BOLD}{_BRIGHT_BLUE}",
    "available": _CYAN,
    "deactivated": _YELLOW,
    "broken": _BOLD_BRIGHT_RED,
    "repaired": f"{_BOLD}{_BRIGHT_GREEN}",
}


def should_use_color(mode: str = "auto", *, stream: Any = None) -> bool:
    """Resolve ANSI color enablement honoring `always`, `never`, `auto`, and `NO_COLOR`."""
    norm = str(mode or "auto").strip().lower()
    if norm == "never":
        return False
    if norm == "always":
        return True
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    target = stream if stream is not None else sys.stdout
    isatty_fn = getattr(target, "isatty", None)
    return bool(callable(isatty_fn) and isatty_fn())


def _paint(text: str, ansi_code: str, *, color: bool) -> str:
    if not color or not ansi_code:
        return text
    return f"{ansi_code}{text}{_RESET}"


def format_level_badge(level: str, *, color: bool = True) -> str:
    """Render a fixed-width padded log-level badge with vivid ANSI color."""
    norm = str(level or "INFO").strip().upper()
    if norm == "WARNING":
        norm = "WARN"
    tag = f" {norm:<8} " if norm in {"CRITICAL", "SECURITY", "HEAL"} else f"{norm:<8}"
    style = _LEVEL_STYLES.get(norm, _BLUE)
    return _paint(tag, style, color=color)


def format_latency_ansi(duration_ms: float | None, *, color: bool = True) -> str:
    """Heat-color latency: <50ms green, 50-250ms yellow, >250ms red."""
    if duration_ms is None:
        return ""
    val = float(duration_ms)
    label = f"{val:.1f}ms"
    if val < 50.0:
        code = _GREEN
    elif val <= 250.0:
        code = _YELLOW
    else:
        code = _BOLD_BRIGHT_RED
    return _paint(label, code, color=color)


def format_service_badge_ansi(state: str, *, color: bool = True) -> str:
    """Render a 6-state canonical service status badge."""
    norm = str(state or "enabled").strip().lower()
    label = f"[{norm.upper():<11}]"
    style = _SERVICE_STATE_STYLES.get(norm, _BLUE)
    return _paint(label, style, color=color)


def _format_context_pairs(ctx: Any, *, color: bool) -> str:
    if not isinstance(ctx, Mapping) or not ctx:
        return ""
    import json

    parts: list[str] = []
    for k in sorted(ctx.keys()):
        v = ctx[k]
        v_str = (
            json.dumps(v, ensure_ascii=True, separators=(",", ":"))
            if isinstance(v, (dict, list))
            else str(v)
        )
        if len(v_str) > 80:
            v_str = v_str[:77] + "..."
        key_rendered = _paint(str(k), _DIM + _CYAN, color=color)
        val_rendered = _paint(v_str, _DIM, color=color)
        parts.append(f"{key_rendered}={val_rendered}")
    return " ".join(parts)


def format_log_line_ansi(entry: Mapping[str, Any], *, color: bool = True) -> str:
    """Format one structured log entry with ANSI level badge, service tag, latency, and context."""
    ts = str(entry.get("ts_utc") or "")
    ts_short = ts[:23] + "Z" if len(ts) > 24 and ts.endswith("Z") else ts
    level = str(entry.get("level") or "INFO")
    service = str(entry.get("service") or "core")
    component = str(entry.get("component") or "")
    trace_id = str(entry.get("trace_id") or "")
    event_code = str(entry.get("event_code") or "")
    duration_ms = entry.get("duration_ms")
    message = str(entry.get("message") or "")
    ctx = entry.get("context")

    svc_tag = f"[{service}/{component}]" if component else f"[{service}]"
    segments: list[str] = [
        _paint(ts_short, _DIM, color=color),
        format_level_badge(level, color=color),
        _paint(svc_tag, _BRIGHT_CYAN, color=color),
    ]
    if trace_id:
        segments.append(_paint(f"trace={trace_id}", _MAGENTA, color=color))
    if event_code:
        segments.append(_paint(f"({event_code})", _YELLOW, color=color))
    if duration_ms is not None:
        segments.append(format_latency_ansi(float(duration_ms), color=color))
    segments.append(message)
    ctx_str = _format_context_pairs(ctx, color=color)
    if ctx_str:
        segments.append(ctx_str)
    return " ".join(part for part in segments if part)


def format_logs_ansi(entries: Sequence[Mapping[str, Any]], *, color: bool = True) -> str:
    """Format a sequence of structured log records for terminal output."""
    if not entries:
        return _paint("No log entries found.", _DIM, color=color)
    return "\n".join(format_log_line_ansi(item, color=color) for item in entries)


def format_audit_line_ansi(entry: Mapping[str, Any], *, color: bool = True) -> str:
    """Format one hash-chained audit entry with sequence, actor, action, outcome, and short hash."""
    seq = entry.get("seq", 0)
    ts = str(entry.get("ts_utc") or "")[:19] + "Z"
    actor = str(entry.get("actor") or "system")
    action = str(entry.get("action") or "")
    target = str(entry.get("target") or "")
    outcome = str(entry.get("outcome") or "ok").upper()
    rec_hash = str(entry.get("record_hash") or "")[:12]

    outcome_style = _GREEN if outcome in {"OK", "SUCCESS", "REPAIRED"} else _BOLD_BRIGHT_RED
    parts = [
        _paint(f"#{seq:<4}", _DIM, color=color),
        _paint(ts, _DIM, color=color),
        format_level_badge("AUDIT", color=color),
        _paint(f"[{outcome}]", outcome_style, color=color),
        _paint(actor, _BRIGHT_CYAN, color=color),
        _paint(action, _BOLD, color=color),
        target,
        _paint(f"sha256:{rec_hash}", _DIM + _MAGENTA, color=color),
    ]
    return " ".join(p for p in parts if p)


def format_audit_ansi(entries: Sequence[Mapping[str, Any]], *, color: bool = True) -> str:
    """Format a sequence of hash-chained audit entries."""
    if not entries:
        return _paint("No audit records found.", _DIM, color=color)
    return "\n".join(format_audit_line_ansi(item, color=color) for item in entries)


def format_service_table_ansi(
    services: Sequence[Mapping[str, Any]],
    *,
    color: bool = True,
    counts_by_state: Mapping[str, int] | None = None,
) -> str:
    """Render an aligned colorful 6-state service status table for terminal inspection."""
    lines: list[str] = []
    if counts_by_state is not None:
        summary_pills = []
        for state in ("active", "enabled", "available", "deactivated", "broken", "repaired"):
            cnt = int(counts_by_state.get(state, 0))
            style = _SERVICE_STATE_STYLES.get(state, _BLUE)
            summary_pills.append(_paint(f"{state.upper()}={cnt}", style, color=color))
        lines.append("Services Summary: " + "  ".join(summary_pills))

    if not services:
        lines.append(_paint("No services discovered.", _DIM, color=color))
        return "\n".join(lines)

    header = (
        f"{'STATE':<13} {'SERVICE ID':<30} {'KIND':<10} {'LATENCY':<9} {'DETAIL / ERROR'}"
    )
    lines.append(_paint(header, _BOLD, color=color))
    lines.append(_paint("-" * 86, _DIM, color=color))

    for svc in services:
        state = str(svc.get("state") or "enabled").lower()
        sid = str(svc.get("service_id") or "")
        kind = str(svc.get("kind") or "")
        lat = svc.get("latency_ms")
        lat_plain = f"{float(lat):.1f}ms" if lat is not None else "-"
        lat_col = (
            format_latency_ansi(float(lat), color=color)
            + (" " * max(0, 9 - len(lat_plain)))
            if lat is not None
            else _paint(f"{'-':<9}", _DIM, color=color)
        )
        detail = str(svc.get("last_error") or svc.get("endpoint_or_path") or svc.get("label") or "")
        if len(detail) > 64:
            detail = detail[:61] + "..."
        detail_col = _paint(detail, _RED, color=color) if svc.get("last_error") else detail
        badge = format_service_badge_ansi(state, color=color)
        lines.append(f"{badge} {sid:<30} {kind:<10} {lat_col} {detail_col}")

    return "\n".join(lines)
