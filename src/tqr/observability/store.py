"""Pure-stdlib SQLite WAL observability store: logs (FTS5), hash-chained audit, and monitoring.

Manages three isolated out-of-git SQLite WAL databases under `0700 <state_dir>/observability/`:
  1. `logs.sqlite3`       - Structured runtime logs with FTS5 full-text search & pruning.
  2. `audit.sqlite3`      - Cryptographic SHA-256 hash-chained audit ledger (`tqr.protocols.quipu`).
  3. `monitoring.sqlite3` - 6-state service snapshots, metrics timeseries, and self-heal history.

All sensitive credential tokens and secret mappings are redacted to `[REDACTED]` BEFORE writing.
Every `sqlite3.Connection` is explicitly closed via `contextlib.closing` (zero `ResourceWarning`).
"""

from __future__ import annotations

import contextlib
import hmac
import os
import re
import sqlite3
import time
import uuid
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tqr.config import canonical_json as _canonical_json
from tqr.config import decode_json_dict as _decode_json_dict
from tqr.config import utc_now_iso as _utc_now_iso
from tqr.protocols.quipu import GENESIS_PREV_HASH, compute_sha256


def connect_wal_sqlite(
    db_path: Path,
    *,
    timeout: float = 10.0,
    ensure_dir: bool = True,
    dir_mode: int = 0o700,
    file_mode: int | None = 0o600,
) -> sqlite3.Connection:
    """Open a SQLite connection configured with Row factory, WAL mode, NORMAL sync, and FK checks."""
    if ensure_dir:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(db_path.parent, dir_mode)
    conn = sqlite3.connect(str(db_path), timeout=timeout)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        if file_mode is not None:
            with contextlib.suppress(OSError):
                if db_path.is_file():
                    os.chmod(db_path, file_mode)
        return conn
    except BaseException:
        conn.close()
        raise


@contextlib.contextmanager
def open_wal_sqlite(
    db_path: Path,
    *,
    timeout: float = 10.0,
    ensure_dir: bool = True,
    dir_mode: int = 0o700,
    file_mode: int | None = 0o600,
) -> Iterator[sqlite3.Connection]:
    """Context manager opening and closing a WAL-configured SQLite connection cleanly."""
    conn = connect_wal_sqlite(
        db_path,
        timeout=timeout,
        ensure_dir=ensure_dir,
        dir_mode=dir_mode,
        file_mode=file_mode,
    )
    try:
        yield conn
    finally:
        conn.close()

REDACTED_PLACEHOLDER = "[REDACTED]"

LOG_LEVELS: tuple[str, ...] = (
    "TRACE",
    "DEBUG",
    "INFO",
    "AUDIT",
    "WARN",
    "WARNING",
    "ERROR",
    "CRITICAL",
    "SECURITY",
    "HEAL",
)

# Secret redaction patterns constructed without raw credential literals.
_TOKEN_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub[_]pat_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bsk[-](?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAK[I]A[0-9A-Z]{16}\b"),
    re.compile(
        r"-----[ ]?BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----[ ]?END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    re.compile(r"\bxo[x][baprs]-[A-Za-z0-9-]{10,}\b"),
)

_BEARER_REDACT_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}\b")

_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|secret|secret_key|api_key|api_secret|"
    r"access_token|auth_token|bearer_token|refresh_token|client_secret|"
    r"private_key|token|authorization)"
    r"""(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)"""
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|passphrase|secret|api_key|api_secret|"
    r"access_token|auth_token|bearer_token|refresh_token|client_secret|"
    r"private_key|access_key|authorization|cookie|credential|token)$"
)
_SAFE_TOKEN_META_KEYS: frozenset[str] = frozenset(
    {"token_count", "tokens_used", "max_tokens", "prompt_tokens", "completion_tokens"}
)
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


def _normalize_level(level: str) -> str:
    norm = str(level or "INFO").strip().upper()
    if norm == "WARNING":
        return "WARN"
    if norm in LOG_LEVELS:
        return norm
    return "INFO"


def redact_sensitive_text(text: str) -> str:
    """Mask credential tokens, private keys, bearer headers, and secret k=v assignments."""
    if not isinstance(text, str) or not text:
        return "" if text is None else str(text)
    cleaned = text
    for pattern in _TOKEN_REDACT_PATTERNS:
        cleaned = pattern.sub(REDACTED_PLACEHOLDER, cleaned)
    cleaned = _BEARER_REDACT_RE.sub(r"\1" + REDACTED_PLACEHOLDER, cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1\2" + REDACTED_PLACEHOLDER, cleaned)
    return cleaned


def redact_sensitive_mapping(value: Any) -> Any:
    """Recursively redact sensitive keys and string values before persisting to SQLite."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            key_str = str(raw_key)
            key_low = key_str.lower()
            if key_low not in _SAFE_TOKEN_META_KEYS and _SENSITIVE_KEY_RE.search(key_low):
                sanitized[key_str] = REDACTED_PLACEHOLDER
            else:
                sanitized[key_str] = redact_sensitive_mapping(raw_val)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive_mapping(item) for item in value]
    if isinstance(value, tuple):
        return [redact_sensitive_mapping(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, Path):
        return redact_sensitive_text(str(value))
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_sensitive_text(str(value))


def _build_fts_query(raw_query: str) -> str:
    tokens = _FTS_TOKEN_RE.findall(raw_query.strip())
    if not tokens:
        return ""
    return " ".join(f'"{tok}"' for tok in tokens)


def _compute_audit_hash(
    *,
    prev_hash: str,
    audit_id: str,
    ts_utc: str,
    actor: str,
    action: str,
    target: str,
    category: str,
    outcome: str,
    severity: str,
    details_json: str,
) -> str:
    payload = {
        "action": action,
        "actor": actor,
        "audit_id": audit_id,
        "category": category,
        "details_json": details_json,
        "outcome": outcome,
        "severity": severity,
        "target": target,
        "ts_utc": ts_utc,
    }
    return compute_sha256(f"{prev_hash}|{_canonical_json(payload)}")


class ObservabilityStore:
    """Manages `logs.sqlite3`, `audit.sqlite3`, and `monitoring.sqlite3` under `state_dir/observability`."""

    def __init__(self, state_dir: Path | str, *, eager_init: bool = True) -> None:
        self.state_dir: Path = Path(state_dir).expanduser()
        self.obs_dir: Path = self.state_dir / "observability"
        self.logs_db_path: Path = self.obs_dir / "logs.sqlite3"
        self.audit_db_path: Path = self.obs_dir / "audit.sqlite3"
        self.monitoring_db_path: Path = self.obs_dir / "monitoring.sqlite3"
        self._logs_ready: bool = False
        self._audit_ready: bool = False
        self._monitoring_ready: bool = False
        if eager_init:
            self.ensure_all()

    def _ensure_obs_dir(self) -> None:
        self.obs_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.obs_dir, 0o700)

    def _connect(self, db_path: Path) -> sqlite3.Connection:
        return connect_wal_sqlite(db_path, timeout=10.0, ensure_dir=True, dir_mode=0o700, file_mode=0o600)

    def ensure_all(self) -> None:
        """Initialize all three observability SQLite WAL databases."""
        self._ensure_logs_schema()
        self._ensure_audit_schema()
        self._ensure_monitoring_schema()

    def _ensure_logs_schema(self) -> None:
        if self._logs_ready and self.logs_db_path.is_file():
            return
        with contextlib.closing(self._connect(self.logs_db_path)) as conn, conn:
            conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS log_entries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts_utc TEXT NOT NULL,
                        ts_ns INTEGER NOT NULL,
                        level TEXT NOT NULL,
                        service TEXT NOT NULL,
                        component TEXT NOT NULL,
                        trace_id TEXT NOT NULL,
                        span_id TEXT NOT NULL,
                        event_code TEXT NOT NULL,
                        duration_ms REAL,
                        message TEXT NOT NULL,
                        context_json TEXT NOT NULL,
                        host_pid INTEGER NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_log_entries_ts_ns
                        ON log_entries (ts_ns DESC);
                    CREATE INDEX IF NOT EXISTS idx_log_entries_level_ts
                        ON log_entries (level, ts_ns DESC);
                    CREATE INDEX IF NOT EXISTS idx_log_entries_service_ts
                        ON log_entries (service, ts_ns DESC);
                    CREATE INDEX IF NOT EXISTS idx_log_entries_trace_id
                        ON log_entries (trace_id);
                    CREATE INDEX IF NOT EXISTS idx_log_entries_event_code
                        ON log_entries (event_code);

                    CREATE VIRTUAL TABLE IF NOT EXISTS log_entries_fts USING fts5(
                        level,
                        service,
                        component,
                        trace_id,
                        event_code,
                        message,
                        context_json,
                        content='log_entries',
                        content_rowid='id'
                    );

                    CREATE TRIGGER IF NOT EXISTS log_entries_ai
                    AFTER INSERT ON log_entries BEGIN
                        INSERT INTO log_entries_fts(
                            rowid, level, service, component, trace_id, event_code, message, context_json
                        ) VALUES (
                            new.id, new.level, new.service, new.component,
                            new.trace_id, new.event_code, new.message, new.context_json
                        );
                    END;

                    CREATE TRIGGER IF NOT EXISTS log_entries_ad
                    AFTER DELETE ON log_entries BEGIN
                        INSERT INTO log_entries_fts(
                            log_entries_fts, rowid, level, service, component, trace_id, event_code, message, context_json
                        ) VALUES (
                            'delete', old.id, old.level, old.service, old.component,
                            old.trace_id, old.event_code, old.message, old.context_json
                        );
                    END;

                    CREATE TRIGGER IF NOT EXISTS log_entries_au
                    AFTER UPDATE ON log_entries BEGIN
                        INSERT INTO log_entries_fts(
                            log_entries_fts, rowid, level, service, component, trace_id, event_code, message, context_json
                        ) VALUES (
                            'delete', old.id, old.level, old.service, old.component,
                            old.trace_id, old.event_code, old.message, old.context_json
                        );
                        INSERT INTO log_entries_fts(
                            rowid, level, service, component, trace_id, event_code, message, context_json
                        ) VALUES (
                            new.id, new.level, new.service, new.component,
                            new.trace_id, new.event_code, new.message, new.context_json
                        );
                    END;
                    """
                )
        self._logs_ready = True

    def _ensure_audit_schema(self) -> None:
        if self._audit_ready and self.audit_db_path.is_file():
            return
        with contextlib.closing(self._connect(self.audit_db_path)) as conn, conn:
            conn.executescript(
                """
                    CREATE TABLE IF NOT EXISTS audit_chain (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        audit_id TEXT UNIQUE NOT NULL,
                        ts_utc TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        category TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        details_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        record_hash TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_audit_chain_ts
                        ON audit_chain (ts_utc DESC);
                    CREATE INDEX IF NOT EXISTS idx_audit_chain_actor
                        ON audit_chain (actor);
                    CREATE INDEX IF NOT EXISTS idx_audit_chain_action
                        ON audit_chain (action);
                    CREATE INDEX IF NOT EXISTS idx_audit_chain_category
                        ON audit_chain (category);
                    """
            )
        self._audit_ready = True

    def _ensure_monitoring_schema(self) -> None:
        if self._monitoring_ready and self.monitoring_db_path.is_file():
            return
        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn, conn:
            conn.executescript(
                """
                    CREATE TABLE IF NOT EXISTS service_snapshots (
                        service_id TEXT PRIMARY KEY,
                        label TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        source TEXT NOT NULL,
                        state TEXT NOT NULL,
                        enabled INTEGER NOT NULL,
                        healthy INTEGER NOT NULL,
                        latency_ms REAL,
                        endpoint_or_path TEXT NOT NULL,
                        pid INTEGER,
                        last_checked_utc TEXT NOT NULL,
                        last_error TEXT NOT NULL,
                        repairable INTEGER NOT NULL,
                        details_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_service_snapshots_state
                        ON service_snapshots (state);
                    CREATE INDEX IF NOT EXISTS idx_service_snapshots_kind
                        ON service_snapshots (kind);

                    CREATE TABLE IF NOT EXISTS metrics_timeseries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts_utc TEXT NOT NULL,
                        metric_name TEXT NOT NULL,
                        service_id TEXT NOT NULL,
                        value REAL NOT NULL,
                        unit TEXT NOT NULL,
                        labels_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_metrics_name_ts
                        ON metrics_timeseries (metric_name, ts_utc DESC);
                    CREATE INDEX IF NOT EXISTS idx_metrics_service_ts
                        ON metrics_timeseries (service_id, ts_utc DESC);

                    CREATE TABLE IF NOT EXISTS heal_history (
                        heal_id TEXT PRIMARY KEY,
                        ts_utc TEXT NOT NULL,
                        service_id TEXT NOT NULL,
                        issue_detected TEXT NOT NULL,
                        strategy TEXT NOT NULL,
                        dry_run INTEGER NOT NULL,
                        success INTEGER NOT NULL,
                        rolled_back INTEGER NOT NULL,
                        pre_generation TEXT,
                        post_generation TEXT,
                        details_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_heal_history_ts
                        ON heal_history (ts_utc DESC);
                    CREATE INDEX IF NOT EXISTS idx_heal_history_service
                        ON heal_history (service_id, ts_utc DESC);
                    """
            )
        self._monitoring_ready = True

    # ------------------------------------------------------------------
    # 1. logs.sqlite3
    # ------------------------------------------------------------------

    def log_event(
        self,
        message: str,
        *,
        level: str = "INFO",
        service: str = "core",
        component: str = "",
        trace_id: str = "",
        span_id: str = "",
        event_code: str = "",
        duration_ms: float | None = None,
        context: Mapping[str, Any] | None = None,
        ts_utc: str | None = None,
        ts_ns: int | None = None,
        host_pid: int | None = None,
    ) -> dict[str, Any]:
        """Insert a secret-redacted structured log entry into `logs.sqlite3`."""
        self._ensure_logs_schema()
        resolved_ts = ts_utc or _utc_now_iso()
        resolved_ns = int(ts_ns) if ts_ns is not None else time.time_ns()
        resolved_level = _normalize_level(level)
        resolved_service = redact_sensitive_text(str(service or "core").strip()) or "core"
        resolved_component = redact_sensitive_text(str(component or "").strip())
        resolved_trace = str(trace_id or "").strip()
        resolved_span = str(span_id or "").strip()
        resolved_code = str(event_code or "").strip()
        resolved_msg = redact_sensitive_text(str(message or ""))
        redacted_ctx = redact_sensitive_mapping(dict(context)) if context else {}
        ctx_json = _canonical_json(redacted_ctx)
        resolved_pid = int(host_pid) if host_pid is not None else os.getpid()
        resolved_dur = round(float(duration_ms), 3) if duration_ms is not None else None

        with contextlib.closing(self._connect(self.logs_db_path)) as conn, conn:
            cur = conn.execute(
                "INSERT INTO log_entries "
                "(ts_utc, ts_ns, level, service, component, trace_id, span_id, "
                "event_code, duration_ms, message, context_json, host_pid) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    resolved_ts,
                    resolved_ns,
                    resolved_level,
                    resolved_service,
                    resolved_component,
                    resolved_trace,
                    resolved_span,
                    resolved_code,
                    resolved_dur,
                    resolved_msg,
                    ctx_json,
                    resolved_pid,
                ),
            )
            row_id = int(cur.lastrowid or 0)

        return {
            "id": row_id,
            "ts_utc": resolved_ts,
            "ts_ns": resolved_ns,
            "level": resolved_level,
            "service": resolved_service,
            "component": resolved_component,
            "trace_id": resolved_trace,
            "span_id": resolved_span,
            "event_code": resolved_code,
            "duration_ms": resolved_dur,
            "message": resolved_msg,
            "context": redacted_ctx,
            "context_json": ctx_json,
            "host_pid": resolved_pid,
        }

    def query_logs(
        self,
        *,
        level: str | None = None,
        service: str | None = None,
        component: str | None = None,
        query: str | None = None,
        trace_id: str | None = None,
        event_code: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
        offset: int = 0,
        ascending: bool = False,
    ) -> list[dict[str, Any]]:
        """Filter and full-text search structured logs from `logs.sqlite3`."""
        self._ensure_logs_schema()
        bounded_limit = max(1, min(int(limit), 5000))
        bounded_offset = max(0, int(offset))

        where_clauses: list[str] = []
        params: list[Any] = []
        use_fts = False
        fts_expr = ""

        if query and str(query).strip():
            fts_expr = _build_fts_query(str(query))
            if fts_expr:
                use_fts = True
                where_clauses.append("log_entries_fts MATCH ?")
                params.append(fts_expr)
            else:
                where_clauses.append("(l.message LIKE ? OR l.context_json LIKE ?)")
                like_pat = f"%{str(query).strip()}%"
                params.extend([like_pat, like_pat])

        if level and str(level).strip():
            where_clauses.append("l.level = ?")
            params.append(_normalize_level(level))
        if service and str(service).strip():
            where_clauses.append("l.service = ?")
            params.append(str(service).strip())
        if component and str(component).strip():
            where_clauses.append("l.component = ?")
            params.append(str(component).strip())
        if trace_id and str(trace_id).strip():
            where_clauses.append("l.trace_id = ?")
            params.append(str(trace_id).strip())
        if event_code and str(event_code).strip():
            where_clauses.append("l.event_code = ?")
            params.append(str(event_code).strip())
        if since and str(since).strip():
            where_clauses.append("l.ts_utc >= ?")
            params.append(str(since).strip())
        if until and str(until).strip():
            where_clauses.append("l.ts_utc <= ?")
            params.append(str(until).strip())

        from_sql = (
            "log_entries AS l JOIN log_entries_fts ON l.id = log_entries_fts.rowid"
            if use_fts
            else "log_entries AS l"
        )
        where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        order_dir = "ASC" if ascending else "DESC"
        sql = (
            "SELECT l.id, l.ts_utc, l.ts_ns, l.level, l.service, l.component, "
            "l.trace_id, l.span_id, l.event_code, l.duration_ms, l.message, "
            "l.context_json, l.host_pid "
            f"FROM {from_sql}{where_sql} ORDER BY l.ts_ns {order_dir}, l.id {order_dir} "
            "LIMIT ? OFFSET ?"
        )
        params.extend([bounded_limit, bounded_offset])

        with contextlib.closing(self._connect(self.logs_db_path)) as conn:
            rows = conn.execute(sql, params).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            ctx_raw = str(row["context_json"])
            results.append(
                {
                    "id": int(row["id"]),
                    "ts_utc": str(row["ts_utc"]),
                    "ts_ns": int(row["ts_ns"]),
                    "level": str(row["level"]),
                    "service": str(row["service"]),
                    "component": str(row["component"]),
                    "trace_id": str(row["trace_id"]),
                    "span_id": str(row["span_id"]),
                    "event_code": str(row["event_code"]),
                    "duration_ms": float(row["duration_ms"]) if row["duration_ms"] is not None else None,
                    "message": str(row["message"]),
                    "context": _decode_json_dict(ctx_raw),
                    "context_json": ctx_raw,
                    "host_pid": int(row["host_pid"]),
                }
            )
        return results

    def log_stats(self) -> dict[str, Any]:
        """Return aggregate log counts by level and service, time range, and DB size."""
        self._ensure_logs_schema()
        with contextlib.closing(self._connect(self.logs_db_path)) as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0])
            by_level_rows = conn.execute(
                "SELECT level, COUNT(*) AS cnt FROM log_entries GROUP BY level ORDER BY level ASC"
            ).fetchall()
            by_service_rows = conn.execute(
                "SELECT service, COUNT(*) AS cnt FROM log_entries GROUP BY service ORDER BY cnt DESC, service ASC"
            ).fetchall()
            bounds = conn.execute(
                "SELECT MIN(ts_utc) AS oldest, MAX(ts_utc) AS newest FROM log_entries"
            ).fetchone()
            journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0])

        db_size = self.logs_db_path.stat().st_size if self.logs_db_path.is_file() else 0
        return {
            "total": total,
            "by_level": {str(r["level"]): int(r["cnt"]) for r in by_level_rows},
            "by_service": {str(r["service"]): int(r["cnt"]) for r in by_service_rows},
            "oldest_ts_utc": str(bounds["oldest"]) if bounds and bounds["oldest"] else None,
            "newest_ts_utc": str(bounds["newest"]) if bounds and bounds["newest"] else None,
            "db_path": str(self.logs_db_path),
            "db_size_bytes": db_size,
            "journal_mode": journal_mode,
            "fts5_enabled": True,
        }

    def prune_logs(
        self,
        *,
        max_rows: int = 100000,
        max_age_days: int = 30,
    ) -> dict[str, Any]:
        """Prune log entries exceeding age or row-count retention ceilings."""
        self._ensure_logs_schema()
        pruned_age = 0
        pruned_overflow = 0
        bounded_max_rows = max(0, int(max_rows))
        bounded_max_days = max(0, int(max_age_days))

        with contextlib.closing(self._connect(self.logs_db_path)) as conn:
            with conn:
                if bounded_max_days > 0:
                    cutoff_dt = datetime.now(tz=UTC) - timedelta(days=bounded_max_days)
                    cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    cur_age = conn.execute(
                        "DELETE FROM log_entries WHERE ts_utc < ?",
                        (cutoff_iso,),
                    )
                    pruned_age = int(cur_age.rowcount or 0)

                total_now = int(conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0])
                if total_now > bounded_max_rows:
                    excess = total_now - bounded_max_rows
                    cur_over = conn.execute(
                        "DELETE FROM log_entries WHERE id IN ("
                        "SELECT id FROM log_entries ORDER BY ts_ns ASC, id ASC LIMIT ?"
                        ")",
                        (excess,),
                    )
                    pruned_overflow = int(cur_over.rowcount or 0)
            remaining = int(conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0])

        return {
            "pruned_age": pruned_age,
            "pruned_overflow": pruned_overflow,
            "pruned_total": pruned_age + pruned_overflow,
            "remaining": remaining,
            "max_rows": bounded_max_rows,
            "max_age_days": bounded_max_days,
        }

    # ------------------------------------------------------------------
    # 2. audit.sqlite3 (QUIPU SHA-256 Hash-Chained Ledger)
    # ------------------------------------------------------------------

    def record_audit(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        category: str = "system",
        outcome: str = "ok",
        severity: str = "INFO",
        details: Mapping[str, Any] | None = None,
        audit_id: str | None = None,
        ts_utc: str | None = None,
    ) -> dict[str, Any]:
        """Append one SHA-256 hash-chained, secret-redacted record to `audit.sqlite3`."""
        self._ensure_audit_schema()
        resolved_ts = ts_utc or _utc_now_iso()
        resolved_actor = redact_sensitive_text(str(actor or "system").strip()) or "system"
        resolved_action = redact_sensitive_text(str(action or "event").strip()) or "event"
        resolved_target = redact_sensitive_text(str(target or "").strip())
        resolved_category = str(category or "system").strip().lower() or "system"
        resolved_outcome = str(outcome or "ok").strip().lower() or "ok"
        resolved_severity = _normalize_level(severity)
        redacted_details = redact_sensitive_mapping(dict(details)) if details else {}
        details_json = _canonical_json(redacted_details)
        resolved_id = str(audit_id or f"aud-{uuid.uuid4().hex[:12]}")

        with contextlib.closing(self._connect(self.audit_db_path)) as conn, conn:
            tail = conn.execute(
                "SELECT record_hash FROM audit_chain ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(tail["record_hash"]) if tail is not None else GENESIS_PREV_HASH
            record_hash = _compute_audit_hash(
                prev_hash=prev_hash,
                audit_id=resolved_id,
                ts_utc=resolved_ts,
                actor=resolved_actor,
                action=resolved_action,
                target=resolved_target,
                category=resolved_category,
                outcome=resolved_outcome,
                severity=resolved_severity,
                details_json=details_json,
            )
            cur = conn.execute(
                "INSERT INTO audit_chain "
                "(audit_id, ts_utc, actor, action, target, category, outcome, "
                "severity, details_json, prev_hash, record_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    resolved_id,
                    resolved_ts,
                    resolved_actor,
                    resolved_action,
                    resolved_target,
                    resolved_category,
                    resolved_outcome,
                    resolved_severity,
                    details_json,
                    prev_hash,
                    record_hash,
                ),
            )
            seq = int(cur.lastrowid or 0)

        return {
            "seq": seq,
            "audit_id": resolved_id,
            "ts_utc": resolved_ts,
            "actor": resolved_actor,
            "action": resolved_action,
            "target": resolved_target,
            "category": resolved_category,
            "outcome": resolved_outcome,
            "severity": resolved_severity,
            "details": redacted_details,
            "details_json": details_json,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
        }

    def query_audit(
        self,
        *,
        actor: str | None = None,
        action: str | None = None,
        target: str | None = None,
        category: str | None = None,
        outcome: str | None = None,
        severity: str | None = None,
        since: str | None = None,
        limit: int = 100,
        offset: int = 0,
        ascending: bool = False,
    ) -> list[dict[str, Any]]:
        """Query immutable audit ledger entries from `audit.sqlite3`."""
        self._ensure_audit_schema()
        bounded_limit = max(1, min(int(limit), 5000))
        bounded_offset = max(0, int(offset))

        where: list[str] = []
        params: list[Any] = []
        if actor and str(actor).strip():
            where.append("actor = ?")
            params.append(str(actor).strip())
        if action and str(action).strip():
            where.append("action = ?")
            params.append(str(action).strip())
        if target and str(target).strip():
            where.append("target = ?")
            params.append(str(target).strip())
        if category and str(category).strip():
            where.append("category = ?")
            params.append(str(category).strip().lower())
        if outcome and str(outcome).strip():
            where.append("outcome = ?")
            params.append(str(outcome).strip().lower())
        if severity and str(severity).strip():
            where.append("severity = ?")
            params.append(_normalize_level(severity))
        if since and str(since).strip():
            where.append("ts_utc >= ?")
            params.append(str(since).strip())

        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        order_dir = "ASC" if ascending else "DESC"
        sql = (
            "SELECT seq, audit_id, ts_utc, actor, action, target, category, outcome, "
            "severity, details_json, prev_hash, record_hash "
            f"FROM audit_chain{where_sql} ORDER BY seq {order_dir} LIMIT ? OFFSET ?"
        )
        params.extend([bounded_limit, bounded_offset])

        with contextlib.closing(self._connect(self.audit_db_path)) as conn:
            rows = conn.execute(sql, params).fetchall()

        out: list[dict[str, Any]] = []
        for row in rows:
            d_raw = str(row["details_json"])
            out.append(
                {
                    "seq": int(row["seq"]),
                    "audit_id": str(row["audit_id"]),
                    "ts_utc": str(row["ts_utc"]),
                    "actor": str(row["actor"]),
                    "action": str(row["action"]),
                    "target": str(row["target"]),
                    "category": str(row["category"]),
                    "outcome": str(row["outcome"]),
                    "severity": str(row["severity"]),
                    "details": _decode_json_dict(d_raw),
                    "details_json": d_raw,
                    "prev_hash": str(row["prev_hash"]),
                    "record_hash": str(row["record_hash"]),
                }
            )
        return out

    def verify_audit_chain(self) -> dict[str, Any]:
        """Cryptographically verify every link in `audit.sqlite3` from genesis to tip."""
        self._ensure_audit_schema()
        with contextlib.closing(self._connect(self.audit_db_path)) as conn:
            rows = conn.execute(
                "SELECT seq, audit_id, ts_utc, actor, action, target, category, outcome, "
                "severity, details_json, prev_hash, record_hash "
                "FROM audit_chain ORDER BY seq ASC"
            ).fetchall()

        expected_prev = GENESIS_PREV_HASH
        tip_hash = GENESIS_PREV_HASH
        broken_seq: int | None = None
        errors: list[str] = []

        for row in rows:
            seq = int(row["seq"])
            prev_hash = str(row["prev_hash"])
            record_hash = str(row["record_hash"])

            if not hmac.compare_digest(prev_hash, expected_prev):
                if broken_seq is None:
                    broken_seq = seq
                errors.append(
                    f"seq {seq} ({row['audit_id']}): prev_hash mismatch "
                    f"(expected {expected_prev[:12]}..., got {prev_hash[:12]}...)"
                )

            recomputed = _compute_audit_hash(
                prev_hash=prev_hash,
                audit_id=str(row["audit_id"]),
                ts_utc=str(row["ts_utc"]),
                actor=str(row["actor"]),
                action=str(row["action"]),
                target=str(row["target"]),
                category=str(row["category"]),
                outcome=str(row["outcome"]),
                severity=str(row["severity"]),
                details_json=str(row["details_json"]),
            )
            if not hmac.compare_digest(record_hash, recomputed):
                if broken_seq is None:
                    broken_seq = seq
                errors.append(
                    f"seq {seq} ({row['audit_id']}): record_hash mismatch "
                    f"(tampered payload detected)"
                )

            expected_prev = record_hash
            tip_hash = record_hash

        return {
            "valid": len(errors) == 0,
            "total": len(rows),
            "broken_seq": broken_seq,
            "tip_hash": tip_hash,
            "errors": errors,
        }

    # ------------------------------------------------------------------
    # 3. monitoring.sqlite3 (Service Snapshots, Metrics, Heal History)
    # ------------------------------------------------------------------

    def upsert_service_snapshot(
        self,
        service_id: str,
        *,
        label: str,
        kind: str,
        source: str,
        state: str,
        enabled: bool = True,
        healthy: bool = True,
        latency_ms: float | None = None,
        endpoint_or_path: str = "",
        pid: int | None = None,
        last_checked_utc: str | None = None,
        last_error: str = "",
        repairable: bool = False,
        details: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Insert or update a service snapshot in `monitoring.sqlite3`."""
        self._ensure_monitoring_schema()
        resolved_ts = last_checked_utc or _utc_now_iso()
        resolved_err = redact_sensitive_text(str(last_error or ""))
        redacted_details = redact_sensitive_mapping(dict(details)) if details else {}
        details_json = _canonical_json(redacted_details)
        resolved_dur = round(float(latency_ms), 3) if latency_ms is not None else None

        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn, conn:
            conn.execute(
                "INSERT INTO service_snapshots "
                "(service_id, label, kind, source, state, enabled, healthy, latency_ms, "
                "endpoint_or_path, pid, last_checked_utc, last_error, repairable, details_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(service_id) DO UPDATE SET "
                "label=excluded.label, kind=excluded.kind, source=excluded.source, "
                "state=excluded.state, enabled=excluded.enabled, healthy=excluded.healthy, "
                "latency_ms=excluded.latency_ms, endpoint_or_path=excluded.endpoint_or_path, "
                "pid=excluded.pid, last_checked_utc=excluded.last_checked_utc, "
                "last_error=excluded.last_error, repairable=excluded.repairable, "
                "details_json=excluded.details_json",
                (
                    str(service_id),
                    str(label),
                    str(kind),
                    str(source),
                    str(state),
                    1 if enabled else 0,
                    1 if healthy else 0,
                    resolved_dur,
                    redact_sensitive_text(str(endpoint_or_path or "")),
                    int(pid) if pid is not None else None,
                    resolved_ts,
                    resolved_err,
                    1 if repairable else 0,
                    details_json,
                ),
            )

        return {
            "service_id": str(service_id),
            "label": str(label),
            "kind": str(kind),
            "source": str(source),
            "state": str(state),
            "enabled": bool(enabled),
            "healthy": bool(healthy),
            "latency_ms": resolved_dur,
            "endpoint_or_path": redact_sensitive_text(str(endpoint_or_path or "")),
            "pid": int(pid) if pid is not None else None,
            "last_checked_utc": resolved_ts,
            "last_error": resolved_err,
            "repairable": bool(repairable),
            "details": redacted_details,
        }

    def list_service_snapshots(
        self,
        *,
        state: str | None = None,
        kind: str | None = None,
        service_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return persisted service snapshots from `monitoring.sqlite3`."""
        self._ensure_monitoring_schema()
        where: list[str] = []
        params: list[Any] = []
        if state and str(state).strip():
            where.append("state = ?")
            params.append(str(state).strip().lower())
        if kind and str(kind).strip():
            where.append("kind = ?")
            params.append(str(kind).strip().lower())
        if service_id and str(service_id).strip():
            where.append("service_id = ?")
            params.append(str(service_id).strip())
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""

        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn:
            rows = conn.execute(
                "SELECT service_id, label, kind, source, state, enabled, healthy, latency_ms, "
                "endpoint_or_path, pid, last_checked_utc, last_error, repairable, details_json "
                f"FROM service_snapshots{where_sql} ORDER BY kind ASC, service_id ASC",
                params,
            ).fetchall()

        return [
            {
                "service_id": str(r["service_id"]),
                "label": str(r["label"]),
                "kind": str(r["kind"]),
                "source": str(r["source"]),
                "state": str(r["state"]),
                "enabled": bool(r["enabled"]),
                "healthy": bool(r["healthy"]),
                "latency_ms": float(r["latency_ms"]) if r["latency_ms"] is not None else None,
                "endpoint_or_path": str(r["endpoint_or_path"]),
                "pid": int(r["pid"]) if r["pid"] is not None else None,
                "last_checked_utc": str(r["last_checked_utc"]),
                "last_error": str(r["last_error"]),
                "repairable": bool(r["repairable"]),
                "details": _decode_json_dict(str(r["details_json"])),
            }
            for r in rows
        ]

    def record_metric(
        self,
        metric_name: str,
        value: float,
        *,
        service_id: str = "core",
        unit: str = "",
        labels: Mapping[str, Any] | None = None,
        ts_utc: str | None = None,
    ) -> dict[str, Any]:
        """Append a timeseries metric sample into `monitoring.sqlite3`."""
        self._ensure_monitoring_schema()
        resolved_ts = ts_utc or _utc_now_iso()
        redacted_labels = redact_sensitive_mapping(dict(labels)) if labels else {}
        labels_json = _canonical_json(redacted_labels)
        numeric_val = float(value)

        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn, conn:
            cur = conn.execute(
                "INSERT INTO metrics_timeseries "
                "(ts_utc, metric_name, service_id, value, unit, labels_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (resolved_ts, str(metric_name), str(service_id), numeric_val, str(unit), labels_json),
            )
            row_id = int(cur.lastrowid or 0)

        return {
            "id": row_id,
            "ts_utc": resolved_ts,
            "metric_name": str(metric_name),
            "service_id": str(service_id),
            "value": numeric_val,
            "unit": str(unit),
            "labels": redacted_labels,
        }

    def query_metrics(
        self,
        *,
        metric_name: str | None = None,
        service_id: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query timeseries metric samples from `monitoring.sqlite3`."""
        self._ensure_monitoring_schema()
        bounded = max(1, min(int(limit), 5000))
        where: list[str] = []
        params: list[Any] = []
        if metric_name and str(metric_name).strip():
            where.append("metric_name = ?")
            params.append(str(metric_name).strip())
        if service_id and str(service_id).strip():
            where.append("service_id = ?")
            params.append(str(service_id).strip())
        if since and str(since).strip():
            where.append("ts_utc >= ?")
            params.append(str(since).strip())
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        params.append(bounded)

        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn:
            rows = conn.execute(
                "SELECT id, ts_utc, metric_name, service_id, value, unit, labels_json "
                f"FROM metrics_timeseries{where_sql} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()

        return [
            {
                "id": int(r["id"]),
                "ts_utc": str(r["ts_utc"]),
                "metric_name": str(r["metric_name"]),
                "service_id": str(r["service_id"]),
                "value": float(r["value"]),
                "unit": str(r["unit"]),
                "labels": _decode_json_dict(str(r["labels_json"])),
            }
            for r in rows
        ]

    def record_heal(
        self,
        *,
        service_id: str,
        issue_detected: str,
        strategy: str,
        dry_run: bool = True,
        success: bool = False,
        rolled_back: bool = False,
        pre_generation: str | None = None,
        post_generation: str | None = None,
        details: Mapping[str, Any] | None = None,
        heal_id: str | None = None,
        ts_utc: str | None = None,
    ) -> dict[str, Any]:
        """Record a self-healing action attempt or dry-run preview in `monitoring.sqlite3`."""
        self._ensure_monitoring_schema()
        resolved_ts = ts_utc or _utc_now_iso()
        resolved_id = str(heal_id or f"heal-{uuid.uuid4().hex[:12]}")
        resolved_issue = redact_sensitive_text(str(issue_detected or ""))
        resolved_strategy = redact_sensitive_text(str(strategy or ""))
        redacted_details = redact_sensitive_mapping(dict(details)) if details else {}
        details_json = _canonical_json(redacted_details)

        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn, conn:
            conn.execute(
                "INSERT INTO heal_history "
                "(heal_id, ts_utc, service_id, issue_detected, strategy, dry_run, "
                "success, rolled_back, pre_generation, post_generation, details_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    resolved_id,
                    resolved_ts,
                    str(service_id),
                    resolved_issue,
                    resolved_strategy,
                    1 if dry_run else 0,
                    1 if success else 0,
                    1 if rolled_back else 0,
                    pre_generation,
                    post_generation,
                    details_json,
                ),
            )

        return {
            "heal_id": resolved_id,
            "ts_utc": resolved_ts,
            "service_id": str(service_id),
            "issue_detected": resolved_issue,
            "strategy": resolved_strategy,
            "dry_run": bool(dry_run),
            "success": bool(success),
            "rolled_back": bool(rolled_back),
            "pre_generation": pre_generation,
            "post_generation": post_generation,
            "details": redacted_details,
        }

    def list_heal_history(
        self,
        *,
        service_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List recorded self-healing operations from `monitoring.sqlite3`."""
        self._ensure_monitoring_schema()
        bounded = max(1, min(int(limit), 5000))
        where_sql = " WHERE service_id = ?" if (service_id and str(service_id).strip()) else ""
        params: list[Any] = [str(service_id).strip()] if where_sql else []
        params.append(bounded)

        with contextlib.closing(self._connect(self.monitoring_db_path)) as conn:
            rows = conn.execute(
                "SELECT heal_id, ts_utc, service_id, issue_detected, strategy, dry_run, "
                "success, rolled_back, pre_generation, post_generation, details_json "
                f"FROM heal_history{where_sql} ORDER BY ts_utc DESC LIMIT ?",
                params,
            ).fetchall()

        return [
            {
                "heal_id": str(r["heal_id"]),
                "ts_utc": str(r["ts_utc"]),
                "service_id": str(r["service_id"]),
                "issue_detected": str(r["issue_detected"]),
                "strategy": str(r["strategy"]),
                "dry_run": bool(r["dry_run"]),
                "success": bool(r["success"]),
                "rolled_back": bool(r["rolled_back"]),
                "pre_generation": r["pre_generation"],
                "post_generation": r["post_generation"],
                "details": _decode_json_dict(str(r["details_json"])),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Integrity & Overview
    # ------------------------------------------------------------------

    def check_db_integrity(self) -> dict[str, Any]:
        """Run `PRAGMA quick_check` on all three observability SQLite databases without crashing on corruption."""
        checks: dict[str, dict[str, Any]] = {}
        overall_ok = True
        for name, db_path, init_fn in (
            ("logs", self.logs_db_path, self._ensure_logs_schema),
            ("audit", self.audit_db_path, self._ensure_audit_schema),
            ("monitoring", self.monitoring_db_path, self._ensure_monitoring_schema),
        ):
            try:
                if not db_path.is_file():
                    init_fn()
                with contextlib.closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
                    row = conn.execute("PRAGMA quick_check").fetchone()
                    status = str(row[0]) if row else "error"
                    mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0])
                ok = status.lower() == "ok"
                checks[name] = {
                    "ok": ok,
                    "path": str(db_path),
                    "quick_check": status,
                    "journal_mode": mode,
                }
            except (OSError, sqlite3.Error) as exc:
                ok = False
                checks[name] = {"ok": False, "path": str(db_path), "error": str(exc)}
            if not ok:
                overall_ok = False
        return {"ok": overall_ok, "obs_dir": str(self.obs_dir), "databases": checks}

    def overview(self) -> dict[str, Any]:
        """Aggregate log stats, audit verification, snapshot counts, and recent heal history."""
        stats = self.log_stats()
        audit_check = self.verify_audit_chain()
        snapshots = self.list_service_snapshots()
        heals = self.list_heal_history(limit=10)
        counts_by_state: dict[str, int] = {
            "active": 0,
            "enabled": 0,
            "available": 0,
            "deactivated": 0,
            "broken": 0,
            "repaired": 0,
        }
        for snap in snapshots:
            st = str(snap.get("state", "enabled")).lower()
            counts_by_state[st] = counts_by_state.get(st, 0) + 1
        return {
            "ok": bool(audit_check["valid"]) and counts_by_state.get("broken", 0) == 0,
            "obs_dir": str(self.obs_dir),
            "logs": stats,
            "audit": audit_check,
            "services": {
                "total": len(snapshots),
                "counts_by_state": counts_by_state,
                "snapshots": snapshots,
            },
            "recent_heals": heals,
        }


def _resolve_state_dir(config_or_dir: Any) -> Path | None:
    if config_or_dir is None:
        return None
    if isinstance(config_or_dir, (Path, str)):
        return Path(config_or_dir).expanduser()
    state_dir = getattr(config_or_dir, "state_dir", None)
    if state_dir is not None:
        return Path(state_dir).expanduser()
    return None


def emit_runtime_log(
    config: Any,
    message: str,
    *,
    level: str = "INFO",
    service: str = "core",
    component: str = "",
    trace_id: str = "",
    span_id: str = "",
    event_code: str = "",
    duration_ms: float | None = None,
    context: Mapping[str, Any] | None = None,
    only_if_initialized: bool = False,
) -> dict[str, Any] | None:
    """Fail-open structured runtime logger that never crashes callers on read-only/missing state dirs."""
    try:
        state_dir = _resolve_state_dir(config)
        if state_dir is None:
            return None
        if only_if_initialized and not (state_dir / "observability" / "logs.sqlite3").is_file():
            return None
        store = ObservabilityStore(state_dir, eager_init=False)
        return store.log_event(
            message,
            level=level,
            service=service,
            component=component,
            trace_id=trace_id,
            span_id=span_id,
            event_code=event_code,
            duration_ms=duration_ms,
            context=context,
        )
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return None


def emit_runtime_audit(
    config: Any,
    *,
    actor: str,
    action: str,
    target: str,
    category: str = "system",
    outcome: str = "ok",
    severity: str = "INFO",
    details: Mapping[str, Any] | None = None,
    only_if_initialized: bool = False,
) -> dict[str, Any] | None:
    """Fail-open cryptographic audit ledger emitter that never crashes callers."""
    try:
        state_dir = _resolve_state_dir(config)
        if state_dir is None:
            return None
        if only_if_initialized and not (state_dir / "observability" / "audit.sqlite3").is_file():
            return None
        store = ObservabilityStore(state_dir, eager_init=False)
        return store.record_audit(
            actor=actor,
            action=action,
            target=target,
            category=category,
            outcome=outcome,
            severity=severity,
            details=details,
        )
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return None
