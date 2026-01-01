"""Durable SQLite WAL control-plane storage for the white-labeled OS server.

Persists Kaizen ADRs, Forge orgs/repos, Factory work-orders and Andon holds,
Enterprise issues and hash-chained ledger entries, and EventSpine events inside
`<state_dir>/control_plane.sqlite3` so state survives fresh `create_app()` restarts.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from tqr.config import utc_now_z as _utc_now_iso
from tqr.observability.store import connect_wal_sqlite
from tqr.protocols.quipu import GENESIS_PREV_HASH, compute_sha256

DEFAULT_CONTROL_PLANE_DB: str = "control_plane.sqlite3"


class ControlPlaneStorage:
    """Durable SQLite WAL persistence backend for core OS control-plane endpoints."""

    def __init__(
        self,
        state_dir: Path,
        *,
        slug: str = "tqr",
        db_filename: str = DEFAULT_CONTROL_PLANE_DB,
    ) -> None:
        self.state_dir: Path = Path(state_dir).expanduser()
        self.slug: str = slug.strip() or "tqr"
        self.db_path: Path = self.state_dir / db_filename
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._init_schema_and_seed()

    def _connect(self) -> sqlite3.Connection:
        return connect_wal_sqlite(
            self.db_path, timeout=10.0, ensure_dir=True, dir_mode=0o700, file_mode=None
        )

    def _init_schema_and_seed(self) -> None:
        conn = self._connect()
        try:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS control_plane_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS kaizen_adrs (
                        adr_id TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        status TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        recorded_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS forge_orgs (
                        slug TEXT PRIMARY KEY,
                        visibility TEXT NOT NULL,
                        role TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS forge_repos (
                        name TEXT PRIMARY KEY,
                        org TEXT NOT NULL,
                        path TEXT NOT NULL,
                        has_git INTEGER NOT NULL DEFAULT 0,
                        has_factory_yaml INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS factory_work_orders (
                        order_id TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        stage TEXT NOT NULL,
                        status TEXT NOT NULL,
                        owner TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS factory_andon_holds (
                        hold_id TEXT PRIMARY KEY,
                        stage TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        resolved_at TEXT
                    );

                    CREATE TABLE IF NOT EXISTS enterprise_issues (
                        issue_id TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        status TEXT NOT NULL,
                        priority TEXT NOT NULL,
                        assignee TEXT NOT NULL,
                        guild TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS enterprise_ledger (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        entry_id TEXT UNIQUE NOT NULL,
                        account TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        amount_cents INTEGER NOT NULL,
                        currency TEXT NOT NULL,
                        memo TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        record_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS os_events (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT UNIQUE NOT NULL,
                        topic TEXT NOT NULL,
                        source TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    """
                )

                seeded = conn.execute(
                    "SELECT value FROM control_plane_meta WHERE key = 'seeded_defaults'"
                ).fetchone()
                if seeded is None:
                    now = _utc_now_iso()
                    default_orgs = (
                        (f"{self.slug}-core", "public", "zero-domain-core", now),
                        (f"{self.slug}-packs-public", "public", "public-packs", now),
                        (f"{self.slug}-packs-private", "private", "private-quarantined-packs", now),
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO forge_orgs (slug, visibility, role, updated_at) "
                        "VALUES (?, ?, ?, ?)",
                        default_orgs,
                    )

                    conn.execute(
                        "INSERT OR IGNORE INTO enterprise_issues "
                        "(issue_id, title, status, priority, assignee, guild, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            "ENT-0001",
                            "Verify zero-leakage allowlist and receipt parity across active packs",
                            "open",
                            "medium",
                            "governance-council",
                            "qa-reliability",
                            now,
                            now,
                        ),
                    )

                    genesis_cols = {
                        "entry_id": "LED-0001",
                        "account": "treasury.control_plane",
                        "kind": "genesis",
                        "amount_cents": 0,
                        "currency": "USD",
                        "memo": "Deterministic control-plane genesis ledger entry",
                    }
                    genesis_hash = compute_sha256(
                        f"{GENESIS_PREV_HASH}|{json.dumps(genesis_cols, sort_keys=True, separators=(',', ':'))}"
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO enterprise_ledger "
                        "(entry_id, account, kind, amount_cents, currency, memo, prev_hash, record_hash, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            "LED-0001",
                            "treasury.control_plane",
                            "genesis",
                            0,
                            "USD",
                            "Deterministic control-plane genesis ledger entry",
                            GENESIS_PREV_HASH,
                            genesis_hash,
                            now,
                        ),
                    )

                    conn.execute(
                        "INSERT OR IGNORE INTO os_events "
                        "(event_id, topic, source, severity, payload_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            "EVT-0001",
                            "os.control_plane.init",
                            f"{self.slug}-os",
                            "info",
                            json.dumps({"slug": self.slug, "wal": True}, sort_keys=True),
                            now,
                        ),
                    )

                    # Migrate any pre-existing work-orders.json file once into SQLite.
                    legacy_orders_file = self.state_dir / "work-orders.json"
                    if legacy_orders_file.is_file():
                        try:
                            raw_orders = json.loads(legacy_orders_file.read_text(encoding="utf-8"))
                            if isinstance(raw_orders, list):
                                for idx, item in enumerate(raw_orders, start=1):
                                    if not isinstance(item, dict):
                                        continue
                                    oid = str(item.get("order_id") or item.get("id") or f"WO-{idx:04d}")
                                    conn.execute(
                                        "INSERT OR IGNORE INTO factory_work_orders "
                                        "(order_id, title, stage, status, owner, payload_json, created_at, updated_at) "
                                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                        (
                                            oid,
                                            str(item.get("title") or oid),
                                            str(item.get("stage") or "intake"),
                                            str(item.get("status") or "queued"),
                                            str(item.get("owner") or "factory"),
                                            json.dumps(item, sort_keys=True, ensure_ascii=True),
                                            now,
                                            now,
                                        ),
                                    )
                        except (OSError, json.JSONDecodeError):
                            pass

                    conn.execute(
                        "INSERT INTO control_plane_meta (key, value) VALUES ('seeded_defaults', '1')"
                    )
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Kaizen ADRs
    # ------------------------------------------------------------------

    def list_adrs(self) -> list[dict[str, Any]]:
        """Return all persisted Kaizen ADRs ordered by recorded_at and adr_id."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT adr_id, title, status, decision, recorded_at "
                "FROM kaizen_adrs ORDER BY recorded_at ASC, adr_id ASC"
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def create_adr(
        self,
        *,
        adr_id: str,
        title: str,
        status: str,
        decision: str,
    ) -> dict[str, Any]:
        """Persist or update a Kaizen ADR entry inside SQLite WAL storage."""
        recorded_at = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO kaizen_adrs (adr_id, title, status, decision, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(adr_id) DO UPDATE SET "
                    "title=excluded.title, status=excluded.status, "
                    "decision=excluded.decision, recorded_at=excluded.recorded_at",
                    (adr_id, title, status, decision, recorded_at),
                )
        finally:
            conn.close()
        return {
            "adr_id": adr_id,
            "title": title,
            "status": status,
            "decision": decision,
            "recorded_at": recorded_at,
        }

    # ------------------------------------------------------------------
    # Forge Orgs & Repos
    # ------------------------------------------------------------------

    def list_forge_orgs(self) -> list[dict[str, Any]]:
        """Return persisted Forge organizations."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT slug, visibility, role, updated_at FROM forge_orgs ORDER BY slug ASC"
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def upsert_forge_org(
        self,
        *,
        slug: str,
        visibility: str = "public",
        role: str = "custom",
    ) -> dict[str, Any]:
        """Insert or update a Forge organization record."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO forge_orgs (slug, visibility, role, updated_at) "
                    "VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(slug) DO UPDATE SET "
                    "visibility=excluded.visibility, role=excluded.role, updated_at=excluded.updated_at",
                    (slug, visibility, role, now),
                )
        finally:
            conn.close()
        return {"slug": slug, "visibility": visibility, "role": role, "updated_at": now}

    def sync_forge_repos(self, discovered: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Upsert discovered local umbrella repos and return all persisted Forge repos."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                for repo in discovered:
                    name = str(repo.get("name", "")).strip()
                    if not name:
                        continue
                    conn.execute(
                        "INSERT INTO forge_repos "
                        "(name, org, path, has_git, has_factory_yaml, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(name) DO UPDATE SET "
                        "org=excluded.org, path=excluded.path, "
                        "has_git=excluded.has_git, has_factory_yaml=excluded.has_factory_yaml, "
                        "updated_at=excluded.updated_at",
                        (
                            name,
                            str(repo.get("org", f"{self.slug}-packs-public")),
                            str(repo.get("path", "")),
                            1 if repo.get("has_git") else 0,
                            1 if repo.get("has_factory_yaml") else 0,
                            now,
                        ),
                    )
            rows = conn.execute(
                "SELECT name, org, path, has_git, has_factory_yaml, updated_at "
                "FROM forge_repos ORDER BY org ASC, name ASC"
            ).fetchall()
            return [
                {
                    "name": str(r["name"]),
                    "org": str(r["org"]),
                    "path": str(r["path"]),
                    "has_git": bool(r["has_git"]),
                    "has_factory_yaml": bool(r["has_factory_yaml"]),
                    "updated_at": str(r["updated_at"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def upsert_forge_repo(
        self,
        *,
        name: str,
        org: str,
        path: str = "",
        has_git: bool = False,
        has_factory_yaml: bool = False,
    ) -> dict[str, Any]:
        """Persist a Forge repository record explicitly."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO forge_repos "
                    "(name, org, path, has_git, has_factory_yaml, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(name) DO UPDATE SET "
                    "org=excluded.org, path=excluded.path, "
                    "has_git=excluded.has_git, has_factory_yaml=excluded.has_factory_yaml, "
                    "updated_at=excluded.updated_at",
                    (name, org, path, 1 if has_git else 0, 1 if has_factory_yaml else 0, now),
                )
        finally:
            conn.close()
        return {
            "name": name,
            "org": org,
            "path": path,
            "has_git": has_git,
            "has_factory_yaml": has_factory_yaml,
            "updated_at": now,
        }

    # ------------------------------------------------------------------
    # Factory Work-Orders & Andon Holds
    # ------------------------------------------------------------------

    def list_work_orders(self, *, status: str | None = None) -> list[dict[str, Any]]:
        """Return persisted Factory work-orders."""
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT order_id, title, stage, status, owner, payload_json, created_at, updated_at "
                    "FROM factory_work_orders WHERE status = ? ORDER BY created_at ASC, order_id ASC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT order_id, title, stage, status, owner, payload_json, created_at, updated_at "
                    "FROM factory_work_orders ORDER BY created_at ASC, order_id ASC"
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    payload = json.loads(str(r["payload_json"]))
                except json.JSONDecodeError:
                    payload = {}
                out.append(
                    {
                        "order_id": str(r["order_id"]),
                        "title": str(r["title"]),
                        "stage": str(r["stage"]),
                        "status": str(r["status"]),
                        "owner": str(r["owner"]),
                        "payload": payload if isinstance(payload, dict) else {},
                        "created_at": str(r["created_at"]),
                        "updated_at": str(r["updated_at"]),
                    }
                )
            return out
        finally:
            conn.close()

    def create_work_order(
        self,
        *,
        order_id: str | None = None,
        title: str,
        stage: str = "intake",
        status: str = "queued",
        owner: str = "factory",
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create or update a Factory work-order inside SQLite WAL storage."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                if not order_id:
                    count_row = conn.execute("SELECT COUNT(*) FROM factory_work_orders").fetchone()
                    seq = int(count_row[0]) + 1 if count_row else 1
                    order_id = f"WO-{seq:04d}"
                payload_dict = dict(payload or {})
                conn.execute(
                    "INSERT INTO factory_work_orders "
                    "(order_id, title, stage, status, owner, payload_json, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(order_id) DO UPDATE SET "
                    "title=excluded.title, stage=excluded.stage, status=excluded.status, "
                    "owner=excluded.owner, payload_json=excluded.payload_json, "
                    "updated_at=excluded.updated_at",
                    (
                        order_id,
                        title,
                        stage,
                        status,
                        owner,
                        json.dumps(payload_dict, sort_keys=True, ensure_ascii=True),
                        now,
                        now,
                    ),
                )
        finally:
            conn.close()
        return {
            "order_id": order_id,
            "title": title,
            "stage": stage,
            "status": status,
            "owner": owner,
            "payload": dict(payload or {}),
            "created_at": now,
            "updated_at": now,
        }

    def list_andon_holds(self, *, status: str | None = None) -> list[dict[str, Any]]:
        """Return persisted Factory Andon quarantine holds."""
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT hold_id, stage, severity, reason, status, created_at, resolved_at "
                    "FROM factory_andon_holds WHERE status = ? ORDER BY created_at ASC, hold_id ASC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT hold_id, stage, severity, reason, status, created_at, resolved_at "
                    "FROM factory_andon_holds ORDER BY created_at ASC, hold_id ASC"
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def create_andon_hold(
        self,
        *,
        hold_id: str | None = None,
        stage: str,
        severity: str = "high",
        reason: str,
        status: str = "active",
    ) -> dict[str, Any]:
        """Record or update an Andon stop-the-line quarantine hold."""
        now = _utc_now_iso()
        resolved_at = now if status == "resolved" else None
        conn = self._connect()
        try:
            with conn:
                if not hold_id:
                    count_row = conn.execute("SELECT COUNT(*) FROM factory_andon_holds").fetchone()
                    seq = int(count_row[0]) + 1 if count_row else 1
                    hold_id = f"ANDON-{seq:04d}"
                conn.execute(
                    "INSERT INTO factory_andon_holds "
                    "(hold_id, stage, severity, reason, status, created_at, resolved_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(hold_id) DO UPDATE SET "
                    "stage=excluded.stage, severity=excluded.severity, reason=excluded.reason, "
                    "status=excluded.status, resolved_at=excluded.resolved_at",
                    (hold_id, stage, severity, reason, status, now, resolved_at),
                )
        finally:
            conn.close()
        return {
            "hold_id": hold_id,
            "stage": stage,
            "severity": severity,
            "reason": reason,
            "status": status,
            "created_at": now,
            "resolved_at": resolved_at,
        }

    # ------------------------------------------------------------------
    # Enterprise Issues & Hash-Chained Ledger
    # ------------------------------------------------------------------

    def list_enterprise_issues(self, *, status: str | None = None) -> list[dict[str, Any]]:
        """Return persisted Enterprise governance issues."""
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT issue_id, title, status, priority, assignee, guild, created_at, updated_at "
                    "FROM enterprise_issues WHERE status = ? ORDER BY created_at ASC, issue_id ASC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT issue_id, title, status, priority, assignee, guild, created_at, updated_at "
                    "FROM enterprise_issues ORDER BY created_at ASC, issue_id ASC"
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def create_enterprise_issue(
        self,
        *,
        issue_id: str | None = None,
        title: str,
        status: str = "open",
        priority: str = "medium",
        assignee: str = "unassigned",
        guild: str = "engineering",
    ) -> dict[str, Any]:
        """Create or update an Enterprise governance issue."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                if not issue_id:
                    count_row = conn.execute("SELECT COUNT(*) FROM enterprise_issues").fetchone()
                    seq = int(count_row[0]) + 1 if count_row else 1
                    issue_id = f"ENT-{seq:04d}"
                conn.execute(
                    "INSERT INTO enterprise_issues "
                    "(issue_id, title, status, priority, assignee, guild, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(issue_id) DO UPDATE SET "
                    "title=excluded.title, status=excluded.status, priority=excluded.priority, "
                    "assignee=excluded.assignee, guild=excluded.guild, updated_at=excluded.updated_at",
                    (issue_id, title, status, priority, assignee, guild, now, now),
                )
        finally:
            conn.close()
        return {
            "issue_id": issue_id,
            "title": title,
            "status": status,
            "priority": priority,
            "assignee": assignee,
            "guild": guild,
            "created_at": now,
            "updated_at": now,
        }

    def list_enterprise_ledger(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Return persisted hash-chained Enterprise ledger entries."""
        bounded = max(1, min(int(limit), 1000))
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT seq, entry_id, account, kind, amount_cents, currency, memo, "
                "prev_hash, record_hash, created_at "
                "FROM enterprise_ledger ORDER BY seq ASC LIMIT ?",
                (bounded,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def append_enterprise_ledger(
        self,
        *,
        entry_id: str | None = None,
        account: str,
        kind: str = "credit",
        amount_cents: int,
        currency: str = "USD",
        memo: str = "",
    ) -> dict[str, Any]:
        """Append a SHA-256 hash-chained entry to the Enterprise ledger."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            with conn:
                tail = conn.execute(
                    "SELECT seq, record_hash FROM enterprise_ledger ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(tail["record_hash"]) if tail is not None else GENESIS_PREV_HASH
                next_seq = (int(tail["seq"]) + 1) if tail is not None else 1
                resolved_id = entry_id or f"LED-{next_seq:04d}"

                cols = {
                    "entry_id": resolved_id,
                    "account": account,
                    "kind": kind,
                    "amount_cents": int(amount_cents),
                    "currency": currency,
                    "memo": memo,
                }
                canonical = json.dumps(cols, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                record_hash = compute_sha256(f"{prev_hash}|{canonical}")
                conn.execute(
                    "INSERT INTO enterprise_ledger "
                    "(entry_id, account, kind, amount_cents, currency, memo, prev_hash, record_hash, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        resolved_id,
                        account,
                        kind,
                        int(amount_cents),
                        currency,
                        memo,
                        prev_hash,
                        record_hash,
                        now,
                    ),
                )
        finally:
            conn.close()
        return {
            "entry_id": resolved_id,
            "account": account,
            "kind": kind,
            "amount_cents": int(amount_cents),
            "currency": currency,
            "memo": memo,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
            "created_at": now,
        }

    # ------------------------------------------------------------------
    # EventSpine
    # ------------------------------------------------------------------

    def list_events(
        self,
        *,
        topic: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Return persisted EventSpine events."""
        bounded = max(1, min(int(limit), 1000))
        conn = self._connect()
        try:
            if topic:
                rows = conn.execute(
                    "SELECT seq, event_id, topic, source, severity, payload_json, created_at "
                    "FROM os_events WHERE topic = ? ORDER BY seq ASC LIMIT ?",
                    (topic, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT seq, event_id, topic, source, severity, payload_json, created_at "
                    "FROM os_events ORDER BY seq ASC LIMIT ?",
                    (bounded,),
                ).fetchall()
            events: list[dict[str, Any]] = []
            for r in rows:
                try:
                    payload = json.loads(str(r["payload_json"]))
                except json.JSONDecodeError:
                    payload = {}
                events.append(
                    {
                        "seq": int(r["seq"]),
                        "event_id": str(r["event_id"]),
                        "topic": str(r["topic"]),
                        "source": str(r["source"]),
                        "severity": str(r["severity"]),
                        "payload": payload if isinstance(payload, dict) else {},
                        "created_at": str(r["created_at"]),
                    }
                )
            return events
        finally:
            conn.close()

    def append_event(
        self,
        *,
        event_id: str | None = None,
        topic: str,
        source: str = "os",
        severity: str = "info",
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a durable event record to the EventSpine SQLite table."""
        now = _utc_now_iso()
        payload_dict = dict(payload or {})
        conn = self._connect()
        try:
            with conn:
                tail = conn.execute("SELECT MAX(seq) FROM os_events").fetchone()
                next_seq = (int(tail[0]) + 1) if (tail and tail[0] is not None) else 1
                resolved_id = event_id or f"EVT-{next_seq:04d}"
                cur = conn.execute(
                    "INSERT INTO os_events (event_id, topic, source, severity, payload_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        resolved_id,
                        topic,
                        source,
                        severity,
                        json.dumps(payload_dict, sort_keys=True, ensure_ascii=True),
                        now,
                    ),
                )
                seq = int(cur.lastrowid or next_seq)
        finally:
            conn.close()
        return {
            "seq": seq,
            "event_id": resolved_id,
            "topic": topic,
            "source": source,
            "severity": severity,
            "payload": payload_dict,
            "created_at": now,
        }

    def summary(self) -> dict[str, Any]:
        """Return durable table counts and SQLite WAL journal mode metadata."""
        conn = self._connect()
        try:
            mode_row = conn.execute("PRAGMA journal_mode").fetchone()
            journal_mode = str(mode_row[0]).lower() if mode_row else "unknown"
            counts: dict[str, int] = {}
            for table in (
                "kaizen_adrs",
                "forge_orgs",
                "forge_repos",
                "factory_work_orders",
                "factory_andon_holds",
                "enterprise_issues",
                "enterprise_ledger",
                "os_events",
            ):
                row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
                counts[table] = int(row[0]) if row else 0
            return {
                "db_path": str(self.db_path),
                "journal_mode": journal_mode,
                "counts": counts,
            }
        finally:
            conn.close()


__all__ = [
    "DEFAULT_CONTROL_PLANE_DB",
    "ControlPlaneStorage",
]
