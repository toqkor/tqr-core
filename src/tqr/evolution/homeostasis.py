"""Bio-cybernetic evolutionary homeostasis engine, Tinbergen 4Q inspector, and Shock Governor.

Pure Python 3.11+ stdlib only (`python3 -S` importable), zero hardcoded plugin or
battery names, and strict `contextlib.closing` lifecycle discipline for every
`sqlite3.Connection` against `0700 <state_dir>/observability/evolution.sqlite3`.
"""

from __future__ import annotations

import contextlib
import math
import os
import sqlite3
import tempfile
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from tqr import __version__ as CORE_VERSION
from tqr.config import (
    TqrConfig,
)
from tqr.config import (
    canonical_json as _canonical_json,
)
from tqr.config import (
    decode_json_dict as _decode_json_dict,
)
from tqr.config import (
    utc_now_iso as _utc_now_iso,
)
from tqr.evolution.genetics import (
    MAX_MCP_TOOL_NAME_CHARS,
    GenotypeSnapshot,
    analyze_epistasis,
    classify_mutation,
    extract_core_genotype,
    extract_pack_genotype,
)
from tqr.lifecycle.generations import get_current_generation, verify_generation_merkle
from tqr.observability.exporter import export_records, normalize_export_format
from tqr.observability.store import (
    ObservabilityStore,
    connect_wal_sqlite,
    redact_sensitive_mapping,
    redact_sensitive_text,
)
from tqr.sdk.bridges import collect_evolution_policies
from tqr.sdk.pack_manifest import MAX_HOOK_CHARS_CEILING
from tqr.sdk.registry import PackRegistry

_IMMUNE_HOOK_NAMES: frozenset[str] = frozenset(
    {
        "register_gate0_rules",
        "register_security_profiles",
        "register_audit_extensions",
        "register_pretool_middleware",
        "register_posttool_verifiers",
    }
)
_CORE_HIJACK_KINDS: frozenset[str] = frozenset(
    {
        "RESERVED_CLI_HIJACK",
        "RESERVED_MCP_TOOL_HIJACK",
        "RESERVED_URI_HIJACK",
    }
)
_ARCHIVE_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tgz", ".whl", ".zip")

_ANSI_RESET = "\x1b[0m"
_ANSI_BOLD = "\x1b[1m"
_ANSI_DIM = "\x1b[2m"
_ANSI_GREEN = "\x1b[1;32m"
_ANSI_AMBER = "\x1b[1;33m"
_ANSI_RED = "\x1b[1;91m"
_ANSI_CYAN = "\x1b[36m"

_HOMEOSTASIS_REENTRANT_STATE = threading.local()


class EvolutionStore:
    """Manages out-of-git SQLite WAL database `0700 <state_dir>/observability/evolution.sqlite3`."""

    def __init__(self, state_dir: Path | str, *, eager_init: bool = True) -> None:
        self.state_dir: Path = Path(state_dir).expanduser()
        self.obs_dir: Path = self.state_dir / "observability"
        self.db_path: Path = self.obs_dir / "evolution.sqlite3"
        self._ready: bool = False
        if eager_init:
            self.ensure_schema()

    def _ensure_obs_dir(self) -> None:
        self.obs_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.obs_dir, 0o700)

    def _connect(self) -> sqlite3.Connection:
        return connect_wal_sqlite(
            self.db_path, timeout=10.0, ensure_dir=True, dir_mode=0o700, file_mode=0o600
        )

    def ensure_schema(self) -> None:
        """Initialize the three evolution SQLite WAL tables idempotently."""
        if self._ready and self.db_path.is_file():
            return
        with contextlib.closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                    CREATE TABLE IF NOT EXISTS genotype_lineage (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        component_id TEXT NOT NULL,
                        version TEXT NOT NULL,
                        genotype_sha256 TEXT NOT NULL,
                        parent_sha256 TEXT,
                        mutation_class TEXT NOT NULL,
                        shock_index REAL NOT NULL,
                        pleiotropy_index INTEGER NOT NULL,
                        canalization_score REAL NOT NULL,
                        traits_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_genotype_lineage_comp
                        ON genotype_lineage (component_id, id DESC);
                    CREATE INDEX IF NOT EXISTS idx_genotype_lineage_created
                        ON genotype_lineage (created_at DESC);

                    CREATE TABLE IF NOT EXISTS homeostasis_snapshots (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        homeostasis_index REAL NOT NULL,
                        allostatic_load REAL NOT NULL,
                        taguchi_robustness_score REAL NOT NULL,
                        ashby_ratio REAL NOT NULL,
                        damping_margin REAL NOT NULL,
                        status TEXT NOT NULL,
                        castes_json TEXT NOT NULL,
                        setpoints_json TEXT NOT NULL,
                        quorum_met INTEGER NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_homeostasis_created
                        ON homeostasis_snapshots (created_at DESC);

                    CREATE TABLE IF NOT EXISTS epistasis_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        action TEXT NOT NULL,
                        candidate_id TEXT NOT NULL,
                        conflict_kind TEXT NOT NULL,
                        partner_id TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        damped INTEGER NOT NULL,
                        recipe TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_epistasis_candidate
                        ON epistasis_events (candidate_id, id DESC);
                    CREATE INDEX IF NOT EXISTS idx_epistasis_created
                        ON epistasis_events (created_at DESC);
                    """
            )
        self._ready = True

    def record_lineage(
        self,
        component_id: str,
        version: str,
        genotype_sha256: str,
        *,
        parent_sha256: str | None = None,
        mutation_class: str = "NEUTRAL",
        shock_index: float = 0.0,
        pleiotropy_index: int = 1,
        canalization_score: float = 1.0,
        traits: Mapping[str, Any] | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Append a phylogenetic genotype record into `genotype_lineage`."""
        self.ensure_schema()
        ts = created_at or _utc_now_iso()
        redacted_traits = redact_sensitive_mapping(dict(traits)) if traits else {}
        traits_json = _canonical_json(redacted_traits)
        comp = redact_sensitive_text(str(component_id or "unknown").strip())
        ver = redact_sensitive_text(str(version or "0.0.0").strip())
        sha = str(genotype_sha256 or "").strip()
        p_sha = str(parent_sha256).strip() if parent_sha256 else None
        m_cls = str(mutation_class or "NEUTRAL").strip().upper()

        with contextlib.closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO genotype_lineage "
                "(component_id, version, genotype_sha256, parent_sha256, mutation_class, "
                "shock_index, pleiotropy_index, canalization_score, traits_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    comp,
                    ver,
                    sha,
                    p_sha,
                    m_cls,
                    float(shock_index),
                    int(pleiotropy_index),
                    float(canalization_score),
                    traits_json,
                    ts,
                ),
            )
            row_id = int(cur.lastrowid or 0)

        return {
            "id": row_id,
            "component_id": comp,
            "version": ver,
            "genotype_sha256": sha,
            "parent_sha256": p_sha,
            "mutation_class": m_cls,
            "shock_index": float(shock_index),
            "pleiotropy_index": int(pleiotropy_index),
            "canalization_score": float(canalization_score),
            "traits": redacted_traits,
            "traits_json": traits_json,
            "created_at": ts,
        }

    def list_lineage(
        self,
        component_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List phylogenetic lineage entries, newest first."""
        self.ensure_schema()
        bounded = max(1, min(int(limit), 2000))
        where = " WHERE component_id = ?" if (component_id and str(component_id).strip()) else ""
        params: list[Any] = [str(component_id).strip()] if where else []
        params.append(bounded)

        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, component_id, version, genotype_sha256, parent_sha256, "
                "mutation_class, shock_index, pleiotropy_index, canalization_score, "
                "traits_json, created_at "
                f"FROM genotype_lineage{where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()

        return [
            {
                "id": int(r["id"]),
                "component_id": str(r["component_id"]),
                "version": str(r["version"]),
                "genotype_sha256": str(r["genotype_sha256"]),
                "parent_sha256": str(r["parent_sha256"]) if r["parent_sha256"] else None,
                "mutation_class": str(r["mutation_class"]),
                "shock_index": float(r["shock_index"]),
                "pleiotropy_index": int(r["pleiotropy_index"]),
                "canalization_score": float(r["canalization_score"]),
                "traits": _decode_json_dict(str(r["traits_json"])),
                "traits_json": str(r["traits_json"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def record_homeostasis(
        self,
        *,
        homeostasis_index: float,
        allostatic_load: float,
        taguchi_robustness_score: float,
        ashby_ratio: float,
        damping_margin: float,
        status: str,
        castes: Mapping[str, Any],
        setpoints: Mapping[str, Any],
        quorum_met: bool,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Persist a homeostasis telemetry snapshot into `homeostasis_snapshots`."""
        self.ensure_schema()
        ts = created_at or _utc_now_iso()
        redacted_castes = redact_sensitive_mapping(dict(castes))
        redacted_setpoints = redact_sensitive_mapping(dict(setpoints))
        castes_json = _canonical_json(redacted_castes)
        setpoints_json = _canonical_json(redacted_setpoints)
        st = str(status or "HOMEOSTATIC").strip().upper()

        with contextlib.closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO homeostasis_snapshots "
                "(homeostasis_index, allostatic_load, taguchi_robustness_score, "
                "ashby_ratio, damping_margin, status, castes_json, setpoints_json, "
                "quorum_met, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    float(homeostasis_index),
                    float(allostatic_load),
                    float(taguchi_robustness_score),
                    float(ashby_ratio),
                    float(damping_margin),
                    st,
                    castes_json,
                    setpoints_json,
                    1 if quorum_met else 0,
                    ts,
                ),
            )
            row_id = int(cur.lastrowid or 0)

        return {
            "id": row_id,
            "homeostasis_index": float(homeostasis_index),
            "allostatic_load": float(allostatic_load),
            "taguchi_robustness_score": float(taguchi_robustness_score),
            "ashby_ratio": float(ashby_ratio),
            "damping_margin": float(damping_margin),
            "status": st,
            "castes": redacted_castes,
            "setpoints": redacted_setpoints,
            "quorum_met": bool(quorum_met),
            "created_at": ts,
        }

    def list_homeostasis_snapshots(self, limit: int = 25) -> list[dict[str, Any]]:
        """List persisted homeostasis snapshots, newest first."""
        self.ensure_schema()
        bounded = max(1, min(int(limit), 1000))
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, homeostasis_index, allostatic_load, taguchi_robustness_score, "
                "ashby_ratio, damping_margin, status, castes_json, setpoints_json, "
                "quorum_met, created_at "
                "FROM homeostasis_snapshots ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()

        return [
            {
                "id": int(r["id"]),
                "homeostasis_index": float(r["homeostasis_index"]),
                "allostatic_load": float(r["allostatic_load"]),
                "taguchi_robustness_score": float(r["taguchi_robustness_score"]),
                "ashby_ratio": float(r["ashby_ratio"]),
                "damping_margin": float(r["damping_margin"]),
                "status": str(r["status"]),
                "castes": _decode_json_dict(str(r["castes_json"])),
                "setpoints": _decode_json_dict(str(r["setpoints_json"])),
                "quorum_met": bool(r["quorum_met"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def record_epistasis_event(
        self,
        *,
        action: str,
        candidate_id: str,
        conflict_kind: str,
        partner_id: str = "",
        severity: str = "synthetic_lethal",
        damped: bool = True,
        recipe: str = "",
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Record an epistatic collision or shock-damped incident into `epistasis_events`."""
        self.ensure_schema()
        ts = created_at or _utc_now_iso()
        act = redact_sensitive_text(str(action or "simulate").strip())
        cand = redact_sensitive_text(str(candidate_id or "unknown").strip())
        kind = str(conflict_kind or "UNKNOWN").strip().upper()
        partner = redact_sensitive_text(str(partner_id or "").strip())
        sev = str(severity or "synthetic_lethal").strip().lower()
        rec = redact_sensitive_text(str(recipe or "").strip())

        with contextlib.closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO epistasis_events "
                "(action, candidate_id, conflict_kind, partner_id, severity, damped, recipe, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (act, cand, kind, partner, sev, 1 if damped else 0, rec, ts),
            )
            row_id = int(cur.lastrowid or 0)

        return {
            "id": row_id,
            "action": act,
            "candidate_id": cand,
            "conflict_kind": kind,
            "partner_id": partner,
            "severity": sev,
            "damped": bool(damped),
            "recipe": rec,
            "created_at": ts,
        }

    def list_epistasis_events(
        self,
        limit: int = 50,
        *,
        candidate_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List recorded epistasis and shock-governor events, newest first."""
        self.ensure_schema()
        bounded = max(1, min(int(limit), 2000))
        where = " WHERE candidate_id = ?" if (candidate_id and str(candidate_id).strip()) else ""
        params: list[Any] = [str(candidate_id).strip()] if where else []
        params.append(bounded)

        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, action, candidate_id, conflict_kind, partner_id, severity, "
                "damped, recipe, created_at "
                f"FROM epistasis_events{where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()

        return [
            {
                "id": int(r["id"]),
                "action": str(r["action"]),
                "candidate_id": str(r["candidate_id"]),
                "conflict_kind": str(r["conflict_kind"]),
                "partner_id": str(r["partner_id"]),
                "severity": str(r["severity"]),
                "damped": bool(r["damped"]),
                "recipe": str(r["recipe"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def stats(self) -> dict[str, Any]:
        """Return aggregate table counts, WAL journal mode, and quick_check health."""
        self.ensure_schema()
        with contextlib.closing(self._connect()) as conn:
            lineage_cnt = int(conn.execute("SELECT COUNT(*) FROM genotype_lineage").fetchone()[0])
            snap_cnt = int(conn.execute("SELECT COUNT(*) FROM homeostasis_snapshots").fetchone()[0])
            ep_cnt = int(conn.execute("SELECT COUNT(*) FROM epistasis_events").fetchone()[0])
            journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0])
            qc = str(conn.execute("PRAGMA quick_check").fetchone()[0])

        db_size = self.db_path.stat().st_size if self.db_path.is_file() else 0
        return {
            "ok": qc.lower() == "ok",
            "db_path": str(self.db_path),
            "db_size_bytes": db_size,
            "journal_mode": journal_mode,
            "quick_check": qc,
            "lineage_count": lineage_cnt,
            "homeostasis_snapshots_count": snap_cnt,
            "epistasis_events_count": ep_cnt,
        }


def infer_symbiont_caste(snap: GenotypeSnapshot) -> str:
    """Infer eusocial caste strictly from generic structural genotype metadata (zero hardcoded names)."""
    if snap.component_id == "core" or snap.tier == "core":
        return "kernel_queen"
    if snap.gate0_rules_count > 0 or bool(set(snap.hookimpls) & _IMMUNE_HOOK_NAMES):
        return "immune_guardian"
    if snap.private_quarantined or snap.tier == "private":
        return "private_symbiont"
    if (
        snap.tier in {"starter-battery", "battery"}
        or len(snap.monitored_services) > 0
        or len(snap.workbench_assets) > 0
    ):
        return "infrastructure_worker"
    if snap.tier == "external":
        return "external_sidecar"
    return "forager_specialist"


def _classify_symbiosis(snap: GenotypeSnapshot, epistasis: Mapping[str, Any]) -> str:
    """Classify ecological symbiosis role as MUTUALISTIC, COMMENSAL, or PARASITIC_OR_PATHOGENIC."""
    cid = snap.component_id
    if snap.max_hook_chars > MAX_HOOK_CHARS_CEILING:
        return "PARASITIC_OR_PATHOGENIC"
    for viol in epistasis.get("policing_violations", []):
        if isinstance(viol, Mapping) and viol.get("component") == cid:
            return "PARASITIC_OR_PATHOGENIC"
    for conf in epistasis.get("epistatic_conflicts", []):
        if (
            isinstance(conf, Mapping)
            and conf.get("severity") == "synthetic_lethal"
            and cid in {conf.get("component_a"), conf.get("component_b")}
        ):
            return "PARASITIC_OR_PATHOGENIC"

    contributes = any(
        (
            bool(snap.hookimpls),
            bool(snap.cli_commands),
            bool(snap.mcp_tools),
            bool(snap.mcp_resources),
            bool(snap.fastapi_routes),
            bool(snap.workbench_views),
            bool(snap.workbench_assets),
            bool(snap.monitored_services),
            snap.gate0_rules_count > 0,
            snap.evolution_policies_count > 0,
        )
    )
    return "MUTUALISTIC" if contributes else "COMMENSAL"


def _collect_ecosystem_snapshots(
    config: TqrConfig,
    registry: PackRegistry,
) -> tuple[GenotypeSnapshot, list[GenotypeSnapshot]]:
    core_snap = extract_core_genotype(config, registry)
    snaps: list[GenotypeSnapshot] = [core_snap]
    for pack in registry.list_packs():
        instance = registry.pm.get_plugin(pack.name)
        pack_dir = pack.path if (pack.path is not None and pack.path.is_dir()) else None
        pack_snap = extract_pack_genotype(pack_dir, pack_info=pack, instance=instance)
        snaps.append(pack_snap)
    return core_snap, snaps


def _invoke_evolution_policies(
    registry: PackRegistry,
    context: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Safely invoke registered 24th-hookspec evolution policies, isolating any crashes."""
    results: list[dict[str, Any]] = []
    try:
        policies = collect_evolution_policies(registry)
    except Exception as exc:
        return [
            {
                "policy_id": "registry:collect_error",
                "label": "Evolution policy collector",
                "passed": False,
                "isolated": True,
                "error": str(exc),
                "findings": [str(exc)],
            }
        ]

    for idx, pol_obj in enumerate(policies):
        pol: Any = pol_obj
        if not isinstance(pol, Mapping):
            continue
        pid = str(pol.get("policy_id") or pol.get("id") or f"policy-{idx + 1}").strip()
        label = str(pol.get("label") or pid).strip()
        discipline = str(pol.get("discipline") or "evolution").strip()
        source = str(pol.get("source") or pol.get("pack") or "pack").strip()
        fn = pol.get("evaluate_fn") or pol.get("evaluate") or pol.get("handler") or pol.get("fn")
        if not callable(fn):
            results.append(
                {
                    "policy_id": pid,
                    "label": label,
                    "discipline": discipline,
                    "source": source,
                    "passed": True,
                    "score": 1.0,
                    "findings": [],
                    "metrics": {},
                    "isolated": False,
                }
            )
            continue
        try:
            raw_out = fn(dict(context))
            if isinstance(raw_out, Mapping):
                results.append(
                    {
                        "policy_id": pid,
                        "label": label,
                        "discipline": discipline,
                        "source": source,
                        "passed": bool(raw_out.get("passed", True)),
                        "score": float(raw_out.get("score", 1.0)),
                        "findings": [str(f) for f in raw_out.get("findings", [])],
                        "metrics": dict(raw_out.get("metrics", {}))
                        if isinstance(raw_out.get("metrics"), Mapping)
                        else {},
                        "isolated": False,
                    }
                )
            else:
                results.append(
                    {
                        "policy_id": pid,
                        "label": label,
                        "discipline": discipline,
                        "source": source,
                        "passed": bool(raw_out),
                        "score": 1.0 if raw_out else 0.0,
                        "findings": [],
                        "metrics": {},
                        "isolated": False,
                    }
                )
        except Exception as exc:
            results.append(
                {
                    "policy_id": pid,
                    "label": label,
                    "discipline": discipline,
                    "source": source,
                    "passed": False,
                    "score": 0.0,
                    "findings": [f"Policy isolated after error: {exc}"],
                    "metrics": {},
                    "error": str(exc),
                    "isolated": True,
                }
            )
    return results


def _compute_taguchi_setpoints(
    *,
    service_health_ratio: float,
    audit_chain_integrity: float,
    epistatic_conflicts: int,
    hook_budget_utilization: float,
    tool_name_compliance: float,
    generation_merkle_ok: float,
) -> tuple[dict[str, dict[str, Any]], float, float, float]:
    """Compute Taguchi quadratic loss L = k((y - m)/delta)^2 across 6 physiological setpoints."""
    specs: tuple[tuple[str, float, float, float, float, str], ...] = (
        ("service_health_ratio", service_health_ratio, 1.0, 0.25, 0.25, "larger_is_better"),
        ("audit_chain_integrity", audit_chain_integrity, 1.0, 0.20, 0.20, "larger_is_better"),
        ("epistatic_conflicts", float(epistatic_conflicts), 0.0, 1.0, 0.25, "smaller_is_better"),
        ("hook_budget_utilization", hook_budget_utilization, 0.0, 1.0, 0.10, "smaller_is_better"),
        ("tool_name_compliance", tool_name_compliance, 1.0, 0.20, 0.10, "larger_is_better"),
        ("generation_merkle_ok", generation_merkle_ok, 1.0, 0.25, 0.10, "larger_is_better"),
    )

    setpoints: dict[str, dict[str, Any]] = {}
    total_loss = 0.0
    for name, value, target, delta, weight, mode in specs:
        if mode == "larger_is_better":
            deviation = max(0.0, target - value)
        else:
            deviation = max(0.0, value - target)
        loss = weight * ((deviation / max(1e-6, delta)) ** 2)
        total_loss += loss
        in_band = deviation <= delta if mode == "smaller_is_better" else (value >= (target - delta))
        setpoints[name] = {
            "value": round(float(value), 4),
            "target": target,
            "tolerance": delta,
            "weight": weight,
            "mode": mode,
            "taguchi_loss": round(loss, 4),
            "in_band": bool(in_band),
        }

    allostatic_load = round(total_loss, 4)
    homeostasis_index = round(max(0.0, min(1.0, 1.0 / (1.0 + allostatic_load))), 4)
    taguchi_robustness_score = round(max(0.0, min(100.0, 100.0 * homeostasis_index)), 2)
    return setpoints, allostatic_load, homeostasis_index, taguchi_robustness_score


def _compute_cybernetic_dynamics(
    snapshots: Sequence[GenotypeSnapshot],
    epistasis: Mapping[str, Any],
    *,
    broken_services: int,
    load_errors_count: int,
    policies_count: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute Ashby's Law of Requisite Variety and Robert May's Complexity-Stability metrics."""
    total_gate0 = sum(s.gate0_rules_count for s in snapshots)
    total_monitored = sum(len(s.monitored_services) for s in snapshots)
    immune_or_infra = sum(
        1
        for s in snapshots
        if infer_symbiont_caste(s) in {"kernel_queen", "immune_guardian", "infrastructure_worker"}
    )
    regulator_variety = 24 + total_gate0 + total_monitored + policies_count + immune_or_infra + 1
    disturbance_variety = max(
        1,
        len(snapshots)
        + int(epistasis.get("conflict_count", 0))
        + int(epistasis.get("policing_violation_count", 0))
        + max(0, int(broken_services))
        + max(0, int(load_errors_count)),
    )
    ashby_ratio = round(regulator_variety / float(disturbance_variety), 4)
    ashby = {
        "regulator_variety": regulator_variety,
        "disturbance_variety": disturbance_variety,
        "ashby_ratio": ashby_ratio,
        "variety_sufficient": bool(regulator_variety >= disturbance_variety),
    }

    symbiont_count = len(snapshots)
    max_pairs = max(1, symbiont_count * (symbiont_count - 1) // 2)
    dep_edges = sum(len(s.dependencies) for s in snapshots)
    conflict_edges = int(epistasis.get("conflict_count", 0)) + int(
        epistasis.get("policing_violation_count", 0)
    )
    raw_connectance = (dep_edges + conflict_edges) / float(max_pairs)
    baseline_bus = 0.02 if symbiont_count > 1 else 0.0
    coupling_density = round(min(1.0, raw_connectance + baseline_bus), 4)
    interaction_strength = round(
        0.15 + 0.35 * (conflict_edges / float(max(1, symbiont_count))), 4
    )
    self_damping = 1.0
    complexity_product = interaction_strength * math.sqrt(
        max(1, symbiont_count) * max(0.0, coupling_density)
    )
    damping_margin = round(self_damping - complexity_product, 4)
    may = {
        "symbiont_count": symbiont_count,
        "coupling_density": coupling_density,
        "interaction_strength": interaction_strength,
        "self_damping": self_damping,
        "complexity_product": round(complexity_product, 4),
        "damping_margin": damping_margin,
        "dynamically_stable": bool(damping_margin > 0.0),
    }
    return ashby, may


def evaluate_homeostasis(
    config: TqrConfig,
    registry: PackRegistry | None = None,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    """Evaluate ecosystem physiological homeostasis, Ashby variety, May stability, castes, and quorum."""
    if getattr(_HOMEOSTASIS_REENTRANT_STATE, "active", False):
        return {
            "ok": True,
            "status": "HOMEOSTATIC",
            "homeostasis_index": 1.0,
            "allostatic_load": 0.0,
            "taguchi_robustness_score": 100.0,
            "setpoints": {},
            "ashby": {
                "regulator_variety": 1,
                "disturbance_variety": 1,
                "ashby_ratio": 1.0,
                "variety_sufficient": True,
            },
            "ashby_ratio": 1.0,
            "variety_sufficient": True,
            "may": {
                "symbiont_count": 1,
                "coupling_density": 0.0,
                "interaction_strength": 0.0,
                "self_damping": 1.0,
                "complexity_product": 0.0,
                "damping_margin": 1.0,
                "dynamically_stable": True,
            },
            "damping_margin": 1.0,
            "dynamically_stable": True,
            "castes": {},
            "ecology": {
                "MUTUALISTIC": 0,
                "COMMENSAL": 0,
                "PARASITIC_OR_PATHOGENIC": 0,
            },
            "symbionts": [],
            "epistasis": {
                "passed": True,
                "symbiont_count": 0,
                "matrix_pairs_checked": 0,
                "conflict_count": 0,
                "synthetic_lethal_count": 0,
                "policing_violation_count": 0,
                "epistatic_conflicts": [],
                "policing_violations": [],
            },
            "policies": [],
            "quorum_gates": {
                "epistasis_clear": True,
                "homeostasis_viable": True,
                "ashby_variety_sufficient": True,
                "may_dynamically_stable": True,
                "policies_passed": True,
            },
            "quorum_met": True,
            "persisted_snapshot_id": None,
            "evaluated_at": _utc_now_iso(),
            "reentrant_guard": True,
        }

    _HOMEOSTASIS_REENTRANT_STATE.active = True
    try:
        return _evaluate_homeostasis_impl(config, registry, persist=persist)
    finally:
        _HOMEOSTASIS_REENTRANT_STATE.active = False


def _evaluate_homeostasis_impl(
    config: TqrConfig,
    registry: PackRegistry | None = None,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    effective_registry = registry if registry is not None else PackRegistry.discover(config)
    core_snap, all_snapshots = _collect_ecosystem_snapshots(config, effective_registry)

    epistasis = analyze_epistasis(
        all_snapshots,
        reserved_cli=core_snap.cli_commands,
        reserved_mcp_tools=core_snap.mcp_tools,
        reserved_uris=core_snap.mcp_resources,
        core_version=CORE_VERSION,
        accepted_protocols=effective_registry.accepted_protocols,
    )

    # Probe services safely (fail-open).
    service_health_ratio = 1.0
    broken_services_count = 0
    try:
        from tqr.observability.services import check_all_services

        svc_report = check_all_services(
            config,
            effective_registry,
            persist=False,
            probe_network=False,
        )
        all_svcs = svc_report.get("services", [])
        if all_svcs:
            healthy_cnt = sum(1 for s in all_svcs if s.get("healthy", True))
            broken_services_count = sum(1 for s in all_svcs if s.get("state") == "broken")
            service_health_ratio = healthy_cnt / float(len(all_svcs))
    except Exception:
        service_health_ratio = 1.0

    # Verify audit chain if initialized.
    audit_chain_integrity = 1.0
    audit_db = config.state_dir / "observability" / "audit.sqlite3"
    if audit_db.is_file():
        with contextlib.suppress(Exception):
            obs = ObservabilityStore(config.state_dir, eager_init=False)
            check = obs.verify_audit_chain()
            audit_chain_integrity = 1.0 if check.get("valid", True) else 0.0

    # Hook budget utilization: actual hooks.json ratio or declared overflow.
    max_declared_hook = max((s.max_hook_chars for s in all_snapshots), default=MAX_HOOK_CHARS_CEILING)
    hooks_json = config.data_dir / "host-adapters" / "hooks.json"
    if not hooks_json.is_file():
        hooks_json = config.data_dir / "hooks.json"
    actual_hook_chars = 0
    if hooks_json.is_file():
        with contextlib.suppress(OSError, UnicodeDecodeError):
            actual_hook_chars = len(hooks_json.read_text(encoding="utf-8"))
    if max_declared_hook > MAX_HOOK_CHARS_CEILING:
        hook_budget_utilization = max_declared_hook / float(MAX_HOOK_CHARS_CEILING)
    else:
        hook_budget_utilization = actual_hook_chars / float(MAX_HOOK_CHARS_CEILING)

    # MCP tool name compliance (<= 48 chars).
    all_tools = [t for s in all_snapshots for t in s.mcp_tools]
    if all_tools:
        compliant_tools = sum(1 for t in all_tools if len(t) <= MAX_MCP_TOOL_NAME_CHARS)
        tool_name_compliance = compliant_tools / float(len(all_tools))
    else:
        tool_name_compliance = 1.0

    # Generation Merkle integrity.
    generation_merkle_ok = 1.0
    current_link = config.state_dir / "current"
    if current_link.is_symlink():
        if not current_link.exists():
            generation_merkle_ok = 0.0
        else:
            ok_merkle, _detail = verify_generation_merkle(current_link.resolve())
            generation_merkle_ok = 1.0 if ok_merkle else 0.0

    total_epistatic_issues = int(epistasis["conflict_count"]) + int(
        epistasis["policing_violation_count"]
    )
    setpoints, allostatic_load, homeostasis_index, taguchi_robustness_score = (
        _compute_taguchi_setpoints(
            service_health_ratio=service_health_ratio,
            audit_chain_integrity=audit_chain_integrity,
            epistatic_conflicts=total_epistatic_issues,
            hook_budget_utilization=hook_budget_utilization,
            tool_name_compliance=tool_name_compliance,
            generation_merkle_ok=generation_merkle_ok,
        )
    )

    synthetic_lethal = int(epistasis["synthetic_lethal_count"])
    if homeostasis_index >= 0.85 and synthetic_lethal == 0:
        status = "HOMEOSTATIC"
    elif homeostasis_index >= 0.60:
        status = "ALLOSTATIC_STRESS"
    else:
        status = "DISEQUILIBRIUM"

    raw_policies_count = 0
    with contextlib.suppress(Exception):
        raw_policies_count = len(collect_evolution_policies(effective_registry))

    ashby, may = _compute_cybernetic_dynamics(
        all_snapshots,
        epistasis,
        broken_services=broken_services_count,
        load_errors_count=len(effective_registry.load_errors),
        policies_count=raw_policies_count,
    )

    caste_counts: dict[str, int] = {}
    ecology_counts: dict[str, int] = {
        "MUTUALISTIC": 0,
        "COMMENSAL": 0,
        "PARASITIC_OR_PATHOGENIC": 0,
    }
    symbionts: list[dict[str, Any]] = []
    for snap in all_snapshots:
        caste = infer_symbiont_caste(snap)
        symbiosis = _classify_symbiosis(snap, epistasis)
        caste_counts[caste] = caste_counts.get(caste, 0) + 1
        ecology_counts[symbiosis] = ecology_counts.get(symbiosis, 0) + 1
        symbionts.append(
            {
                "component_id": snap.component_id,
                "version": snap.version,
                "tier": snap.tier,
                "caste": caste,
                "symbiosis": symbiosis,
                "private_quarantined": snap.private_quarantined,
                "pack_protocol": snap.pack_protocol,
                "genotype_sha256": snap.genotype_sha256,
                "hookimpls_count": len(snap.hookimpls),
                "cli_commands_count": len(snap.cli_commands),
                "mcp_tools_count": len(snap.mcp_tools),
                "fastapi_routes_count": len(snap.fastapi_routes),
                "workbench_views_count": len(snap.workbench_views),
                "canalization_markers": list(snap.canalization_markers),
            }
        )

    policy_context = {
        "mutation_radius": 0.0,
        "shock_radius": 0.0,
        "pleiotropy_dims": max(1, len(all_snapshots)),
        "pleiotropy_index": max(1, len(all_snapshots)),
        "distance_to_optimum": 1.0,
        "num_species": may["symbiont_count"],
        "symbiont_count": may["symbiont_count"],
        "connectance": may["coupling_density"],
        "coupling_density": may["coupling_density"],
        "interaction_sd": may["interaction_strength"],
        "interaction_strength": may["interaction_strength"],
        "self_damping": may["self_damping"],
        "damping_margin": may["damping_margin"],
        "regulator_states": ashby["regulator_variety"],
        "regulator_variety": ashby["regulator_variety"],
        "disturbance_states": ashby["disturbance_variety"],
        "disturbance_variety": ashby["disturbance_variety"],
        "ashby_ratio": ashby["ashby_ratio"],
        "homeostasis_index": homeostasis_index,
        "allostatic_load": allostatic_load,
        "epistatic_conflicts": total_epistatic_issues,
        "synthetic_lethal_count": synthetic_lethal,
        "status": status,
    }
    policies_evaluated = _invoke_evolution_policies(effective_registry, policy_context)

    quorum_gates = {
        "epistasis_clear": synthetic_lethal == 0,
        "homeostasis_viable": homeostasis_index >= 0.60,
        "ashby_variety_sufficient": bool(ashby["variety_sufficient"]),
        "may_dynamically_stable": bool(may["dynamically_stable"]),
        "policies_passed": all(
            bool(p.get("passed", True))
            for p in policies_evaluated
            if not p.get("isolated", False)
        ),
    }
    quorum_met = all(quorum_gates.values())

    persisted_id: int | None = None
    if persist:
        with contextlib.suppress(OSError, sqlite3.Error):
            store = EvolutionStore(config.state_dir, eager_init=False)
            saved = store.record_homeostasis(
                homeostasis_index=homeostasis_index,
                allostatic_load=allostatic_load,
                taguchi_robustness_score=taguchi_robustness_score,
                ashby_ratio=ashby["ashby_ratio"],
                damping_margin=may["damping_margin"],
                status=status,
                castes=caste_counts,
                setpoints=setpoints,
                quorum_met=quorum_met,
            )
            persisted_id = int(saved["id"])

    return {
        "ok": status != "DISEQUILIBRIUM" and synthetic_lethal == 0,
        "status": status,
        "homeostasis_index": homeostasis_index,
        "allostatic_load": allostatic_load,
        "taguchi_robustness_score": taguchi_robustness_score,
        "setpoints": setpoints,
        "ashby": ashby,
        "ashby_ratio": ashby["ashby_ratio"],
        "variety_sufficient": ashby["variety_sufficient"],
        "may": may,
        "damping_margin": may["damping_margin"],
        "dynamically_stable": may["dynamically_stable"],
        "castes": dict(sorted(caste_counts.items())),
        "ecology": ecology_counts,
        "symbionts": symbionts,
        "epistasis": epistasis,
        "policies": policies_evaluated,
        "quorum_gates": quorum_gates,
        "quorum_met": quorum_met,
        "persisted_snapshot_id": persisted_id,
        "evaluated_at": _utc_now_iso(),
    }


def inspect_tinbergen(
    target: str,
    config: TqrConfig,
    registry: PackRegistry | None = None,
) -> dict[str, Any]:
    """Answer Tinbergen's 4 Questions (mechanism, ontogeny, adaptive_value, phylogeny) for a component."""
    needle = str(target or "core").strip()
    effective_registry = registry if registry is not None else PackRegistry.discover(config)
    core_snap, active_snaps = _collect_ecosystem_snapshots(config, effective_registry)
    epistasis = analyze_epistasis(
        active_snaps,
        reserved_cli=core_snap.cli_commands,
        reserved_mcp_tools=core_snap.mcp_tools,
        reserved_uris=core_snap.mcp_resources,
        core_version=CORE_VERSION,
        accepted_protocols=effective_registry.accepted_protocols,
    )

    snap: GenotypeSnapshot | None = None
    plugin_meta: dict[str, Any] = {}

    if needle.lower() == "core":
        snap = core_snap
        plugin_meta = {"install_mode": "core", "status": "active", "source_uri": str(config.core_dir)}
    else:
        for existing in active_snaps:
            if existing.component_id == needle:
                snap = existing
                plugin_meta = {"install_mode": "active", "status": "active"}
                break

        if snap is None:
            all_reg = PackRegistry.discover(config, verify_lock=False, include_disabled=True)
            found_pack = all_reg.get_pack(needle)
            if found_pack is not None:
                p_dir = found_pack.path if (found_pack.path is not None and found_pack.path.is_dir()) else None
                snap = extract_pack_genotype(p_dir, pack_info=found_pack)
                plugin_meta = {
                    "install_mode": found_pack.source,
                    "status": all_reg.pack_states.get(needle, "suspended"),
                    "source_uri": str(found_pack.path) if found_pack.path else None,
                }

        if snap is None:
            with contextlib.suppress(Exception):
                from tqr.plugins.manager import list_plugins

                listing = list_plugins(config, registry=effective_registry)
                for rec in listing.get("plugins", []):
                    if rec.get("name") == needle:
                        plugin_meta = dict(rec)
                        p_str = rec.get("path") or rec.get("source_uri")
                        if p_str and Path(str(p_str)).is_dir() and (Path(str(p_str)) / "pack.toml").is_file():
                            snap = extract_pack_genotype(Path(str(p_str)))
                        else:
                            snap = GenotypeSnapshot(
                                component_id=needle,
                                version=str(rec.get("version") or "0.0.0"),
                                tier=str(rec.get("tier") or "public"),
                                private_quarantined=bool(rec.get("private_quarantined", False)),
                                pack_protocol=str(rec.get("protocol") or "harness-pack/v1"),
                            )
                        break

        if snap is None:
            cand_path = Path(needle).expanduser()
            if cand_path.is_dir() and (cand_path / "pack.toml").is_file():
                snap = extract_pack_genotype(cand_path)
                plugin_meta = {"install_mode": "local_dir", "status": "uninstalled", "source_uri": str(cand_path)}

    if snap is None:
        return {
            "target": needle,
            "found": False,
            "mechanism": {},
            "ontogeny": {},
            "adaptive_value": {},
            "phylogeny": {},
        }

    # Supplement plugin_meta from list_plugins if active pack had minimal metadata.
    if snap.component_id != "core" and "source_uri" not in plugin_meta:
        with contextlib.suppress(Exception):
            from tqr.plugins.manager import list_plugins

            for rec in list_plugins(config, registry=effective_registry).get("plugins", []):
                if rec.get("name") == snap.component_id:
                    plugin_meta.update(rec)
                    break

    caste = infer_symbiont_caste(snap)
    symbiosis = _classify_symbiosis(snap, epistasis)
    mut_self = classify_mutation(snap, snap)

    history: list[dict[str, Any]] = []
    ep_events: list[dict[str, Any]] = []
    with contextlib.suppress(OSError, sqlite3.Error):
        evo_db = config.state_dir / "observability" / "evolution.sqlite3"
        if evo_db.is_file():
            store = EvolutionStore(config.state_dir, eager_init=False)
            history = store.list_lineage(component_id=snap.component_id, limit=20)
            ep_events = store.list_epistasis_events(candidate_id=snap.component_id, limit=20)

    resilience_roles = {
        "kernel_queen": "Host microkernel governance, atomic rollback, and worker-policing enforcement.",
        "immune_guardian": "Static and runtime threat/invariant screening protecting holobiont integrity.",
        "private_symbiont": "Quarantined local-only capability isolated from public publication surfaces.",
        "infrastructure_worker": "Shared runtime plumbing, observability, and studio enhancement.",
        "external_sidecar": "Bounded external sidecar extension communicating across protocol boundaries.",
        "forager_specialist": "Domain specialist contributing focused tools, workflows, and knowledge wings.",
    }

    return {
        "target": snap.component_id,
        "found": True,
        "mechanism": {
            "component_id": snap.component_id,
            "version": snap.version,
            "tier": snap.tier,
            "pack_protocol": snap.pack_protocol,
            "core_api_range": snap.core_api_range,
            "max_hook_chars": snap.max_hook_chars,
            "hookimpls": list(snap.hookimpls),
            "cli_commands": list(snap.cli_commands),
            "mcp_tools": list(snap.mcp_tools),
            "mcp_resources": list(snap.mcp_resources),
            "fastapi_routes": list(snap.fastapi_routes),
            "workbench_views": [[vid, order] for vid, order in snap.workbench_views],
            "monitored_services": list(snap.monitored_services),
            "public_functions_count": len(snap.public_functions),
            "canalization_markers": list(snap.canalization_markers),
        },
        "ontogeny": {
            "install_mode": str(plugin_meta.get("install_mode") or "workspace"),
            "status": str(plugin_meta.get("status") or "active"),
            "generation": get_current_generation(config.state_dir),
            "dependencies": list(snap.dependencies),
            "source_uri": plugin_meta.get("source_uri"),
            "private_quarantined": snap.private_quarantined,
            "canalization_score": mut_self["canalization_score"],
        },
        "adaptive_value": {
            "caste": caste,
            "symbiosis": symbiosis,
            "pleiotropy_index": mut_self["pleiotropy_index"],
            "expressed_surfaces": mut_self["expressed_surfaces"],
            "gate0_rules_count": snap.gate0_rules_count,
            "evolution_policies_count": snap.evolution_policies_count,
            "resilience_role": resilience_roles.get(caste, resilience_roles["forager_specialist"]),
        },
        "phylogeny": {
            "current_genotype_sha256": snap.genotype_sha256,
            "lineage_count": len(history),
            "history": history,
            "epistasis_events": ep_events,
        },
    }


def _resolve_candidate_snapshot(
    source_or_slug: str | Path,
    config: TqrConfig,
    registry: PackRegistry,
) -> tuple[GenotypeSnapshot | None, str]:
    """Resolve a path, archive, installed pack slug, or catalog slug into a candidate snapshot."""
    raw = str(source_or_slug or "").strip()
    if not raw:
        return None, "Empty candidate source or slug."

    cand_path = Path(raw).expanduser()
    if cand_path.is_file() and cand_path.name == "pack.toml":
        cand_path = cand_path.parent
    if cand_path.is_dir():
        if (cand_path / "pack.toml").is_file() or any(cand_path.glob("*.py")) or (cand_path / "src").is_dir():
            return extract_pack_genotype(cand_path), ""
        return None, f"Directory does not contain pack.toml or Python sources: {cand_path}"

    if cand_path.is_file() and raw.lower().endswith(_ARCHIVE_SUFFIXES):
        try:
            from tqr.plugins.manager import (
                _locate_extracted_pack_dir,
                _safe_extract_tar,
                _safe_extract_zip,
            )

            with tempfile.TemporaryDirectory(prefix="tqr-evo-sim-") as tmp_dir_str:
                tmp_path = Path(tmp_dir_str)
                if raw.lower().endswith((".tar.gz", ".tgz")):
                    _safe_extract_tar(cand_path, tmp_path)
                else:
                    _safe_extract_zip(cand_path, tmp_path)
                extracted = _locate_extracted_pack_dir(tmp_path)
                return extract_pack_genotype(extracted), ""
        except Exception as exc:
            return None, f"Failed to inspect archive {raw!r}: {exc}"

    pack = registry.get_pack(raw)
    if pack is not None:
        inst = registry.pm.get_plugin(pack.name)
        p_dir = pack.path if (pack.path is not None and pack.path.is_dir()) else None
        return extract_pack_genotype(p_dir, pack_info=pack, instance=inst), ""

    with contextlib.suppress(Exception):
        from tqr.plugins.manager import discover_catalog, list_plugins

        for rec in list_plugins(config, registry=registry).get("plugins", []):
            if rec.get("name") == raw:
                p_str = rec.get("path") or rec.get("source_uri")
                if p_str and Path(str(p_str)).is_dir():
                    return extract_pack_genotype(Path(str(p_str))), ""
        for entry in discover_catalog(config).get("plugins", []):
            if entry.get("name") == raw or entry.get("relative_path") == raw:
                lp = entry.get("local_path")
                if lp and Path(str(lp)).is_dir():
                    return extract_pack_genotype(Path(str(lp))), ""

    return None, f"Candidate source or pack slug not found: {raw!r}"


def simulate_candidate_evolution(
    source_or_slug: str | Path,
    config: TqrConfig,
    *,
    registry: PackRegistry | None = None,
    max_shock_index: float = 0.25,
    allow_saltation: bool = False,
    ancestral: GenotypeSnapshot | None = None,
) -> dict[str, Any]:
    """Non-destructively simulate mutation shock, epistasis, policies, and homeostasis projection."""
    effective_registry = registry if registry is not None else PackRegistry.discover(config)
    candidate, err = _resolve_candidate_snapshot(source_or_slug, config, effective_registry)
    if candidate is None:
        return {
            "allowed": False,
            "blocked_reason": err or "Candidate could not be resolved.",
            "error_code": "EVOLUTION_CANDIDATE_NOT_FOUND",
            "candidate_id": str(source_or_slug),
            "mutation": {},
            "epistasis": {
                "passed": False,
                "synthetic_lethal_count": 0,
                "conflict_count": 0,
                "policing_violation_count": 0,
                "epistatic_conflicts": [],
                "policing_violations": [],
                "symbiont_count": 0,
                "matrix_pairs_checked": 0,
            },
            "policies": [],
            "homeostasis_projection": {},
            "canalization_recipes": [],
        }

    core_snap, active_snaps = _collect_ecosystem_snapshots(config, effective_registry)

    # Locate ancestral genotype if not explicitly supplied.
    resolved_ancestral = ancestral
    if resolved_ancestral is None:
        for existing in active_snaps:
            if existing.component_id == candidate.component_id:
                resolved_ancestral = existing
                break

    # Build combined active ecosystem with candidate replacing any same-id ancestor.
    combined: list[GenotypeSnapshot] = [
        snap for snap in active_snaps if snap.component_id != candidate.component_id
    ]
    combined.append(candidate)

    dependents_count = sum(
        1
        for snap in combined
        if snap.component_id != candidate.component_id and candidate.component_id in snap.dependencies
    )

    mutation = classify_mutation(
        resolved_ancestral,
        candidate,
        max_shock_index=max_shock_index,
        dependents_count=dependents_count,
    )

    epistasis = analyze_epistasis(
        combined,
        reserved_cli=core_snap.cli_commands,
        reserved_mcp_tools=core_snap.mcp_tools,
        reserved_uris=core_snap.mcp_resources,
        core_version=CORE_VERSION,
        accepted_protocols=effective_registry.accepted_protocols,
    )

    core_hijack_count = sum(
        1
        for viol in epistasis["policing_violations"]
        if viol.get("component") == candidate.component_id
        and viol.get("kind") in _CORE_HIJACK_KINDS
    )

    # Compute projected homeostasis with candidate mounted.
    total_ep_issues = int(epistasis["conflict_count"]) + int(epistasis["policing_violation_count"])
    max_hook = max((s.max_hook_chars for s in combined), default=MAX_HOOK_CHARS_CEILING)
    hook_util = (
        (max_hook / float(MAX_HOOK_CHARS_CEILING))
        if max_hook > MAX_HOOK_CHARS_CEILING
        else 0.0
    )
    all_tools = [t for s in combined for t in s.mcp_tools]
    tool_comp = (
        sum(1 for t in all_tools if len(t) <= MAX_MCP_TOOL_NAME_CHARS) / float(len(all_tools))
        if all_tools
        else 1.0
    )
    proj_setpoints, proj_load, proj_h, proj_taguchi = _compute_taguchi_setpoints(
        service_health_ratio=1.0,
        audit_chain_integrity=1.0,
        epistatic_conflicts=total_ep_issues,
        hook_budget_utilization=hook_util,
        tool_name_compliance=tool_comp,
        generation_merkle_ok=1.0,
    )
    proj_ashby, proj_may = _compute_cybernetic_dynamics(
        combined,
        epistasis,
        broken_services=0,
        load_errors_count=0,
        policies_count=0,
    )
    proj_lethal = int(epistasis["synthetic_lethal_count"])
    if proj_h >= 0.85 and proj_lethal == 0:
        proj_status = "HOMEOSTATIC"
    elif proj_h >= 0.60:
        proj_status = "ALLOSTATIC_STRESS"
    else:
        proj_status = "DISEQUILIBRIUM"

    policy_context = {
        "candidate_id": candidate.component_id,
        "mutation_class": mutation["mutation_class"],
        "mutation_radius": mutation["shock_index"],
        "shock_radius": mutation["shock_index"],
        "pleiotropy_dims": max(1, mutation["pleiotropy_index"]),
        "pleiotropy_index": max(1, mutation["pleiotropy_index"]),
        "distance_to_optimum": 1.0,
        "num_species": proj_may["symbiont_count"],
        "symbiont_count": proj_may["symbiont_count"],
        "connectance": proj_may["coupling_density"],
        "coupling_density": proj_may["coupling_density"],
        "interaction_sd": proj_may["interaction_strength"],
        "interaction_strength": proj_may["interaction_strength"],
        "self_damping": proj_may["self_damping"],
        "damping_margin": proj_may["damping_margin"],
        "regulator_states": proj_ashby["regulator_variety"],
        "regulator_variety": proj_ashby["regulator_variety"],
        "disturbance_states": proj_ashby["disturbance_variety"],
        "disturbance_variety": proj_ashby["disturbance_variety"],
        "homeostasis_index": proj_h,
        "allostatic_load": proj_load,
        "epistatic_conflicts": total_ep_issues,
        "synthetic_lethal_count": proj_lethal,
        "status": proj_status,
    }
    policies_evaluated = _invoke_evolution_policies(effective_registry, policy_context)

    recipes = list(mutation.get("canalization_recipes", []))
    for item in epistasis["policing_violations"]:
        if item.get("recipe"):
            recipes.append(str(item["recipe"]))
    for item in epistasis["epistatic_conflicts"]:
        if item.get("recipe"):
            recipes.append(str(item["recipe"]))
    dedup_recipes = list(dict.fromkeys(recipes))

    is_saltation = mutation["mutation_class"] == "DELETERIOUS_SALTATION"
    cid = candidate.component_id
    candidate_synthetic_lethal = sum(
        1
        for viol in epistasis["policing_violations"]
        if viol.get("severity") == "synthetic_lethal" and viol.get("component") == cid
    ) + sum(
        1
        for conf in epistasis["epistatic_conflicts"]
        if conf.get("severity") == "synthetic_lethal"
        and cid in {conf.get("component_a"), conf.get("component_b")}
    )

    if candidate_synthetic_lethal > 0:
        allowed = False
        error_code = "EVOLUTION_EPISTASIS_BLOCKED"
        blocked_reason = (
            f"Blocked {candidate.component_id!r}: {candidate_synthetic_lethal} synthetic-lethal epistasis "
            "or worker-policing violation(s) detected."
        )
    elif is_saltation and not allow_saltation:
        allowed = False
        error_code = "EVOLUTION_SALTATION_BLOCKED"
        blocked_reason = (
            f"Blocked {candidate.component_id!r}: DELETERIOUS_SALTATION "
            f"(shock_index={mutation['shock_index']}, breaking={mutation['breaking_count']})."
        )
    else:
        allowed = True
        error_code = ""
        blocked_reason = ""

    homeostasis_projection = {
        "status": proj_status,
        "homeostasis_index": proj_h,
        "allostatic_load": proj_load,
        "taguchi_robustness_score": proj_taguchi,
        "ashby_ratio": proj_ashby["ashby_ratio"],
        "damping_margin": proj_may["damping_margin"],
        "setpoints": proj_setpoints,
    }

    return {
        "allowed": allowed,
        "blocked_reason": blocked_reason,
        "error_code": error_code,
        "candidate_id": candidate.component_id,
        "candidate_version": candidate.version,
        "candidate_caste": infer_symbiont_caste(candidate),
        "candidate_genotype": candidate.to_dict(),
        "ancestral_genotype": resolved_ancestral.to_dict() if resolved_ancestral is not None else None,
        "core_hijack_count": core_hijack_count,
        "candidate_synthetic_lethal_count": candidate_synthetic_lethal,
        "mutation": mutation,
        "epistasis": epistasis,
        "policies": policies_evaluated,
        "homeostasis_projection": homeostasis_projection,
        "canalization_recipes": dedup_recipes,
    }


def _paint(text: str, code: str, *, color: bool) -> str:
    if not color or not code:
        return text
    return f"{code}{text}{_ANSI_RESET}"


def format_homeostasis_ansi(report: Mapping[str, Any], *, color: bool = True) -> str:
    """Format a homeostasis report cleanly for terminal or ANSI/plain-text export."""
    st = str(report.get("status") or "UNKNOWN").upper()
    st_code = _ANSI_GREEN if st == "HOMEOSTATIC" else (_ANSI_AMBER if st == "ALLOSTATIC_STRESS" else _ANSI_RED)
    h_idx = float(report.get("homeostasis_index", 0.0))
    a_load = float(report.get("allostatic_load", 0.0))
    taguchi = float(report.get("taguchi_robustness_score", 0.0))
    ashby_r = float(report.get("ashby_ratio", 0.0))
    may_m = float(report.get("damping_margin", 0.0))
    quorum = bool(report.get("quorum_met", False))
    ep = report.get("epistasis", {})
    lethal = int(ep.get("synthetic_lethal_count", 0)) if isinstance(ep, Mapping) else 0
    conflicts = int(ep.get("conflict_count", 0)) if isinstance(ep, Mapping) else 0

    lines: list[str] = [
        f"Evolution Homeostasis: {_paint(f'[{st}]', st_code, color=color)} "
        f"H={h_idx:.4f}  allostatic_load={a_load:.4f}  taguchi={taguchi:.2f}/100",
        f"  Ashby ratio={ashby_r:.4f}  May damping_margin={may_m:.4f}  "
        f"quorum={'MET' if quorum else 'UNMET'}  epistasis(lethal={lethal}, conflicts={conflicts})",
    ]
    symbionts = report.get("symbionts", [])
    if isinstance(symbionts, list) and symbionts:
        lines.append(_paint("  SYMBIONTS:", _ANSI_BOLD, color=color))
        for sym in symbionts:
            if not isinstance(sym, Mapping):
                continue
            cid = str(sym.get("component_id", ""))
            ver = str(sym.get("version", ""))
            caste = str(sym.get("caste", ""))
            eco = str(sym.get("symbiosis", ""))
            eco_code = _ANSI_GREEN if eco == "MUTUALISTIC" else (_ANSI_RED if eco == "PARASITIC_OR_PATHOGENIC" else _ANSI_CYAN)
            lines.append(
                f"    - {cid:<24} v{ver:<10} caste={caste:<22} "
                f"symbiosis={_paint(eco, eco_code, color=color)}"
            )
    return "\n".join(lines)


def export_evolution_report(
    config: TqrConfig,
    *,
    fmt: str = "json",
    registry: PackRegistry | None = None,
    report: Mapping[str, Any] | None = None,
) -> tuple[str, str, str]:
    """Export evolution homeostasis & symbiont ecology across all 8 formats.

    Returns `(content, content_type, extension)` supporting json, jsonl, csv, tsv,
    txt, ansi (NO_COLOR-aware), md, and html with CSV formula and HTML XSS guards.
    """
    norm_fmt = normalize_export_format(fmt)
    resolved_report: dict[str, Any] = (
        dict(report)
        if report is not None
        else evaluate_homeostasis(config, registry=registry, persist=False)
    )

    rows: list[dict[str, Any]] = []
    for sym in resolved_report.get("symbionts", []):
        if isinstance(sym, Mapping):
            rows.append(
                {
                    "component_id": str(sym.get("component_id", "")),
                    "version": str(sym.get("version", "")),
                    "tier": str(sym.get("tier", "")),
                    "caste": str(sym.get("caste", "")),
                    "symbiosis": str(sym.get("symbiosis", "")),
                    "pack_protocol": str(sym.get("pack_protocol", "")),
                    "hookimpls_count": int(sym.get("hookimpls_count", 0)),
                    "mcp_tools_count": int(sym.get("mcp_tools_count", 0)),
                    "homeostasis_status": str(resolved_report.get("status", "")),
                    "homeostasis_index": float(resolved_report.get("homeostasis_index", 0.0)),
                    "genotype_sha256": str(sym.get("genotype_sha256", "")),
                }
            )

    metadata = {
        "slug": config.identity.slug,
        "status": resolved_report["status"],
        "homeostasis_index": resolved_report["homeostasis_index"],
        "allostatic_load": resolved_report["allostatic_load"],
        "taguchi_robustness_score": resolved_report["taguchi_robustness_score"],
        "ashby_ratio": resolved_report["ashby_ratio"],
        "damping_margin": resolved_report["damping_margin"],
        "quorum_met": resolved_report["quorum_met"],
        "epistasis_passed": resolved_report["epistasis"]["passed"],
    }

    if norm_fmt in {"txt", "ansi"}:
        use_color = (norm_fmt == "ansi") and (not bool(os.environ.get("NO_COLOR")))
        text_body = format_homeostasis_ansi(resolved_report, color=use_color) + "\n"
        ext = "ansi" if norm_fmt == "ansi" else "txt"
        return text_body, "text/plain; charset=utf-8", ext

    exported = export_records(
        rows,
        fmt=norm_fmt,
        kind="evolution",
        metadata=metadata,
    )
    ext_map = {
        "json": "json",
        "jsonl": "jsonl",
        "csv": "csv",
        "tsv": "tsv",
        "md": "md",
        "html": "html",
    }
    return str(exported["content"]), str(exported["mime_type"]), ext_map[norm_fmt]
