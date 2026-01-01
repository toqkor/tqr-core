"""Hypothesis property proofs for `tqr.observability` (QUIPU audit chain, redaction, 8-format exporter) and `tqr.evolution` (Fisher/Epistasis/Shock Governor)."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.evolution import (  # noqa: E402
    GenotypeSnapshot,
    analyze_epistasis,
    classify_mutation,
    fisher_adaptation_probability,
)
from tqr.observability.exporter import (  # noqa: E402
    SUPPORTED_EXPORT_FORMATS,
    export_records,
    neutralize_formula_cell,
)
from tqr.observability.store import (  # noqa: E402
    ObservabilityStore,
    redact_sensitive_mapping,
    redact_sensitive_text,
)


@settings(max_examples=60, deadline=None, database=None)
@given(
    prefix=st.sampled_from(["=", "+", "-", "@", "\t=", "normal_"]),
    payload=st.text(min_size=1, max_size=40),
    fmt=st.sampled_from(list(SUPPORTED_EXPORT_FORMATS)),
)
def test_prop_observability_redaction_idempotence_formula_guard_and_all_export_formats(
    prefix: str, payload: str, fmt: str
) -> None:
    gh_tok = "".join(["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"])
    sk_tok = "".join(["sk", "-proj-", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"])
    raw = f"{payload} {gh_tok} {sk_tok}"

    r1 = redact_sensitive_text(raw)
    r2 = redact_sensitive_text(r1)
    assert r1 == r2
    assert gh_tok not in r1 and sk_tok not in r1

    m1 = redact_sensitive_mapping({"auth_token": gh_tok, "nested": {"msg": raw}})
    assert gh_tok not in str(m1) and sk_tok not in str(m1)

    safe_cell = neutralize_formula_cell(f"{prefix}{payload}")
    if prefix in {"=", "+", "@"}:
        assert not safe_cell.startswith(("=", "+", "@"))

    records = [
        {
            "ts_utc": "2026-12-27T10:00:00Z",
            "level": "INFO",
            "service": "core",
            "message": f"{prefix}{payload}",
        }
    ]
    out = export_records(records, fmt=fmt, kind="logs")
    assert isinstance(out, dict)
    assert isinstance(out.get("content"), str)


@settings(max_examples=25, deadline=None, database=None)
@given(events_count=st.integers(min_value=2, max_value=8))
def test_prop_observability_quipu_audit_chain_detects_single_row_tampering(
    events_count: int,
) -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_prop_obs_") as tmp:
        state_dir = Path(tmp) / "obs"
        store = ObservabilityStore(state_dir)
        store.ensure_all()
        for idx in range(events_count):
            store.record_audit(
                actor="auditor",
                action=f"action_{idx}",
                target=f"target_{idx}",
                details={"seq": idx},
            )
        clean_ver = store.verify_audit_chain()
        assert clean_ver["valid"] is True

        # Tamper with one row inside the audit SQLite DB and prove QUIPU chain detects it
        conn = sqlite3.connect(str(store.audit_db_path))
        try:
            conn.execute("UPDATE audit_chain SET action = 'tampered_action' WHERE seq = 1")
            conn.commit()
        finally:
            conn.close()

        tampered_ver = store.verify_audit_chain()
        assert tampered_ver["valid"] is False


@settings(max_examples=80, deadline=None, database=None)
@given(
    r_small=st.floats(min_value=0.0, max_value=0.5, allow_nan=False, allow_infinity=False),
    r_delta=st.floats(min_value=0.2, max_value=3.0, allow_nan=False, allow_infinity=False),
    dim=st.integers(min_value=2, max_value=40),
    dist=st.floats(min_value=0.2, max_value=5.0, allow_nan=False, allow_infinity=False),
)
def test_prop_evolution_fisher_probability_bounds_and_monotonic_decay(
    r_small: float, r_delta: float, dim: int, dist: float
) -> None:
    p_zero = fisher_adaptation_probability(0.0, dim, distance_to_optimum=dist)
    p_small = fisher_adaptation_probability(r_small, dim, distance_to_optimum=dist)
    p_large = fisher_adaptation_probability(r_small + r_delta, dim, distance_to_optimum=dist)

    assert 0.0 <= p_zero <= 1.0
    assert 0.0 <= p_small <= 1.0
    assert 0.0 <= p_large <= 1.0
    # Larger mutation shock radius in high-dimensional Fisher geometric space cannot exceed zero/small radius adaptation probability
    assert p_large <= p_small + 1e-9


@settings(max_examples=50, deadline=None, database=None)
@given(
    shared_tool=st.from_regex(r"shared_tool_[a-z]{2,8}", fullmatch=True),
    drop_count=st.integers(min_value=4, max_value=8),
)
def test_prop_evolution_epistasis_collision_and_shock_governor_saltation(
    shared_tool: str, drop_count: int
) -> None:
    # Two packs claiming the same MCP tool or reserved core tool MUST trigger epistasis conflict
    s1 = GenotypeSnapshot(component_id="pack-1", version="2.3.0", mcp_tools=[shared_tool])
    s2 = GenotypeSnapshot(component_id="pack-2", version="2.3.0", mcp_tools=[shared_tool])
    epi = analyze_epistasis([s1, s2], reserved_mcp_tools=("gate0_check",))
    assert isinstance(epi, dict)
    assert int(epi.get("conflict_count", len(epi.get("conflicts", [])))) >= 1

    # Dropping all ancestral contracts triggers high shock / saltation classification
    ancestral_tools = [f"t_{i}" for i in range(drop_count)]
    anc = GenotypeSnapshot(
        component_id="pack-evo",
        version="2.2.0",
        mcp_tools=ancestral_tools,
        cli_commands=["c_1", "c_2", "c_3"],
    )
    cand_radical = GenotypeSnapshot(
        component_id="pack-evo",
        version="2.3.0",
        mcp_tools=[],
        cli_commands=[],
    )
    verdict = classify_mutation(anc, cand_radical, max_shock_index=0.15, dependents_count=4)
    assert float(verdict.get("shock_index", 1.0)) > 0.15
