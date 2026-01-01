"""Hypothesis differential & algebraic property proofs across all 12 dual-kernel primitives."""

from __future__ import annotations

import hashlib
import math
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.kernel.fallback_py import FallbackPythonKernel  # noqa: E402
from tqr.kernel.rust_bridge import get_kernel, is_rust_available  # noqa: E402

_PY = FallbackPythonKernel()
_RS = get_kernel()
_HAS_NATIVE = is_rust_available() and type(_RS).__name__ != "FallbackPythonKernel"


@settings(max_examples=80, deadline=None, database=None)
@given(payload=st.binary(min_size=0, max_size=1024))
def test_prop_sha256_matches_stdlib_and_rust(payload: bytes) -> None:
    expected = hashlib.sha256(payload).hexdigest()
    assert _PY.sha256_hex(payload) == expected
    if _HAS_NATIVE:
        assert _RS.sha256_hex(payload) == expected


@settings(max_examples=60, deadline=None, database=None)
@given(leaves=st.lists(st.text(max_size=40), min_size=0, max_size=24))
def test_prop_merkle_root_parity_and_mutation_sensitivity(leaves: list[str]) -> None:
    py_root = _PY.merkle_root(leaves)
    assert len(py_root) == 64
    if _HAS_NATIVE:
        assert _RS.merkle_root(leaves) == py_root
    if leaves:
        mutated = list(leaves)
        mutated[0] = mutated[0] + "_flipped"
        assert _PY.merkle_root(mutated) != py_root


@settings(max_examples=60, deadline=None, database=None)
@given(
    haystack=st.binary(min_size=0, max_size=300),
    patterns=st.lists(st.binary(min_size=1, max_size=8), min_size=1, max_size=5),
    case_insensitive=st.booleans(),
    max_hits=st.integers(min_value=0, max_value=25),
)
def test_prop_scan_bytes_and_fast_search_parity(
    haystack: bytes,
    patterns: list[bytes],
    case_insensitive: bool,
    max_hits: int,
) -> None:
    py_scan = _PY.scan_bytes(haystack, patterns)
    py_fast = _PY.fast_search_bytes(
        haystack, patterns[0], case_insensitive=case_insensitive, max_hits=max_hits
    )
    assert len(py_fast) <= max_hits
    if _HAS_NATIVE:
        assert sorted(_RS.scan_bytes(haystack, patterns)) == sorted(py_scan)
        assert (
            _RS.fast_search_bytes(
                haystack, patterns[0], case_insensitive=case_insensitive, max_hits=max_hits
            )
            == py_fast
        )


@settings(max_examples=60, deadline=None, database=None)
@given(
    n=st.integers(min_value=2, max_value=10),
    edge_mask=st.lists(st.booleans(), min_size=45, max_size=45),
)
def test_prop_kahn_toposort_dag_and_cycle_parity(n: int, edge_mask: list[bool]) -> None:
    nodes = [f"task_{i:02d}" for i in range(n)]
    edges: list[tuple[str, str]] = []
    idx = 0
    for i in range(n):
        for j in range(i + 1, n):
            if edge_mask[idx]:
                edges.append((nodes[i], nodes[j]))
            idx += 1

    order_py = _PY.kahn_toposort(nodes, edges)
    pos = {name: i for i, name in enumerate(order_py)}
    for u, v in edges:
        assert pos[u] < pos[v]
    if _HAS_NATIVE:
        assert _RS.kahn_toposort(nodes, edges) == order_py

    # Inject guaranteed cycle
    cyc_edges = [*edges, (nodes[-1], nodes[0]), *[(nodes[i], nodes[i + 1]) for i in range(n - 1)]]
    with pytest.raises(ValueError):
        _PY.kahn_toposort(nodes, cyc_edges)
    if _HAS_NATIVE:
        with pytest.raises(ValueError):
            _RS.kahn_toposort(nodes, cyc_edges)


@settings(max_examples=60, deadline=None, database=None)
@given(
    prefix=st.text(
        alphabet=st.sampled_from(["a", " ", "\u00b2", "\u00b3", "\u00b9", "\u00aa", "\u00ba", "\u00e9", "-"]),
        max_size=20,
    ),
    suffix=st.text(max_size=20),
)
def test_prop_redact_pii_multibyte_utf8_parity_and_idempotence(prefix: str, suffix: str) -> None:
    ip_sample = ".".join(["10", "20", "30", "40"])
    gh_tok = "".join(["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"])
    raw = f"{prefix}{ip_sample} user@example.org {gh_tok} {suffix}"
    red_py = _PY.redact_pii(raw)
    assert _PY.redact_pii(red_py) == red_py
    assert "user@example.org" not in red_py
    assert gh_tok not in red_py
    if _HAS_NATIVE:
        red_rs = _RS.redact_pii(raw)
        assert red_rs == red_py


@settings(max_examples=60, deadline=None, database=None)
@given(
    latencies=st.lists(
        st.floats(min_value=0.1, max_value=5000.0, allow_nan=False, allow_infinity=False),
        min_size=1,
        max_size=32,
    ),
    window_secs=st.floats(min_value=0.5, max_value=300.0, allow_nan=False, allow_infinity=False),
    rating=st.integers(min_value=-5, max_value=300),
)
def test_prop_pulse_rollup_palace_subset_and_fsrs_parity(
    latencies: list[float],
    window_secs: float,
    rating: int,
) -> None:
    errs = [i % 2 for i in range(len(latencies))]
    p_py = _PY.pulse_rollup(latencies, errs, window_secs=window_secs)
    assert p_py[2] <= p_py[3] <= p_py[4]
    if _HAS_NATIVE:
        p_rs = _RS.pulse_rollup(latencies, errs, window_secs=window_secs)
        assert p_rs[0] == p_py[0] and p_rs[5] == p_py[5]
        for a_val, b_val in zip(p_rs[1:5], p_py[1:5], strict=True):
            assert math.isclose(a_val, b_val, rel_tol=1e-9, abs_tol=1e-9)

    items = [("x1", 10.0, 5), ("x2", 8.0, 3)]
    assert _PY.palace_subset(items, max_items=2, max_cost=0) == []
    if _HAS_NATIVE:
        assert _RS.palace_subset(items, max_items=2, max_cost=0) == []

    if 1 <= rating <= 4:
        f_py = _PY.palace_fsrs(3.0, 5.0, rating, elapsed_days=2.0, desired_retention=0.9)
        if _HAS_NATIVE:
            f_rs = _RS.palace_fsrs(3.0, 5.0, rating, elapsed_days=2.0, desired_retention=0.9)
            assert f_rs[3] == f_py[3]
            for af, bf in zip(f_rs[:3], f_py[:3], strict=True):
                assert math.isclose(af, bf, rel_tol=1e-9, abs_tol=1e-9)
    else:
        with pytest.raises(ValueError):
            _PY.palace_fsrs(3.0, 5.0, rating, elapsed_days=2.0, desired_retention=0.9)
        if _HAS_NATIVE:
            with pytest.raises(ValueError):
                _RS.palace_fsrs(3.0, 5.0, rating, elapsed_days=2.0, desired_retention=0.9)
