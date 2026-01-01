#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: Dual-Kernel Differential Oracle (`rust_bridge` vs `fallback_py`)."""

from __future__ import annotations

import math
import sys
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.kernel.fallback_py import FallbackPythonKernel  # noqa: E402
from tqr.kernel.rust_bridge import get_kernel, is_rust_available  # noqa: E402

_PY_KERNEL = FallbackPythonKernel()
_ACTIVE_KERNEL = get_kernel()

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b"\x00\x01\x02alpha beta\nline2",
    b"def sample_fn(x):\n    return x\npub fn rust_fn() {}\n",
    b"contact maintainer@example.org ip=10.22.33.44",
    b"node_a|node_b|node_c|\xc2\xb210.20.30.40",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    raw = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 256))
    text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 200))

    # 1. sha256_hex & merkle_root exact parity
    sha_py = _PY_KERNEL.sha256_hex(raw)
    assert len(sha_py) == 64
    leaves = [fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 24)) for _ in range(fdp.ConsumeIntInRange(0, 8))]
    merkle_py = _PY_KERNEL.merkle_root(leaves)
    assert len(merkle_py) == 64

    # 2. scan_bytes & fast_search_bytes exact parity
    pats = [fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 8)) for _ in range(fdp.ConsumeIntInRange(0, 4))]
    hits_py = _PY_KERNEL.scan_bytes(raw, pats)
    needle = pats[0] if pats else b"a"
    ci = fdp.ConsumeBool()
    max_hits = fdp.ConsumeIntInRange(0, 16)
    fsearch_py = _PY_KERNEL.fast_search_bytes(raw, needle, case_insensitive=ci, max_hits=max_hits)
    assert len(fsearch_py) <= max_hits

    # 3. kahn_toposort parity (including cycle rejection)
    node_count = fdp.ConsumeIntInRange(1, 7)
    nodes = [f"n{i}" for i in range(node_count)]
    edge_count = fdp.ConsumeIntInRange(0, 8)
    edges = [
        (nodes[fdp.ConsumeIntInRange(0, node_count - 1)], nodes[fdp.ConsumeIntInRange(0, node_count - 1)])
        for _ in range(edge_count)
    ]
    py_topo: list[str] | None = None
    py_topo_err = False
    try:
        py_topo = _PY_KERNEL.kahn_toposort(nodes, edges)
    except ValueError:
        py_topo_err = True

    # 4. rrf_score, pulse_rollup, palace_subset, palace_fsrs, palace_ppr, redact_pii, symbol_extract
    k_val = fdp.ConsumeIntInRange(1, 60)
    rankings = [
        [nodes[fdp.ConsumeIntInRange(0, node_count - 1)] for _ in range(fdp.ConsumeIntInRange(0, 5))]
        for _ in range(fdp.ConsumeIntInRange(0, 4))
    ]
    rrf_py = _PY_KERNEL.rrf_score(rankings, k=k_val)

    sample_n = fdp.ConsumeIntInRange(0, 16)
    lats = [fdp.ConsumeFloatInRange(0.1, 1000.0) for _ in range(sample_n)]
    errs = [fdp.ConsumeIntInRange(0, 1) for _ in range(sample_n)]
    win = fdp.ConsumeFloatInRange(0.5, 60.0)
    pulse_py = _PY_KERNEL.pulse_rollup(lats, errs, window_secs=win)

    items = [
        (f"it{i}", fdp.ConsumeFloatInRange(-2.0, 50.0), fdp.ConsumeIntInRange(0, 25))
        for i in range(fdp.ConsumeIntInRange(0, 10))
    ]
    max_items = fdp.ConsumeIntInRange(0, 6)
    use_none_cost = fdp.ConsumeBool()
    max_cost: int | None = None if use_none_cost else fdp.ConsumeIntInRange(0, 40)
    sub_py = _PY_KERNEL.palace_subset(items, max_items=max_items, max_cost=max_cost)
    assert len(sub_py) <= max_items

    rating = fdp.ConsumeIntInRange(-2, 300)
    stab = fdp.ConsumeFloatInRange(0.5, 30.0)
    diff = fdp.ConsumeFloatInRange(1.0, 10.0)
    elapsed = fdp.ConsumeFloatInRange(0.0, 20.0)
    ret = fdp.ConsumeFloatInRange(0.75, 0.97)
    py_fsrs: tuple[float, float, float, int] | None = None
    py_fsrs_err = False
    try:
        py_fsrs = _PY_KERNEL.palace_fsrs(
            stab, diff, rating, elapsed_days=elapsed, desired_retention=ret
        )
    except ValueError:
        py_fsrs_err = True

    w_edges = [(u, v, fdp.ConsumeFloatInRange(0.1, 4.0), fdp.ConsumeBool()) for u, v in edges]
    ppr_py = _PY_KERNEL.palace_ppr(nodes, w_edges, [nodes[0]], damping=0.85, max_iter=30, tol=1e-6)
    red_py = _PY_KERNEL.redact_pii(text)
    sym_py = _PY_KERNEL.symbol_extract(raw)

    # Differential assertions when Rust stdio worker or mock module is active
    if is_rust_available() and type(_ACTIVE_KERNEL).__name__ != "FallbackPythonKernel":
        assert _ACTIVE_KERNEL.sha256_hex(raw) == sha_py
        assert _ACTIVE_KERNEL.merkle_root(leaves) == merkle_py
        assert sorted(_ACTIVE_KERNEL.scan_bytes(raw, pats)) == sorted(hits_py)
        assert (
            _ACTIVE_KERNEL.fast_search_bytes(raw, needle, case_insensitive=ci, max_hits=max_hits)
            == fsearch_py
        )
        if py_topo_err:
            raised = False
            try:
                _ACTIVE_KERNEL.kahn_toposort(nodes, edges)
            except ValueError:
                raised = True
            assert raised is True
        else:
            assert _ACTIVE_KERNEL.kahn_toposort(nodes, edges) == py_topo

        rrf_rs = _ACTIVE_KERNEL.rrf_score(rankings, k=k_val)
        assert [k for k, _ in rrf_rs] == [k for k, _ in rrf_py]
        for (_, s_rs), (_, s_py) in zip(rrf_rs, rrf_py, strict=True):
            assert math.isclose(s_rs, s_py, rel_tol=1e-9, abs_tol=1e-12)

        pulse_rs = _ACTIVE_KERNEL.pulse_rollup(lats, errs, window_secs=win)
        assert pulse_rs[0] == pulse_py[0] and pulse_rs[5] == pulse_py[5]
        for a_val, b_val in zip(pulse_rs[1:5], pulse_py[1:5], strict=True):
            assert math.isclose(a_val, b_val, rel_tol=1e-9, abs_tol=1e-9)

        assert _ACTIVE_KERNEL.palace_subset(items, max_items=max_items, max_cost=max_cost) == sub_py

        if py_fsrs_err:
            fsrs_raised = False
            try:
                _ACTIVE_KERNEL.palace_fsrs(
                    stab, diff, rating, elapsed_days=elapsed, desired_retention=ret
                )
            except ValueError:
                fsrs_raised = True
            assert fsrs_raised is True
        elif py_fsrs is not None:
            rs_fsrs = _ACTIVE_KERNEL.palace_fsrs(
                stab, diff, rating, elapsed_days=elapsed, desired_retention=ret
            )
            assert rs_fsrs[3] == py_fsrs[3]
            for a_f, b_f in zip(rs_fsrs[:3], py_fsrs[:3], strict=True):
                assert math.isclose(a_f, b_f, rel_tol=1e-9, abs_tol=1e-9)

        ppr_rs = _ACTIVE_KERNEL.palace_ppr(
            nodes, w_edges, [nodes[0]], damping=0.85, max_iter=30, tol=1e-6
        )
        assert len(ppr_rs) == len(ppr_py)
        assert _ACTIVE_KERNEL.redact_pii(text) == red_py
        assert _ACTIVE_KERNEL.symbol_extract(raw) == sym_py


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_dual_kernel", TestOneInput, DEFAULT_SEEDS))
