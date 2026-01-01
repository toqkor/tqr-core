"""Hypothesis property proofs for MCP JSON-RPC 2.0, RO SQLite/FTS5 search, and Compute Routing."""

from __future__ import annotations

import asyncio
import sqlite3
import sys
import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.bridges.compute import DriveDowngradeGuard, QuotaGovernor, route_compute  # noqa: E402
from tqr.config import load_config  # noqa: E402
from tqr.kernel.fast_search import bounded_fast_search  # noqa: E402
from tqr.mcp.server import (  # noqa: E402
    CORE_TOOL_NAMES,
    MINIMAL_PROFILE_CORE_TOOLS,
    TRIAD_PROFILE_CORE_TOOLS,
    create_mcp_server,
)
from tqr.sdk.registry import PackRegistry, create_plugin_manager  # noqa: E402


def test_prop_mcp_profile_tool_hierarchy() -> None:
    assert set(MINIMAL_PROFILE_CORE_TOOLS).issubset(set(CORE_TOOL_NAMES))
    assert set(TRIAD_PROFILE_CORE_TOOLS).issubset(set(CORE_TOOL_NAMES))
    assert len(MINIMAL_PROFILE_CORE_TOOLS) < len(TRIAD_PROFILE_CORE_TOOLS) <= len(CORE_TOOL_NAMES)


@settings(max_examples=50, deadline=None, database=None)
@given(
    method=st.text(min_size=1, max_size=32),
    bad_params=st.one_of(st.none(), st.lists(st.integers(), max_size=3), st.dictionaries(st.text(max_size=8), st.text(max_size=12), max_size=2)),
)
def test_prop_mcp_jsonrpc_notifications_never_emit_replies(
    method: str, bad_params: object
) -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_prop_mcp_") as tmp:
        root = Path(tmp)
        cfg = load_config(config_dir=root / "cfg")
        cfg.state_dir = root / "state"
        cfg.packs_search_paths = []
        reg = PackRegistry(config=cfg, pm=create_plugin_manager(), verify_lock=False)
        server = create_mcp_server(config=cfg, registry=reg, profile="minimal")

        notification = {"jsonrpc": "2.0", "method": method, "params": bad_params}
        resp = asyncio.run(server.handle_jsonrpc(notification))
        assert resp is None


@settings(max_examples=50, deadline=None, database=None)
@given(
    query=st.lists(
        st.sampled_from(['"', "*", "(", ")", ":", "^", "NEAR", "OR", "NOT", "alpha", " ", "?"]),
        min_size=1,
        max_size=10,
    ).map("".join)
)
def test_prop_ro_sqlite_fts5_search_never_leaks_operational_error_or_wal(query: str) -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_prop_fts_") as tmp:
        d = Path(tmp) / "vault dir"
        d.mkdir()
        db_file = d / "sample.sqlite"
        conn = sqlite3.connect(str(db_file))
        try:
            conn.execute("CREATE VIRTUAL TABLE docs USING fts5(content)")
            conn.execute("INSERT INTO docs(content) VALUES (?)", ("alpha beta gamma",))
            conn.commit()
        finally:
            conn.close()

        res = bounded_fast_search(query, d, max_hits=5)
        assert isinstance(res, dict)
        assert not (d / "sample.sqlite-wal").exists()
        assert not (d / "sample.sqlite-shm").exists()


@settings(max_examples=80, deadline=None, database=None)
@given(
    workload=st.sampled_from(["general", "train", "fine_tune", "embed_small", "llm_large"]),
    privacy=st.sampled_from(["public", "private", "secret", "restricted"]),
    vram_req=st.floats(min_value=0.0, max_value=48.0, allow_nan=False, allow_infinity=False),
    local_vram=st.floats(min_value=0.0, max_value=32.0, allow_nan=False, allow_infinity=False),
    cu_rem=st.one_of(st.none(), st.floats(min_value=-2.0, max_value=100.0, allow_nan=False, allow_infinity=False)),
    est_cu=st.floats(min_value=0.0, max_value=40.0, allow_nan=False, allow_infinity=False),
)
def test_prop_compute_privacy_sovereignty_mx350_oom_and_cu_zero_overage(
    workload: str,
    privacy: str,
    vram_req: float,
    local_vram: float,
    cu_rem: float | None,
    est_cu: float,
) -> None:
    status = {
        "gpu": {
            "available": local_vram > 0.0,
            "vram_total_gb": local_vram,
            "ollama_sidecar": {"reachable": True},
        },
        "colab": {"ready": True, "cu_remaining": cu_rem},
    }
    routed = route_compute(
        workload,
        estimated_vram_gb=vram_req,
        cu_remaining=cu_rem,
        privacy_level=privacy,
        status=status,
        skip_network=True,
    )
    if privacy in {"private", "secret", "restricted"}:
        assert routed["selected_target"] != "colab-gpu"
    if local_vram <= 2.0 and (workload in {"train", "fine_tune", "llm_large"} or vram_req > 1.7):
        assert routed["selected_target"] != "local-gpu"

    q_res = QuotaGovernor(reserve_floor=5.0, hard_zero_overage=True).evaluate_quota_governor(
        cu_rem, est_cu
    )
    if cu_rem is None or (cu_rem - est_cu) < 5.0:
        assert q_res["allowed"] is False
    else:
        assert q_res["allowed"] is True

    d_res = DriveDowngradeGuard().check_drive_downgrade_guard(14.9, 15.0, planned_artifact_gb=0.5)
    assert d_res["allowed"] is False
