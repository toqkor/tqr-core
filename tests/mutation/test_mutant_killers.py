"""Targeted surviving-mutant killer unit tests and AST mutation ratchet gate for `tqr-core`."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import threading
import types
from pathlib import Path
from typing import Any

import pytest

MUT_DIR = Path(__file__).resolve().parent
CORE_SRC = MUT_DIR.parents[1] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.bridges.compute import DriveDowngradeGuard, QuotaGovernor, route_compute  # noqa: E402
from tqr.kernel.fallback_py import (  # noqa: E402
    palace_fsrs_py,
    palace_subset_py,
    pulse_rollup_py,
    redact_pii_py,
    sha256_hex_py,
)
from tqr.lifecycle.transactions import (  # noqa: E402
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
    append_wal_entry,
    verify_wal_chain,
)
from tqr.protocols import ofs, qloom, quipu, toon  # noqa: E402


def _load_core_mutation_runner() -> types.ModuleType:
    mod_name = "_tqr_core_mutation_runner"
    cached = sys.modules.get(mod_name)
    if isinstance(cached, types.ModuleType):
        return cached
    spec = importlib.util.spec_from_file_location(mod_name, MUT_DIR / "mutation_runner.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_core_ast_7op_mutation_ratchet() -> None:
    runner: Any = _load_core_mutation_runner()
    report = runner.run_core_ast_mutation_suite(max_mutants_per_module=35)
    assert report["ok"] is True, f"Mutation score fell below 90%: {report}"
    assert float(report["kill_score_pct"]) >= 90.0
    by_op = report["by_operator"]
    # Verify all 7 mutation operator classes are actively exercised
    for op in runner.OPERATOR_CLASSES:
        assert int(by_op[op]["total"]) >= 1, f"Operator class {op} had 0 mutants"


def test_killer_sha256_padding_55_56_64_boundaries_and_utf8_pii() -> None:
    # Exact 55-byte (1 block) vs 56-byte (2 blocks) vs 64-byte SHA-256 boundary killers
    import hashlib

    for length in (0, 1, 55, 56, 57, 63, 64, 65, 128):
        msg = bytes((i * 31) & 0xFF for i in range(length))
        assert sha256_hex_py(msg) == hashlib.sha256(msg).hexdigest()

    # Multi-byte UTF-8 continuation bytes (\xc2\xb2 = superscript 2) immediately before IPv4
    ip_str = ".".join(["10", "20", "30", "40"])
    redacted = redact_pii_py(f"tag\u00b2{ip_str}")
    assert ip_str not in redacted

    # Even-length p50 half-way rounding & zero-budget knapsack killers
    rollup = pulse_rollup_py([10.0, 20.0], [0, 1], window_secs=2.0)
    assert rollup[0] == 2 and rollup[5] == 1
    assert palace_subset_py([("a", 9.0, 1)], max_items=2, max_cost=0) == []
    with pytest.raises(ValueError):
        palace_fsrs_py(2.0, 5.0, 0)
    with pytest.raises(ValueError):
        palace_fsrs_py(2.0, 5.0, 5)


def test_killer_qloom_sibling_prefix_and_relative_dot_normalization() -> None:
    # Sibling prefix 'src/app' vs 'src/apple.py' MUST NOT collide, while './src/app.py' MUST collide
    t1 = qloom.WeaveTask(task_id="a", write_set=frozenset({"src/app"}))
    t2 = qloom.WeaveTask(task_id="b", write_set=frozenset({"src/apple.py"}))
    assert qloom.verify_weave([t1, t2]).valid is True

    t3 = qloom.WeaveTask(task_id="c", write_set=frozenset({"src/app.py"}))
    t4 = qloom.WeaveTask(task_id="d", write_set=frozenset({"./src/sub/../app.py"}))
    assert qloom.verify_weave([t3, t4]).valid is False


def test_killer_toon_empty_col_ofs_escapes_and_quipu_2hop_cycle() -> None:
    assert toon.decode_toon(toon.encode_toon([{"": 7}])) == [{"": 7}]
    parsed = ofs.parse_yaml_subset('key: "literal\\\\nvalue"\n')
    assert parsed == {"key": "literal\\nvalue"}

    cyc_doc = {
        "quipu_version": "2.1",
        "blocks": {
            "alpha": {"$ref": "#/blocks/beta"},
            "beta": {"$ref": "#/blocks/alpha"},
        },
    }
    assert quipu.verify_quipu_v21_document(cyc_doc)["valid"] is False


def test_killer_transaction_parent_symlink_and_concurrent_wal_integrity() -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_mut_tx_") as tmp:
        root = Path(tmp)
        protected = root / "legacy"
        protected.mkdir()
        staging = root / "staging"
        staging.mkdir()
        esc_link = staging / "bridge_link"
        os.symlink(protected, esc_link)

        cfg_dir = root / "cfg"
        state_dir = root / "state"
        eng = TransactionEngine(
            state_dir=state_dir,
            config_dir=cfg_dir,
            legacy_guard_paths=(protected,),
        )

        with pytest.raises(LegacyImmutabilityError):
            eng.execute(
                ExecutionPlan(
                    operation="mut-symlink",
                    slug="tqr",
                    display_name="TQR",
                    config_dir=cfg_dir,
                    state_dir=state_dir,
                    actions=[
                        PlanAction(
                            kind="write_file",
                            target=esc_link / "nested" / "new.txt",
                            description="Mutant killer parent symlink escape test",
                            content="x",
                        )
                    ],
                )
            )

        # Concurrent WAL append hash-chain linear continuity killer
        wal_file = state_dir / "concurrent.wal.jsonl"
        errors: list[BaseException] = []

        def _worker(tid: int) -> None:
            try:
                for step in range(8):
                    append_wal_entry(
                        wal_file,
                        tx_id=f"tx-{tid}",
                        action="write_file",
                        target=staging / f"f_{tid}_{step}.txt",
                        details={"thread": tid, "step": step},
                    )
            except BaseException as exc:
                errors.append(exc)

        t_a = threading.Thread(target=_worker, args=(1,))
        t_b = threading.Thread(target=_worker, args=(2,))
        t_a.start()
        t_b.start()
        t_a.join()
        t_b.join()
        assert errors == []
        ok, chain_errs = verify_wal_chain(wal_file)
        assert ok is True, f"Concurrent WAL hash chain forked: {chain_errs}"


def test_killer_compute_quota_and_drive_exact_thresholds() -> None:
    gov = QuotaGovernor(reserve_floor=5.0, hard_zero_overage=True)
    # Exact boundary projected == floor (5.0) is allowed, 4.999 is blocked
    assert gov.evaluate_quota_governor(10.0, 5.0)["allowed"] is True
    assert gov.evaluate_quota_governor(10.0, 5.001)["allowed"] is False

    dg = DriveDowngradeGuard(warn_ratio=0.85, block_ratio=0.98)
    assert dg.check_drive_downgrade_guard(8.49, 10.0)["verdict"] == "PASS"
    assert dg.check_drive_downgrade_guard(8.50, 10.0)["verdict"] == "WARN"
    assert dg.check_drive_downgrade_guard(9.80, 10.0)["verdict"] == "BLOCK"

    res = route_compute(
        "llm_large",
        estimated_vram_gb=4.0,
        cu_remaining=0.0,
        privacy_level="public",
        status={"gpu": {"available": True, "vram_total_gb": 2.0}, "colab": {"ready": True, "cu_remaining": 0.0}},
        skip_network=True,
    )
    assert res["selected_target"] == "local-cpu"
    assert "COLAB_CU_ZERO_OVERAGE_GUARD" in res["guards_triggered"]
