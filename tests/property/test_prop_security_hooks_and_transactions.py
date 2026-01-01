"""Hypothesis property proofs for Gate-0, 8,000-char hook ceilings, FSM Oracle, and Transactions."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.hooks.runner import MAX_HOOK_OUTPUT_CHARS, format_hook_output  # noqa: E402
from tqr.kernel.fsm_pdd import FSMOracle, TaskState  # noqa: E402
from tqr.lifecycle.transactions import (  # noqa: E402
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
)
from tqr.protocols.gate0 import enforce_hook_budget  # noqa: E402


@settings(max_examples=80, deadline=None, database=None)
@given(
    payload=st.text(min_size=0, max_size=20_000),
    max_chars=st.integers(min_value=256, max_value=MAX_HOOK_OUTPUT_CHARS),
)
def test_prop_hook_budget_and_format_hook_output_strict_ceiling(
    payload: str, max_chars: int
) -> None:
    clipped = enforce_hook_budget(payload, max_chars=max_chars)
    assert len(clipped) <= max_chars
    if len(payload) <= max_chars:
        assert clipped == payload

    envelope = {
        "hookEventName": "PreToolUse",
        "continue": True,
        "decision": "allow",
        "blocked": False,
        "fail_mode": "fail-open",
        "known_event": True,
        "violations": [],
        "advisories": [{"capability": "router", "message": payload[:800]}],
        "capabilities_triggered": ["jit_siglum_router"],
        "dynamic_rules_count": 0,
        "max_chars": max_chars,
        "truncated": False,
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": payload},
    }
    wire = format_hook_output(envelope, max_chars=max_chars)
    assert len(wire) <= max_chars
    parsed = json.loads(wire)
    assert isinstance(parsed, dict)


@settings(max_examples=80, deadline=None, database=None)
@given(
    seq=st.lists(st.sampled_from(list(TaskState)), min_size=0, max_size=10),
    is_mutation=st.booleans(),
    est_tokens=st.integers(min_value=-500, max_value=20_000),
)
def test_prop_fsm_oracle_safety_and_equilibrium_laws(
    seq: list[TaskState], is_mutation: bool, est_tokens: int
) -> None:
    valid, reason = FSMOracle.validate_sequence(seq, is_mutation_task=is_mutation)
    if valid:
        assert len(seq) >= 1
        assert seq[0] in (
            TaskState.REASONING,
            TaskState.DOC_RESOLUTION,
            TaskState.SANDBOX_COMPUTE,
        )
        assert seq[-1] in (
            TaskState.SYNTHESIS,
            TaskState.MEMORY_PERSIST,
            TaskState.CRITIQUE_GATE,
        )
        if TaskState.MUTATION_PREPARE in seq:
            assert is_mutation is True
            assert TaskState.CRITIQUE_GATE in seq[: seq.index(TaskState.MUTATION_PREPARE)]
    else:
        assert reason != "VALID_SEQUENCE"

    eq_ok, margin, verdict = FSMOracle.evaluate_progress_equilibrium(seq, est_tokens)
    assert eq_ok is (margin >= 0.0)
    assert verdict.startswith("HARMONIC" if eq_ok else "REGRESS")


@settings(max_examples=40, deadline=None, database=None)
@given(
    leaf_name=st.from_regex(r"[a-z][a-z0-9_]{1,12}\.txt", fullmatch=True),
    nest_depth=st.integers(min_value=0, max_value=3),
)
def test_prop_transaction_engine_blocks_direct_and_parent_symlink_legacy_writes(
    leaf_name: str, nest_depth: int
) -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_prop_tx_") as tmp:
        root = Path(tmp)
        protected = root / "legacy_ai"
        protected.mkdir()
        work = root / "work"
        work.mkdir()
        sym = work / "sym_gate"
        os.symlink(protected, sym)

        cfg_dir = root / "cfg"
        state_dir = root / "state"
        eng = TransactionEngine(
            state_dir=state_dir,
            config_dir=cfg_dir,
            legacy_guard_paths=(protected,),
        )

        sub_parts = [f"d{i}" for i in range(nest_depth)]
        escaped_target = sym.joinpath(*sub_parts, leaf_name)
        plan = ExecutionPlan(
            operation="prop-escape-check",
            slug="tqr",
            display_name="TQR",
            config_dir=cfg_dir,
            state_dir=state_dir,
            actions=[
                PlanAction(
                    kind="write_file",
                    target=escaped_target,
                    description="Property symlink escape test",
                    content="blocked",
                )
            ],
        )
        with pytest.raises(LegacyImmutabilityError):
            eng.execute(plan)
        assert not protected.joinpath(*sub_parts, leaf_name).exists()
