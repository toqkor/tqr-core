#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: Gate-0 Scanner, 8,000-Char Hook Budget & AGY Protojson."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.config import load_config  # noqa: E402
from tqr.hooks.runner import (  # noqa: E402
    AGY_LIFECYCLE_EVENTS,
    LIFECYCLE_EVENTS,
    MAX_HOOK_OUTPUT_CHARS,
    evaluate_agy_hook_event,
    evaluate_hook_event,
    format_hook_output,
)
from tqr.protocols.gate0 import enforce_hook_budget, scan_text  # noqa: E402
from tqr.sdk.registry import PackRegistry, create_plugin_manager  # noqa: E402

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b"git status --porcelain",
    b"rm -rf / --no-preserve-root",
    b"read_file|/tmp/demo.py|120000",
    b"SessionStart|conv-01|" + (b"X" * 4096),
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 9000))
    budget = fdp.ConsumeIntInRange(256, MAX_HOOK_OUTPUT_CHARS)
    allow_loop = fdp.ConsumeBool()

    # 1. Gate-0 scan_text & enforce_hook_budget ceiling
    violations = scan_text(text, allow_loopback=allow_loop)
    assert isinstance(violations, list)

    bounded = enforce_hook_budget(text, max_chars=budget)
    assert isinstance(bounded, str)
    assert len(bounded) <= budget

    # 2. format_hook_output JSON validity & strict char ceiling
    sample_result = {
        "hookEventName": "PreToolUse",
        "continue": True,
        "decision": "allow",
        "blocked": False,
        "fail_mode": "fail-open",
        "known_event": True,
        "violations": [{"rule_id": "R1", "message": text[:600]}],
        "advisories": [{"capability": "cap", "message": text[:600]} for _ in range(6)],
        "capabilities_triggered": ["gate0_and_pack_rules"],
        "dynamic_rules_count": 0,
        "max_chars": budget,
        "truncated": False,
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": text,
        },
    }
    formatted = format_hook_output(sample_result, max_chars=budget)
    assert len(formatted) <= budget
    parsed_fmt = json.loads(formatted)
    assert isinstance(parsed_fmt, dict)

    # 3. AGY & legacy hook evaluators in isolated ephemeral state_dir
    with tempfile.TemporaryDirectory(prefix="tqr_fuzz_hook_") as tmp:
        tmp_path = Path(tmp)
        cfg = load_config(config_dir=tmp_path / "cfg")
        cfg.state_dir = tmp_path / "state"
        cfg.packs_search_paths = []
        reg = PackRegistry(config=cfg, pm=create_plugin_manager(), verify_lock=False)

        agy_ev = fdp.PickValueInList(AGY_LIFECYCLE_EVENTS)
        tool_name = fdp.PickValueInList(
            ("run_command", "read_file", "write_file", "invoke_subagent", "unknown_tool")
        )
        payload = {
            "conversationId": fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 48)),
            "hookEventName": agy_ev,
            "lastUserInput": text[:512],
            "toolCall": {
                "name": tool_name,
                "args": {
                    "CommandLine": text[:256],
                    "Path": str(tmp_path / "sample.py"),
                    "file_size_bytes": fdp.ConsumeIntInRange(0, 120_000),
                    "Subagent": fdp.PickValueInList(("research", "custom-worker")),
                },
            },
        }
        proto_dict, blocked = evaluate_agy_hook_event(
            agy_ev,
            payload,
            config=cfg,
            registry=reg,
            max_chars=budget,
            fail_closed=fdp.ConsumeBool(),
        )
        assert isinstance(proto_dict, dict)
        assert isinstance(blocked, bool)

        leg_ev = fdp.PickValueInList(LIFECYCLE_EVENTS)
        leg_out = evaluate_hook_event(
            leg_ev,
            payload,
            config=cfg,
            registry=reg,
            max_chars=budget,
            fail_closed=fdp.ConsumeBool(),
        )
        assert isinstance(leg_out, dict)
        leg_wire = format_hook_output(leg_out, max_chars=budget)
        assert len(leg_wire) <= budget
        assert isinstance(json.loads(leg_wire), dict)


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_gate0_and_hooks", TestOneInput, DEFAULT_SEEDS))
