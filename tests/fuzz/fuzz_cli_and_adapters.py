#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: CLI Argparse Trees, Host Adapter Planner, FSM Oracle & ProductModel."""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.cli.main import build_parser  # noqa: E402
from tqr.config import load_config  # noqa: E402
from tqr.hooks.runner import build_hook_parser  # noqa: E402
from tqr.installer.planner import adapt_workspace  # noqa: E402
from tqr.kernel.fsm_pdd import FSMOracle, FuzzStateMachineEngine, TaskState  # noqa: E402
from tqr.mcp.server import build_mcp_parser  # noqa: E402
from tqr.sdk.registry import PackRegistry, create_plugin_manager  # noqa: E402

_BOOT_CFG = load_config(config_dir=Path("/tmp/tqr_fuzz_cli_boot_cfg"))
_BOOT_CFG.packs_search_paths = []
_BOOT_REG = PackRegistry(config=_BOOT_CFG, pm=create_plugin_manager(), verify_lock=False)
_CLI_PARSER = build_parser(config=_BOOT_CFG, registry=_BOOT_REG)[0]
_MCP_PARSER = build_mcp_parser()
_HOOK_PARSER = build_hook_parser()
_STATES = tuple(TaskState)

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b"doctor --json",
    b"gate0 --json",
    b"adapt --dry-run --json",
    b"antigravity|claude-code|cursor|kilo",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)

    # 1. Fuzz CLI, MCP, and Hook argument parsers cleanly catching SystemExit
    argc = fdp.ConsumeIntInRange(0, 6)
    argv = [fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 32)) for _ in range(argc)]
    sink = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(sink):
        for parser in (_CLI_PARSER, _MCP_PARSER, _HOOK_PARSER):
            with contextlib.suppress(SystemExit):
                parser.parse_args(argv)

    # 2. Fuzz FSMOracle & FuzzStateMachineEngine formal transition laws
    seq_len = fdp.ConsumeIntInRange(0, 9)
    seq = [fdp.PickValueInList(_STATES) for _ in range(seq_len)]
    is_mut = fdp.ConsumeBool()
    valid, reason = FSMOracle.validate_sequence(seq, is_mutation_task=is_mut)
    if valid:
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
            assert is_mut is True
            assert TaskState.CRITIQUE_GATE in seq[: seq.index(TaskState.MUTATION_PREPARE)]
    else:
        assert reason != "VALID_SEQUENCE"

    eq_ok, margin, status = FSMOracle.evaluate_progress_equilibrium(
        seq, fdp.ConsumeIntInRange(-500, 15_000)
    )
    assert eq_ok is (margin >= 0.0)
    assert status.startswith(("HARMONIC", "REGRESS"))

    fsme = FuzzStateMachineEngine(seed=fdp.ConsumeIntInRange(0, 10_000))
    intent = fdp.PickValueInList(("refactoring", "investigation", "docs_lookup"))
    generated = fsme.generate_fuzz_sequences(intent_type=intent, is_mutation=is_mut, trials=5)
    assert 1 <= len(generated) <= 6

    # 3. Fuzz dry-run host workspace adaptation planner in isolated tmpdir
    with tempfile.TemporaryDirectory(prefix="tqr_fuzz_adapt_") as tmp:
        root = Path(tmp)
        cfg = load_config(config_dir=root / "cfg")
        cfg.data_dir = root / "data"
        cfg.state_dir = root / "state"
        cfg.packs_search_paths = []
        reg = PackRegistry(config=cfg, pm=create_plugin_manager(), verify_lock=False)
        host = fdp.PickValueInList(("antigravity", "claude-code", "cursor", "kilo"))
        plan_res = adapt_workspace(
            cfg,
            reg,
            hosts=[host],
            host_root=root / "hosts",
            dry_run=True,
        )
        assert isinstance(plan_res, dict)


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_cli_and_adapters", TestOneInput, DEFAULT_SEEDS))
