#!/usr/bin/env python3
"""Unified multi-target `sys.monitoring` greybox fuzzing suite and pytest integration gate."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import (  # noqa: E402
    SysMonitoringGreyboxFuzzer,
    load_corpus_seeds,
    load_fuzz_dictionary,
)
from fuzz_cli_and_adapters import DEFAULT_SEEDS as S_CLI  # noqa: E402
from fuzz_cli_and_adapters import TestOneInput as fuzz_cli  # noqa: E402
from fuzz_dual_kernel import DEFAULT_SEEDS as S_KERNEL  # noqa: E402
from fuzz_dual_kernel import TestOneInput as fuzz_kernel  # noqa: E402
from fuzz_gate0_and_hooks import DEFAULT_SEEDS as S_HOOKS  # noqa: E402
from fuzz_gate0_and_hooks import TestOneInput as fuzz_hooks  # noqa: E402
from fuzz_mcp_and_server import DEFAULT_SEEDS as S_MCP  # noqa: E402
from fuzz_mcp_and_server import TestOneInput as fuzz_mcp  # noqa: E402
from fuzz_observability_and_evolution import DEFAULT_SEEDS as S_OBS_EVO  # noqa: E402
from fuzz_observability_and_evolution import TestOneInput as fuzz_obs_evo  # noqa: E402
from fuzz_schemas_transactions_config import DEFAULT_SEEDS as S_TX  # noqa: E402
from fuzz_schemas_transactions_config import TestOneInput as fuzz_tx  # noqa: E402
from fuzz_triad_protocols import DEFAULT_SEEDS as S_TRIAD  # noqa: E402
from fuzz_triad_protocols import TestOneInput as fuzz_triad  # noqa: E402
from fuzz_vaults_sqlite_search import DEFAULT_SEEDS as S_VAULTS  # noqa: E402
from fuzz_vaults_sqlite_search import TestOneInput as fuzz_vaults  # noqa: E402
from seed_harvester import build_ephemeral_adversarial_seeds  # noqa: E402

TARGETS: tuple[tuple[str, Callable[[bytes], None], Sequence[bytes]], ...] = (
    ("fuzz_dual_kernel", fuzz_kernel, S_KERNEL),
    ("fuzz_gate0_and_hooks", fuzz_hooks, S_HOOKS),
    ("fuzz_triad_protocols", fuzz_triad, S_TRIAD),
    ("fuzz_mcp_and_server", fuzz_mcp, S_MCP),
    ("fuzz_schemas_transactions_config", fuzz_tx, S_TX),
    ("fuzz_vaults_sqlite_search", fuzz_vaults, S_VAULTS),
    ("fuzz_cli_and_adapters", fuzz_cli, S_CLI),
    ("fuzz_observability_and_evolution", fuzz_obs_evo, S_OBS_EVO),
)


def run_all_core_fuzz_targets(
    *,
    iterations_per_target: int = 80,
    seed: int = 20261227,
) -> dict[str, object]:
    ephemeral_dir = Path("/tmp/tqr_fuzz_ephemeral_corpus")
    build_ephemeral_adversarial_seeds(ephemeral_dir)
    dictionary = load_fuzz_dictionary(FUZZ_DIR / "fuzz.dict")

    results: list[dict[str, object]] = []
    total_execs = 0
    for idx, (name, fn, default_seeds) in enumerate(TARGETS):
        corpus_dirs = [
            FUZZ_DIR / "corpus" / name,
            ephemeral_dir / name,
        ]
        seeds = list(default_seeds) + load_corpus_seeds(corpus_dirs)
        fuzzer = SysMonitoringGreyboxFuzzer(
            fn,
            target_name=name,
            seed=seed + idx,
            dictionary=dictionary,
        )
        stats = fuzzer.run(seeds, iterations=iterations_per_target)
        results.append(stats.to_dict())
        total_execs += stats.executions

    return {
        "ok": True,
        "targets_count": len(TARGETS),
        "total_executions": total_execs,
        "results": results,
    }


def test_core_greybox_fuzz_campaigns() -> None:
    """Pytest smoke entrypoint running coverage-guided greybox fuzzing across all 8 core targets."""
    report = run_all_core_fuzz_targets(iterations_per_target=40, seed=20261227)
    assert report["ok"] is True
    assert report["targets_count"] == 8
    results = report["results"]
    assert isinstance(results, list)
    for entry in results:
        assert isinstance(entry, dict)
        assert int(entry["executions"]) >= 40
        assert int(entry["unique_lines"]) > 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TQR Core Greybox Fuzz Runner")
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--seed", type=int, default=20261227)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = run_all_core_fuzz_targets(
        iterations_per_target=args.iterations,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[CORE FUZZ PASS] targets={report['targets_count']} "
            f"total_executions={report['total_executions']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
