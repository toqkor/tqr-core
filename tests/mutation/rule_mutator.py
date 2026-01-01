#!/usr/bin/env python3
"""Rule and Linter Sensitivity Benchmark (`tqr-core/tests/mutation/rule_mutator.py`).

Injects synthetic rule/frontmatter/security defects into temporary files and verifies
that `tqr-core` sensors (`tqr.protocols.okf`, `tqr.protocols.gate0`, `tqr.hooks.middleware`)
kill 100% of injected defects in-process (pure stdlib, zero external repo paths).
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.protocols.gate0 import enforce_hook_budget, scan_text  # noqa: E402
from tqr.protocols.okf import validate_okf_document  # noqa: E402


def run_rule_mutation_benchmark() -> dict[str, Any]:
    """Run deterministic rule/lint defect-injection checks and return structured receipt."""
    cases: list[dict[str, Any]] = []

    # 1. OKF-001: Missing Frontmatter Type
    res_okf_type = validate_okf_document("---\ntitle: Test\nstatus: stable\n---\n# Content\n")
    cases.append(
        {
            "name": "OKF-001: Missing Frontmatter Type",
            "killed": not res_okf_type.valid,
            "detail": f"valid={res_okf_type.valid} errors={res_okf_type.errors}",
        }
    )

    # 2. OKF-010: Invalid Status
    res_okf_status = validate_okf_document(
        "---\ntype: Standard\ntitle: Test\nstatus: invalid_bogus_status\n---\n# Content\n"
    )
    cases.append(
        {
            "name": "OKF-010: Invalid Status",
            "killed": not res_okf_status.valid,
            "detail": f"valid={res_okf_status.valid} errors={res_okf_status.errors}",
        }
    )

    # 3. Gate-0: Trojan BiDi / Shell Injection / Inline python -c
    bidi_payload = "safe_prefix\u202eevil_suffix"
    bidi_hits = scan_text(bidi_payload, allow_loopback=True)
    cases.append(
        {
            "name": "GATE0-BIDI: Trojan Source BiDi Control",
            "killed": any(v.rule_id == "CWE_1333_TROJAN_BIDI" for v in bidi_hits),
            "detail": [v.rule_id for v in bidi_hits],
        }
    )

    inline_hits = scan_text("python3 -c 'import os; os.system(\"id\")'", allow_loopback=True)
    cases.append(
        {
            "name": "GATE0-PY-C: Inline python -c Guard",
            "killed": len(inline_hits) > 0,
            "detail": [v.rule_id for v in inline_hits],
        }
    )

    # 4. Hook budget ceiling (>8000 chars clipped)
    over_budget = enforce_hook_budget("x" * 9500, max_chars=8000)
    cases.append(
        {
            "name": "HOOK-8000: Enforce 8000-Char Ceiling",
            "killed": len(over_budget) <= 8000,
            "detail": f"clipped_len={len(over_budget)}",
        }
    )

    # 5. Tempfile OKF check on disk (verifies file-backed validation path)
    with tempfile.TemporaryDirectory(prefix="tqr_rule_mut_") as tmp:
        bad_md = Path(tmp) / "mutant_rule.md"
        bad_md.write_text("---\ntitle: NoType\n---\n# Body\n", encoding="utf-8")
        disk_res = validate_okf_document(bad_md.read_text(encoding="utf-8"))
        cases.append(
            {
                "name": "OKF-DISK: File-Backed Missing Type",
                "killed": not disk_res.valid,
                "detail": f"valid={disk_res.valid}",
            }
        )

    killed = sum(1 for c in cases if c["killed"])
    total = len(cases)
    score = round((killed / total) * 100.0, 2) if total else 0.0
    return {
        "ok": killed == total and total > 0,
        "sensor": "rule_mutator",
        "mutants_killed": killed,
        "mutants_total": total,
        "kill_score_pct": score,
        "cases": cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TQR Core Rule & Linter Mutation Benchmark")
    parser.add_argument("--json", action="store_true", help="Emit JSON receipt.")
    args = parser.parse_args(argv)

    report = run_rule_mutation_benchmark()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[RECEIPT] status={'OK' if report['ok'] else 'BLOCKER'} "
            f"sensor=rule_mutator mutants_killed={report['mutants_killed']}/{report['mutants_total']} "
            f"mutation_score={report['kill_score_pct']:.1f}%"
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
