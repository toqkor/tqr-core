#!/usr/bin/env python3
"""Semantic Rule Fuzzer and Conflict Detector (`tqr-core/tests/fuzz/rule_fuzz.py`).

Validates:
1. Directive consistency (detecting conflicting MUST vs NEVER assertions across rule files).
2. Orphan rules (rules not referenced in L0/L1 indexes and without `globs:`).
3. Pure-stdlib execution with zero external legacy paths.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

_STOPWORDS = frozenset({"the", "a", "an", "to", "in", "of", "and", "or", "not", "use"})


def extract_rules(root: Path) -> dict[str, dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    for cand in (root / "rules", root / ".agents" / "rules"):
        if cand.is_dir():
            for f in sorted(cand.glob("*.md")):
                content = f.read_text(encoding="utf-8", errors="replace")
                rules[f.name] = {
                    "path": str(f),
                    "musts": re.findall(r"\bMUST\s+([^\.\n]+)", content, re.IGNORECASE),
                    "nevers": re.findall(r"\bNEVER\s+([^\.\n]+)", content, re.IGNORECASE),
                    "referenced": False,
                    "has_glob": "globs:" in content,
                }
    return rules


def check_references(root: Path, rules: dict[str, dict[str, Any]]) -> None:
    index_files = [
        root / "AGENTS.md",
        root / "SKILL.md",
        root / "ccm" / "README.md",
        root / ".agents" / "AGENTS.md",
    ]
    for idx_file in index_files:
        if idx_file.is_file():
            text = idx_file.read_text(encoding="utf-8", errors="replace")
            for r_name in rules:
                if r_name in text or r_name.replace(".md", "") in text:
                    rules[r_name]["referenced"] = True


def detect_conflicts(rules: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    for name_a, r_a in rules.items():
        for must_stmt in r_a["musts"]:
            must_words = set(re.findall(r"\w+", must_stmt.lower()))
            for name_b, r_b in rules.items():
                if name_a == name_b:
                    continue
                for never_stmt in r_b["nevers"]:
                    never_words = set(re.findall(r"\w+", never_stmt.lower()))
                    overlap = must_words.intersection(never_words) - _STOPWORDS
                    if len(overlap) >= 3:
                        conflicts.append(
                            {
                                "rule_a": name_a,
                                "stmt_a": f"MUST {must_stmt}",
                                "rule_b": name_b,
                                "stmt_b": f"NEVER {never_stmt}",
                                "overlap": sorted(overlap),
                            }
                        )
    return conflicts


def audit_rules(root: Path) -> dict[str, Any]:
    rules = extract_rules(root)
    check_references(root, rules)
    orphans = [name for name, r in rules.items() if not r["referenced"] and not r["has_glob"]]
    conflicts = detect_conflicts(rules)
    return {
        "ok": len(conflicts) == 0,
        "sensor": "rule_fuzz",
        "rules_checked": len(rules),
        "conflicts_count": len(conflicts),
        "orphans_count": len(orphans),
        "conflicts": conflicts,
        "orphans": orphans,
    }


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Audit rule consistency and enforceability")
    parser.add_argument("--root", type=Path, default=default_root, help="Target root")
    parser.add_argument("--json", action="store_true", help="Emit JSON receipt.")
    args = parser.parse_args(argv)

    report = audit_rules(args.root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[RECEIPT] status={'OK' if report['ok'] else 'BLOCKER'} "
            f"sensor=rule_fuzz rules_checked={report['rules_checked']} "
            f"conflicts={report['conflicts_count']} orphans={report['orphans_count']}"
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
