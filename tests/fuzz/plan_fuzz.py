#!/usr/bin/env python3
"""Plan State-Machine Invariant & Fuzzing Sensor (`tqr-core/tests/fuzz/plan_fuzz.py`).

Validates embedded YAML state machines in plan Markdown/YAML files:
1. 2 <= len(states) <= 32, unique state names, 1 valid start state, >=1 valid terminal states.
2. No ghost states, no dead-end non-terminals, no outgoing transitions from terminals.
3. Full reachability from start state + `runs` deterministic random walks to terminal states.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path
from typing import Any


def extract_yaml_from_markdown(content: str) -> str:
    """Extract YAML code blocks that define states/transitions."""
    fence_re = re.compile(
        r"(?m)^```([a-zA-Z0-9_-]*)[ \t]*\r?\n(.*?)\r?\n^```[ \t]*$",
        re.DOTALL,
    )
    for match in fence_re.finditer(content):
        lang = match.group(1).strip().lower()
        block = match.group(2)
        if lang in {"", "yaml", "yml"} and "states:" in block and (
            "transitions:" in block or "start:" in block
        ):
            return block
    return content


def simple_yaml_parse(text: str) -> dict[str, Any]:
    """Pure-stdlib parser for simple state-machine YAML structures."""
    try:
        import yaml

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return {str(k): v for k, v in loaded.items()}
    except Exception:
        pass

    data: dict[str, Any] = {"states": [], "start": None, "terminals": [], "transitions": []}
    current_key: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("states:"):
            current_key = "states"
            val = stripped[len("states:") :].strip()
            if val.startswith("[") and val.endswith("]"):
                data["states"].extend(x.strip() for x in val[1:-1].split(",") if x.strip())
            continue
        if stripped.startswith("start:"):
            current_key = "start"
            data["start"] = stripped[len("start:") :].strip()
            continue
        if stripped.startswith("terminals:"):
            current_key = "terminals"
            val = stripped[len("terminals:") :].strip()
            if val.startswith("[") and val.endswith("]"):
                data["terminals"].extend(x.strip() for x in val[1:-1].split(",") if x.strip())
            continue
        if stripped.startswith("transitions:"):
            current_key = "transitions"
            continue
        if stripped.startswith("-"):
            item_str = stripped[1:].strip()
            if current_key == "states":
                data["states"].append(item_str)
            elif current_key == "terminals":
                data["terminals"].append(item_str)
            elif current_key == "transitions":
                m = re.search(
                    r"\{\s*from:\s*([a-zA-Z0-9_\-]+)\s*,\s*to:\s*([a-zA-Z0-9_\-]+)\s*\}",
                    item_str,
                )
                if m:
                    data["transitions"].append({"from": m.group(1), "to": m.group(2)})
                else:
                    parts = item_str.split("->")
                    if len(parts) == 2:
                        data["transitions"].append(
                            {"from": parts[0].strip(), "to": parts[1].strip()}
                        )
    return data


def validate_and_fuzz_machine(
    data: Any,
    runs: int = 100,
    *,
    seed: int = 20261227,
) -> tuple[bool, str]:
    if not isinstance(data, dict):
        return False, "Data is not a valid dictionary."

    raw_states = data.get("states", [])
    if not isinstance(raw_states, list):
        return False, "States must be a list."
    states = [str(s) for s in raw_states]
    if len(states) < 2:
        return False, f"At least 2 states required (found {len(states)})."
    if len(states) > 32:
        return False, f"Maximum 32 states allowed (found {len(states)})."

    state_set = set(states)
    if len(state_set) != len(states):
        return False, "Duplicate states declared."

    start = data.get("start")
    if not isinstance(start, str) or start not in state_set:
        return False, f"Start state '{start}' is not in declared states."

    raw_terms = data.get("terminals", [])
    if not isinstance(raw_terms, list) or not raw_terms:
        return False, "At least one terminal state required."
    terminal_set = {str(t) for t in raw_terms}
    if not terminal_set.issubset(state_set):
        return False, f"Terminal states {terminal_set - state_set} are not declared."

    transitions = data.get("transitions", [])
    if not isinstance(transitions, list):
        return False, "Transitions must be a list."

    adj: dict[str, list[str]] = {s: [] for s in states}
    for tr in transitions:
        if not isinstance(tr, dict):
            return False, f"Invalid transition entry: {tr}"
        frm = tr.get("from")
        to = tr.get("to")
        if frm not in state_set or to not in state_set:
            return False, f"Ghost state in transition edge: {frm} -> {to}"
        adj[str(frm)].append(str(to))

    for term in terminal_set:
        if adj[term]:
            return False, f"Terminal state '{term}' has illegal outgoing transitions: {adj[term]}"

    for s in states:
        if s not in terminal_set and not adj[s]:
            return False, f"Non-terminal state '{s}' is a dead end (no outgoing transitions)."

    visited: set[str] = set()
    queue: list[str] = [start]
    while queue:
        curr = queue.pop(0)
        if curr not in visited:
            visited.add(curr)
            for nxt in adj[curr]:
                if nxt not in visited:
                    queue.append(nxt)

    unreachable = state_set - visited
    if unreachable:
        return False, f"States unreachable from start '{start}': {sorted(unreachable)}"

    rng = random.Random(seed)
    for run_idx in range(runs):
        curr = start
        steps = 0
        path = [curr]
        max_steps = len(states) * 10
        while curr not in terminal_set:
            options = adj[curr]
            if not options:
                return False, f"Fuzzer trapped in dead end at state '{curr}' on run {run_idx}."
            curr = rng.choice(options)
            path.append(curr)
            steps += 1
            if steps > max_steps:
                return (
                    False,
                    f"Fuzzing detected potential infinite cycle without exit: {' -> '.join(path[:10])}...",
                )
    return True, f"{runs}/{runs}"


def run_builtin_smoke(*, runs: int = 100) -> dict[str, Any]:
    sample_machine = {
        "states": ["intake", "plan", "verify", "done", "blocked"],
        "start": "intake",
        "terminals": ["done", "blocked"],
        "transitions": [
            {"from": "intake", "to": "plan"},
            {"from": "plan", "to": "verify"},
            {"from": "plan", "to": "blocked"},
            {"from": "verify", "to": "done"},
            {"from": "verify", "to": "plan"},
        ],
    }
    ok, detail = validate_and_fuzz_machine(sample_machine, runs=runs)
    return {"ok": ok, "sensor": "plan_fuzz", "walks": detail}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and fuzz plan state-machine")
    parser.add_argument("--plan", type=str, default="", help="Optional path to plan file")
    parser.add_argument("--runs", type=int, default=100, help="Number of fuzz walks (default: 100)")
    parser.add_argument("--json", action="store_true", help="Emit JSON receipt.")
    args = parser.parse_args(argv)

    if args.plan:
        raw_content = Path(args.plan).read_text(encoding="utf-8")
        data = simple_yaml_parse(extract_yaml_from_markdown(raw_content))
        ok, detail = validate_and_fuzz_machine(data, runs=args.runs)
        report: dict[str, Any] = {"ok": ok, "sensor": "plan_fuzz", "walks": detail}
    else:
        report = run_builtin_smoke(runs=args.runs)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif report["ok"]:
        print(f"PLAN_FUZZ:{report['walks']} EXIT:0")
    else:
        sys.stderr.write(f"PLAN_FUZZ:FAIL EXIT:1 - {report['walks']}\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
