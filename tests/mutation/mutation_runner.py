#!/usr/bin/env python3
"""Pure-stdlib 7-operator in-memory `ast.NodeTransformer` mutation engine for `tqr-core`.

Mutates target ASTs strictly in memory (`compile()` -> transient `types.ModuleType` ->
`killer_oracle(mod)`), guaranteeing zero disk writes, deterministic execution, and coverage
across all 7 mutation operator classes:
- `AOR`: Arithmetic Operator Replacement (`+ <-> -`, `* <-> //`)
- `ROR`: Relational Operator Replacement (`< <-> <=`, `> <-> >=`, `== <-> !=`)
- `COR`: Conditional/Boolean Operator Replacement (`and <-> or`, `in <-> not in`, `is <-> is not`)
- `UOI`: Unary/Boolean Constant Inversion (`not x -> x`, `True <-> False`)
- `BCR`: Boundary Constant Off-by-One Replacement (`n -> n + 1` for integer bounds)
- `RVR`: Return Value Replacement (`return expr -> return None / inverted bool`)
- `EHR`: Exception/Guard Removal (`if cond: raise ... -> if False: raise ...`)
"""

from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import math
import signal
import sys
import tempfile
import time
import types
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

CORE_ROOT = Path(__file__).resolve().parents[2]
CORE_SRC = CORE_ROOT / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

OPERATOR_CLASSES: tuple[str, ...] = ("AOR", "ROR", "COR", "UOI", "BCR", "RVR", "EHR")


@dataclass(frozen=True, slots=True)
class MutantSite:
    """Single deterministic AST mutation site within a target function."""

    index: int
    op_class: str
    func_name: str
    lineno: int
    description: str


def _classify_node_mutation(node: ast.AST, parent_func: str) -> tuple[str, str] | None:
    if isinstance(node, ast.If) and node.body and isinstance(node.body[0], ast.Raise):
        return ("EHR", f"{parent_func}:{getattr(node, 'lineno', 0)} disable raise guard")
    if isinstance(node, ast.BinOp) and isinstance(
        node.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv)
    ):
        return ("AOR", f"{parent_func}:{node.lineno} swap arithmetic {type(node.op).__name__}")
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        op = node.ops[0]
        if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Eq, ast.NotEq)):
            return ("ROR", f"{parent_func}:{node.lineno} swap relational {type(op).__name__}")
        if isinstance(op, (ast.In, ast.NotIn, ast.Is, ast.IsNot)):
            return ("COR", f"{parent_func}:{node.lineno} swap membership/identity {type(op).__name__}")
    if isinstance(node, ast.BoolOp):
        return ("COR", f"{parent_func}:{node.lineno} swap BoolOp {type(node.op).__name__}")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return ("UOI", f"{parent_func}:{node.lineno} strip UnaryOp Not")
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return ("UOI", f"{parent_func}:{node.lineno} invert bool {node.value}")
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
        and 0 <= node.value <= 10_000
    ):
        return ("BCR", f"{parent_func}:{node.lineno} off-by-one int {node.value} -> {node.value + 1}")
    if (
        isinstance(node, ast.Return)
        and node.value is not None
        and not (isinstance(node.value, ast.Constant) and node.value.value is None)
    ):
        return ("RVR", f"{parent_func}:{node.lineno} corrupt return value")
    return None


def _apply_node_mutation(node: ast.AST, op_class: str) -> ast.AST:
    if op_class == "EHR" and isinstance(node, ast.If):
        node.test = ast.Constant(value=False)
        return node
    if op_class == "AOR" and isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            node.op = ast.Sub()
        elif isinstance(node.op, ast.Sub):
            node.op = ast.Add()
        elif isinstance(node.op, ast.Mult):
            node.op = ast.FloorDiv()
        elif isinstance(node.op, ast.FloorDiv):
            node.op = ast.Mult()
        return node
    if op_class == "ROR" and isinstance(node, ast.Compare):
        op = node.ops[0]
        swap_map: dict[type[ast.cmpop], ast.cmpop] = {
            ast.Lt: ast.LtE(),
            ast.LtE: ast.Lt(),
            ast.Gt: ast.GtE(),
            ast.GtE: ast.Gt(),
            ast.Eq: ast.NotEq(),
            ast.NotEq: ast.Eq(),
        }
        node.ops[0] = swap_map[type(op)]
        return node
    if op_class == "COR":
        if isinstance(node, ast.BoolOp):
            node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
        elif isinstance(node, ast.Compare):
            op = node.ops[0]
            c_map: dict[type[ast.cmpop], ast.cmpop] = {
                ast.In: ast.NotIn(),
                ast.NotIn: ast.In(),
                ast.Is: ast.IsNot(),
                ast.IsNot: ast.Is(),
            }
            node.ops[0] = c_map[type(op)]
        return node
    if op_class == "UOI":
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return node.operand
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            return ast.Constant(value=not node.value)
    if op_class == "BCR" and isinstance(node, ast.Constant) and isinstance(node.value, int):
        return ast.Constant(value=node.value + 1)
    if op_class == "RVR" and isinstance(node, ast.Return):
        node.value = ast.Constant(value=None)
        return node
    return node


class _SingleSiteMutator(ast.NodeTransformer):
    """Discover or apply exactly one indexed mutation inside allowed top-level/class functions."""

    def __init__(
        self,
        target_functions: frozenset[str],
        *,
        apply_index: int | None = None,
    ) -> None:
        self.target_functions = target_functions
        self.apply_index = apply_index
        self.sites: list[MutantSite] = []
        self._current_func: str | None = None
        self._counter = 0

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        prev = self._current_func
        if node.name in self.target_functions:
            self._current_func = node.name
        self.generic_visit(node)
        self._current_func = prev
        return node

    def visit(self, node: ast.AST) -> ast.AST:
        if self._current_func is not None:
            classified = _classify_node_mutation(node, self._current_func)
            if classified is not None:
                idx = self._counter
                self._counter += 1
                op_cls, desc = classified
                if self.apply_index is None:
                    self.sites.append(
                        MutantSite(
                            index=idx,
                            op_class=op_cls,
                            func_name=self._current_func,
                            lineno=getattr(node, "lineno", 0),
                            description=desc,
                        )
                    )
                elif idx == self.apply_index:
                    return _apply_node_mutation(node, op_cls)
        return cast(ast.AST, super().visit(node))


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise TimeoutError("Mutant infinite-loop timeout (250 ms)")


def evaluate_module_mutations(
    module_name: str,
    src_path: Path,
    target_functions: Sequence[str],
    oracle_fn: Callable[[types.ModuleType], None],
    *,
    max_mutants: int = 45,
) -> dict[str, Any]:
    """Compile and execute up to `max_mutants` balanced across all 7 operator classes in-memory."""
    source = src_path.read_text(encoding="utf-8")
    base_tree = ast.parse(source, filename=str(src_path))
    fn_set = frozenset(target_functions)

    scanner = _SingleSiteMutator(fn_set, apply_index=None)
    scanner.visit(copy.deepcopy(base_tree))
    all_sites = scanner.sites

    # Select balanced sample ensuring every present operator class is represented
    by_op: dict[str, list[MutantSite]] = {op: [] for op in OPERATOR_CLASSES}
    for site in all_sites:
        by_op[site.op_class].append(site)

    selected: list[MutantSite] = []
    round_idx = 0
    while len(selected) < min(max_mutants, len(all_sites)):
        added = False
        for op in OPERATOR_CLASSES:
            bucket = by_op[op]
            if round_idx < len(bucket) and len(selected) < max_mutants:
                selected.append(bucket[round_idx])
                added = True
        if not added:
            break
        round_idx += 1

    # Verify unmutated module passes oracle first
    orig_mod = __import__(module_name, fromlist=["*"])
    oracle_fn(orig_mod)

    killed = 0
    survived: list[dict[str, Any]] = []
    op_stats: dict[str, dict[str, int]] = {
        op: {"total": 0, "killed": 0} for op in OPERATOR_CLASSES
    }

    saved_mod = sys.modules.get(module_name)
    try:
        for site in selected:
            op_stats[site.op_class]["total"] += 1
            tree_copy = copy.deepcopy(base_tree)
            mutator = _SingleSiteMutator(fn_set, apply_index=site.index)
            mutated_tree = ast.fix_missing_locations(mutator.visit(tree_copy))
            assert isinstance(mutated_tree, ast.Module)

            mod = types.ModuleType(module_name)
            mod.__file__ = str(src_path)
            mod.__package__ = module_name.rpartition(".")[0]
            sys.modules[module_name] = mod

            is_killed = False
            prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
            signal.setitimer(signal.ITIMER_REAL, 0.25)
            try:
                code = compile(mutated_tree, str(src_path), "exec")
                exec(code, mod.__dict__)
                oracle_fn(mod)
            except BaseException:
                is_killed = True
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0.0)
                signal.signal(signal.SIGALRM, prev_handler)

            if is_killed:
                killed += 1
                op_stats[site.op_class]["killed"] += 1
            else:
                survived.append(
                    {
                        "index": site.index,
                        "op_class": site.op_class,
                        "func": site.func_name,
                        "lineno": site.lineno,
                        "description": site.description,
                    }
                )
    finally:
        if saved_mod is not None:
            sys.modules[module_name] = saved_mod

    total = len(selected)
    score = round((killed / total) * 100.0, 2) if total else 100.0
    return {
        "module": module_name,
        "candidate_sites_discovered": len(all_sites),
        "mutants_tested": total,
        "killed": killed,
        "survived_count": len(survived),
        "kill_score_pct": score,
        "by_operator": op_stats,
        "survived": survived[:10],
    }


def _oracle_toon(mod: types.ModuleType) -> None:
    assert mod.encode_toon([]) == "@cols:"
    assert mod.decode_toon("") == []
    assert mod.decode_toon("@cols:") == []
    assert mod.decode_toon("@cols:\n") == [{}]
    # Direct _unescape_cell odd trailing backslash & _is_ambiguous_string return bool killers
    assert mod._unescape_cell("raw_trailing\\") == "raw_trailing\\"
    assert mod._is_ambiguous_string("plain_token") is False
    # Unambiguous string MUST NOT be quoted on wire; empty string MUST be quoted; UTF-8 preserved unescaped
    assert mod.encode_toon([{"k": "plain"}]) == "@cols: k\nplain"
    assert mod.encode_toon([{"k": ""}]) == '@cols: k\n""'
    utf8_wire = mod.encode_toon([{"q": '"caf\u00e9"', "arr": ["caf\u00e9"]}])
    assert "\u00e9" in utf8_wire and "\\u00e9" not in utf8_wire
    sample = [
        {
            "id": 1,
            "ok": True,
            "flag": False,
            "empty": "",
            "num_s": "42",
            "flt_s": " 3.14 ",
            "lit_t": "true",
            "lit_f": "false",
            "lit_n": "null",
            "lit_m": "~",
            "lit_q": '"hi"',
            "lit_l": "[1]",
            "lit_d": "{a}",
            "pipe": "a|b\\c\nd\re\\",
        },
        {
            "id": 2,
            "ok": None,
            "flt": 3.5,
            "inf_v": float("inf"),
            "ninf": float("-inf"),
            "arr": [1, 2],
            "obj": {"k": "v"},
        },
    ]
    wire = mod.encode_toon(sample)
    dec = mod.decode_toon(wire)
    assert dec == sample
    assert type(dec[0]["ok"]) is bool
    assert type(dec[0]["id"]) is int
    for str_key in ("num_s", "flt_s", "lit_t", "lit_f", "lit_n", "lit_m", "lit_q", "lit_l", "lit_d", "pipe"):
        assert type(dec[0][str_key]) is str
    assert "empty" in dec[0] and "empty" not in dec[1]

    bad_calls: tuple[Callable[[], Any], ...] = (
        lambda: mod.encode_toon("not_a_list"),
        lambda: mod.encode_toon(["not_a_dict"]),
        lambda: mod.encode_toon([{"x": object()}]),
        lambda: mod.decode_toon(123),
    )
    for bad_call in bad_calls:
        got_type_err = False
        try:
            bad_call()
        except TypeError:
            got_type_err = True
        assert got_type_err is True

    for bad_wire in ("bad_header", "@cols: a|b\n1", "@cols:\nnon_empty_0col_row"):
        got_val_err = False
        try:
            mod.decode_toon(bad_wire)
        except ValueError:
            got_val_err = True
        assert got_val_err is True


def _oracle_fsm_pdd(mod: types.ModuleType) -> None:
    st = mod.TaskState
    oracle = mod.FSMOracle
    ok1, msg1 = oracle.validate_sequence(
        [st.REASONING, st.DOC_RESOLUTION, st.SANDBOX_COMPUTE, st.CRITIQUE_GATE, st.MUTATION_PREPARE, st.MEMORY_PERSIST, st.SYNTHESIS],
        is_mutation_task=True,
    )
    assert ok1 is True and msg1 == "VALID_SEQUENCE"
    # Default is_mutation_task=False MUST block MUTATION_PREPARE when omitted
    assert oracle.validate_sequence([st.REASONING, st.CRITIQUE_GATE, st.MUTATION_PREPARE, st.SYNTHESIS])[0] is False
    assert oracle.validate_sequence([], is_mutation_task=False)[0] is False
    # Entry violation where sequence[0] is invalid (IDLE / CRITIQUE_GATE) while sequence[1] is valid (REASONING)
    ok_ent, msg_ent = oracle.validate_sequence([st.IDLE, st.REASONING, st.SYNTHESIS], is_mutation_task=False)
    assert ok_ent is False and "IDLE" in msg_ent
    assert oracle.validate_sequence([st.CRITIQUE_GATE, st.REASONING, st.SYNTHESIS], is_mutation_task=False)[0] is False
    assert oracle.validate_sequence([st.REASONING, st.MUTATION_PREPARE, st.SYNTHESIS], is_mutation_task=True)[0] is False
    # MEMORY_PERSIST tail boundary: mem_idx == len - 2 is allowed; mem_idx == len - 3 is rejected
    assert oracle.validate_sequence([st.REASONING, st.MEMORY_PERSIST, st.SYNTHESIS], is_mutation_task=False)[0] is True
    assert oracle.validate_sequence([st.REASONING, st.MEMORY_PERSIST, st.CRITIQUE_GATE, st.SYNTHESIS], is_mutation_task=False)[0] is False
    # Closure violation where sequence[-2] is valid (SYNTHESIS) while sequence[-1] is invalid (SANDBOX_COMPUTE)
    ok_cls, msg_cls = oracle.validate_sequence([st.REASONING, st.SYNTHESIS, st.SANDBOX_COMPUTE], is_mutation_task=False)
    assert ok_cls is False and "SANDBOX_COMPUTE" in msg_cls

    # Exact 2-decimal rounding (39.988 -> 39.99) and exact L_c == L_d == 60.0 boundary
    eq_round, margin_round, tag_round = oracle.evaluate_progress_equilibrium([], 1)
    assert eq_round is True and margin_round == 39.99 and tag_round == "HARMONIC_PROGRESS"
    eq_tie, margin_tie, tag_tie = oracle.evaluate_progress_equilibrium([st.REASONING], 5000)
    assert eq_tie is True and margin_tie == 0.0 and tag_tie == "HARMONIC_PROGRESS"
    eq_bad, margin_bad, tag_bad = oracle.evaluate_progress_equilibrium([st.DOC_RESOLUTION], 10_000)
    assert eq_bad is False and margin_bad == -50.0 and tag_bad.startswith("REGRESS")


def _oracle_compute(mod: types.ModuleType) -> None:
    gov = mod.QuotaGovernor(reserve_floor=5.0, hard_zero_overage=True)
    assert gov.evaluate_quota_governor(None, 1.0)["allowed"] is False
    assert gov.evaluate_quota_governor(None, 1.00006, hard_zero_overage=False)["estimated_cu"] == 1.0001
    ok_q = gov.evaluate_quota_governor(10.12346, 1.00002)
    assert (
        ok_q["allowed"] is True
        and ok_q["cu_remaining"] == 10.1235
        and ok_q["estimated_cu"] == 1.0
        and ok_q["projected_remaining"] == 9.1234
    )
    bad_q = gov.evaluate_quota_governor(6.12346, 2.00002)
    assert (
        bad_q["allowed"] is False
        and bad_q["cu_remaining"] == 6.1235
        and bad_q["estimated_cu"] == 2.0
        and bad_q["projected_remaining"] == 4.1234
    )
    assert gov.evaluate_quota_governor(4.0, 5.0, hard_zero_overage=False)["allowed"] is False

    dg = mod.DriveDowngradeGuard(warn_ratio=0.85, block_ratio=0.98)
    d_zero = dg.check_drive_downgrade_guard(1.5, 0.0, planned_artifact_gb=0.25)
    assert d_zero["allowed"] is False and d_zero["projected_gb"] == 1.75
    assert dg.check_drive_downgrade_guard(8.49, 10.0)["verdict"] == "PASS"
    assert dg.check_drive_downgrade_guard(8.40, 10.0, planned_artifact_gb=0.10)["verdict"] == "WARN"
    assert dg.check_drive_downgrade_guard(9.80, 10.0)["allowed"] is False

    # 1. Empty status defaults (`available=False`, `reachable=False`, `ready=False`) & blank workload/privacy normalization
    r_blank = mod.route_compute("   ", privacy_level="   ", status={}, skip_network=True)
    assert (
        r_blank["workload"] == "general"
        and r_blank["privacy_level"] == "public"
        and r_blank["ollama_reachable"] is False
        and r_blank["colab_ready"] is False
    )
    r_missing_flags = mod.route_compute(
        "train",
        estimated_vram_gb=4.0,
        status={"gpu": {"vram_total_gb": 16.0}, "colab": {"cu_remaining": 50.0}},
        skip_network=True,
    )
    assert r_missing_flags["selected_target"] == "local-cpu"
    r_small_missing = mod.route_compute(
        "embed_small",
        estimated_vram_gb=1.0,
        status={"gpu": {"vram_total_gb": 8.0}},
        skip_network=True,
    )
    assert r_small_missing["selected_target"] == "local-cpu"

    r_def = mod.route_compute(
        status={"gpu": {"available": True, "vram_total_gb": 12.0}, "colab": {"ready": True, "cu_remaining": 50.0}},
        skip_network=True,
    )
    assert r_def["selected_target"] == "local-cpu" and "CPU_FIRST_DEFAULT" in r_def["guards_triggered"]

    # 2. Heavy private sovereignty guard + exact MX350 2.0 GB boundary
    r_priv = mod.route_compute(
        "train",
        estimated_vram_gb=8.0,
        privacy_level="private",
        status={"gpu": {"available": True, "vram_total_gb": 2.0}, "colab": {"ready": True, "cu_remaining": 50.0}},
        skip_network=True,
    )
    assert r_priv["selected_target"] == "local-cpu"
    assert "PRIVACY_LOCAL_SOVEREIGNTY_GUARD" in r_priv["guards_triggered"]
    assert "MX350_VRAM_2GB_OOM_GUARD" in r_priv["guards_triggered"]

    # 3. Heavy public local-gpu sufficient (> vram_req + 0.5) vs insufficient (== vram_req + 0.5) vs prefer_local=False
    r_lgpu = mod.route_compute(
        "train",
        estimated_vram_gb=4.0,
        status={"gpu": {"available": True, "vram_total_gb": 4.51}, "colab": {"ready": True, "cu_remaining": 20.0}},
        skip_network=True,
    )
    assert r_lgpu["selected_target"] == "local-gpu" and r_lgpu["guards_triggered"] == []

    r_edge_colab = mod.route_compute(
        "train",
        estimated_vram_gb=4.0,
        status={"gpu": {"available": True, "vram_total_gb": 4.50}, "colab": {"ready": True, "cu_remaining": 20.0}},
        skip_network=True,
    )
    assert r_edge_colab["selected_target"] == "colab-gpu"

    r_pref_remote = mod.route_compute(
        "train",
        estimated_vram_gb=4.0,
        prefer_local=False,
        status={"gpu": {"available": True, "vram_total_gb": 12.0}, "colab": {"ready": True, "cu_remaining": 20.0}},
        skip_network=True,
    )
    assert r_pref_remote["selected_target"] == "colab-gpu"

    # 4. Heavy public CU zero-overage override & colab unavailable
    r_cu0 = mod.route_compute(
        "General",
        estimated_vram_gb=1.71,
        cu_remaining=0.0,
        status={"gpu": {"available": False, "vram_total_gb": 0.0}, "colab": {"ready": True, "cu_remaining": 50.0}},
        skip_network=True,
    )
    assert r_cu0["selected_target"] == "local-cpu" and "COLAB_CU_ZERO_OVERAGE_GUARD" in r_cu0["guards_triggered"]

    r_nocolab = mod.route_compute(
        "train",
        estimated_vram_gb=4.0,
        status={"gpu": {"available": False, "vram_total_gb": 0.0}, "colab": {"ready": False, "cu_remaining": 20.0}},
        skip_network=True,
    )
    assert r_nocolab["selected_target"] == "local-cpu"

    # 5. Small GPU: ollama-gpu (<= 1.7 GB), local-gpu (>= vram_req + 0.3), and CPU fallback
    r_ollama = mod.route_compute(
        "general",
        estimated_vram_gb=1.7,
        status={"gpu": {"available": False, "vram_total_gb": 2.0, "ollama_sidecar": {"reachable": True}}, "colab": {"ready": False}},
        skip_network=True,
    )
    assert r_ollama["selected_target"] == "ollama-gpu"

    r_sgpu = mod.route_compute(
        "embed_small",
        estimated_vram_gb=1.0,
        status={"gpu": {"available": True, "vram_total_gb": 1.3, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": False}},
        skip_network=True,
    )
    assert r_sgpu["selected_target"] == "local-gpu"

    r_sgpu_low = mod.route_compute(
        "embed_small",
        estimated_vram_gb=1.0,
        status={"gpu": {"available": True, "vram_total_gb": 1.29, "ollama_sidecar": {"reachable": False}}, "colab": {"ready": False}},
        skip_network=True,
    )
    assert r_sgpu_low["selected_target"] == "local-cpu" and "CPU_FIRST_FALLBACK" in r_sgpu_low["guards_triggered"]


def _oracle_fallback_py(mod: types.ModuleType) -> None:
    assert mod.sha256_hex_py(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert mod.merkle_root_py(["a", "b"]) != mod.merkle_root_py(["b", "a"])
    assert mod.kahn_toposort_py(["b", "a"], [("a", "b")]) == ["a", "b"]

    for bad_edges, expected_frag in (
        ([("unknown_src", "a")], "Unknown edge source"),
        ([("a", "unknown_dst")], "Unknown edge target"),
        ([("root", "a"), ("a", "b"), ("b", "a")], "['a', 'b']"),
    ):
        err_msg = ""
        try:
            mod.kahn_toposort_py(["root", "a", "b"], bad_edges)
        except ValueError as exc:
            err_msg = str(exc)
        assert expected_frag in err_msg and ("root" not in err_msg or "Unknown" in expected_frag)

    # Default case_insensitive=False MUST NOT match uppercase, and exact len(needle)==len(data) MUST match
    assert mod.fast_search_bytes_py(b"ALPHA", b"alpha") == []
    assert mod.fast_search_bytes_py(b"alpha", b"alpha") == [(0, 1)]
    assert mod.fast_search_bytes_py(b"", b"a") == []
    assert mod.fast_search_bytes_py(b"a", b"") == []
    assert mod.fast_search_bytes_py(b"ab", b"abc") == []
    assert mod.fast_search_bytes_py(b"alpha", b"alpha", case_insensitive=False, max_hits=0) == []
    hits = mod.fast_search_bytes_py(b"Alpha\nbeta\nALPHA", b"alpha", case_insensitive=True, max_hits=2)
    assert hits == [(0, 1), (11, 3)]

    rrf = mod.rrf_score_py([["d1", "d2"], ["d2", "d2"]], k=60)
    assert rrf[0][0] == "d2"
    assert math.isclose(rrf[0][1], (1.0 / 62.0) + (1.0 / 61.0), rel_tol=1e-12)
    assert math.isclose(rrf[1][1], 1.0 / 61.0, rel_tol=1e-12)
    bad_k = False
    try:
        mod.rrf_score_py([["d1"]], k=0)
    except ValueError:
        bad_k = True
    assert bad_k is True

    s0 = mod.palace_fsrs_py(0.0, 5.0, 3, elapsed_days=0.0, desired_retention=0.9)
    assert math.isclose(s0[0], 3.173, rel_tol=1e-6)
    s1 = mod.palace_fsrs_py(2.0, 5.0, 1, elapsed_days=2.0, desired_retention=0.9)
    s2 = mod.palace_fsrs_py(2.0, 5.0, 2, elapsed_days=2.0, desired_retention=0.9)
    s3 = mod.palace_fsrs_py(2.0, 5.0, 3, elapsed_days=2.0, desired_retention=0.9)
    s4 = mod.palace_fsrs_py(2.0, 5.0, 4, elapsed_days=2.0, desired_retention=0.9)
    assert s1[0] < s2[0] < s3[0] < s4[0] and s4[3] >= s1[3]
    # Exact d0_easy mean-reversion check on rating=3 (delta_d == 0 -> next_difficulty = w[7]*d0_easy + (1-w[7])*5.0)
    expected_d0_easy = 7.1949 - math.exp(0.5345 * 3.0) + 1.0
    expected_d3 = round(0.0046 * expected_d0_easy + (1.0 - 0.0046) * 5.0, 6)
    assert math.isclose(round(s3[1], 6), expected_d3, abs_tol=1e-5)

    bad_fsrs_calls: tuple[Callable[[], Any], ...] = (
        lambda: mod.palace_fsrs_py(2.0, 5.0, 0),
        lambda: mod.palace_fsrs_py(2.0, 5.0, 5),
        lambda: mod.palace_fsrs_py(-0.1, 5.0, 3),
        lambda: mod.palace_fsrs_py(2.0, 0.9, 3),
        lambda: mod.palace_fsrs_py(2.0, 10.1, 3),
        lambda: mod.palace_fsrs_py(2.0, 5.0, 3, elapsed_days=-0.1),
        lambda: mod.palace_fsrs_py(2.0, 5.0, 3, desired_retention=0.49),
        lambda: mod.palace_fsrs_py(2.0, 5.0, 3, desired_retention=1.0),
    )
    for bad_fsrs in bad_fsrs_calls:
        raised_fsrs = False
        try:
            bad_fsrs()
        except ValueError:
            raised_fsrs = True
        assert raised_fsrs is True


def _oracle_obs_exporter(mod: types.ModuleType) -> None:
    assert mod.neutralize_formula_cell(None) == ""
    assert mod.neutralize_formula_cell("") == ""
    assert mod.neutralize_formula_cell("=CMD()") == "'=CMD()"
    assert mod.neutralize_formula_cell("+SUM(A1)") == "'+SUM(A1)"
    assert mod.neutralize_formula_cell("-10") == "'-10"
    assert mod.neutralize_formula_cell("@IMPORT") == "'@IMPORT"
    assert mod.neutralize_formula_cell("plain_value") == "plain_value"
    assert mod.normalize_export_format("markdown") == "md"
    assert mod.normalize_export_format("ndjson") == "jsonl"
    bad_fmt = False
    try:
        mod.normalize_export_format("unsupported_xyz")
    except ValueError:
        bad_fmt = True
    assert bad_fmt is True

    rows = [
        {
            "z_note": "caf\u00e9",
            "ts_utc": "2026-12-27T00:00:00Z",
            "level": "ERROR",
            "service": "core",
            "message": "=1+1",
        }
    ]
    expected_rows_digest = hashlib.sha256(
        json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()

    with tempfile.TemporaryDirectory(prefix="tqr_mut_exp_") as tmp:
        out_file = Path(tmp) / "nested_a" / "nested_b" / "export.json"
        j_out = mod.export_records(rows, fmt="json", kind="", output_path=out_file)
        # Second write to existing parent directory exercises exist_ok=True
        j_out2 = mod.export_records(rows, fmt="json", kind="", output_path=out_file)
        assert j_out["ok"] is True and j_out2["ok"] is True and out_file.is_file()

    assert "\\u00e9" in j_out["content"]
    assert '\n  "count": 1,' in j_out["content"]
    j_doc = json.loads(j_out["content"])
    assert (
        j_doc["kind"] == "logs"
        and j_doc["format"] == "json"
        and j_doc["sha256"] == expected_rows_digest
    )
    # Verify sort_keys=True inside JSON envelope and JSONL rows
    assert j_out["content"].index('"count"') < j_out["content"].index('"records"')

    jl_out = mod.export_records(rows, fmt="jsonl", kind="audit")
    assert jl_out["ok"] is True and jl_out["content"].endswith("\n") and jl_out["content"].count("\n") == 1
    assert "\\u00e9" in jl_out["content"]
    assert jl_out["content"].index('"level"') < jl_out["content"].index('"z_note"')

    csv_out = mod.export_records(rows, fmt="csv", kind="logs")
    assert ",'=1+1," in csv_out["content"] and "\t" not in csv_out["content"]

    tsv_out = mod.export_records(rows, fmt="tsv", kind="logs")
    assert "\t'=1+1\t" in tsv_out["content"]

    txt_out = mod.export_records(rows, fmt="txt", kind="logs")
    ansi_out = mod.export_records(rows, fmt="ansi", kind="logs")
    assert "\x1b[" not in txt_out["content"] and "\x1b[" in ansi_out["content"]

    md_out = mod.export_records(rows, fmt="md", kind="audit")
    assert md_out["content"].startswith("# Observability Export (audit)") and "| ts_utc |" in md_out["content"]

    html_out = mod.export_records(rows, fmt="html", kind="logs")
    assert html_out["content"].startswith("<!DOCTYPE html>") and 'class="pill"' in html_out["content"]


def _oracle_evolution_genetics(mod: types.ModuleType) -> None:
    # Exact Fisher 1930 geometric formula & pleiotropy_dim <= 0 clamp
    p_exact = mod.fisher_adaptation_probability(1.0, 4, distance_to_optimum=2.0)
    assert math.isclose(p_exact, 0.5 * math.erfc((1.0 * 2.0) / 4.0), rel_tol=1e-12)
    p_unit = mod.fisher_adaptation_probability(1.0, 1)
    assert math.isclose(p_unit, 0.5 * math.erfc(0.5), rel_tol=1e-12)
    assert mod.fisher_adaptation_probability(1.0, 0) == p_unit
    assert mod.fisher_adaptation_probability(1.0, 2) < p_unit
    p_near = mod.fisher_adaptation_probability(0.05, 4, distance_to_optimum=1.0)
    p_far = mod.fisher_adaptation_probability(2.5, 16, distance_to_optimum=1.0)
    assert 0.0 <= p_far < p_near <= 1.0

    # Emergence (ancestral=None): empty -> NEUTRAL, populated -> ADAPTIVE_ADDITIVE
    empty_snap = mod.GenotypeSnapshot(component_id="p0", version="1.0.0")
    em_empty = mod.classify_mutation(None, empty_snap)
    assert em_empty["mutation_class"] == "NEUTRAL" and em_empty["shock_index"] == 0.0

    anc = mod.GenotypeSnapshot(
        component_id="p1",
        version="2.2.0",
        pack_protocol="harness-pack/v1.1",
        public_functions={
            "mod.keep": {"required": ["a"], "optional": ["opt1"], "has_vararg": True, "has_kwarg": True},
            "mod.drop": {"required": [], "optional": [], "has_vararg": False, "has_kwarg": False},
        },
        mcp_tools=["t1", "t2", "t3", "t4"],
        cli_commands=["c1", "c2"],
        workbench_views=[("v1", 10)],
    )
    em_pop = mod.classify_mutation(None, anc)
    assert em_pop["mutation_class"] == "ADAPTIVE_ADDITIVE" and em_pop["additive_count"] >= 7

    em_over = copy.deepcopy(empty_snap)
    em_over.max_hook_chars = 8001
    c_em_over = mod.classify_mutation(None, em_over)
    assert c_em_over["mutation_class"] == "DELETERIOUS_SALTATION" and c_em_over["shock_index"] >= 0.55

    # Exact identical genotype -> NEUTRAL; max_hook_chars 8000 allowed vs 8001 overflow
    same = copy.deepcopy(anc)
    c_same = mod.classify_mutation(anc, same)
    assert c_same["mutation_class"] == "NEUTRAL" and c_same["shock_index"] == 0.0 and c_same["hook_budget_overflow"] is False

    over_hook = copy.deepcopy(anc)
    over_hook.max_hook_chars = 8001
    c_over = mod.classify_mutation(anc, over_hook)
    assert c_over["hook_budget_overflow"] is True and c_over["mutation_class"] == "DELETERIOUS_SALTATION"

    # Additive evolution & protocol upgrade (v1 -> v1.1) vs protocol downgrade (v1.1 -> v1)
    anc_v1 = copy.deepcopy(anc)
    anc_v1.pack_protocol = "harness-pack/v1"
    cand_up = copy.deepcopy(anc)
    cand_up.pack_protocol = "harness-pack/v1.1"
    cand_up.mcp_tools = ["t1", "t2", "t3", "t4", "t5"]
    c_up = mod.classify_mutation(anc_v1, cand_up)
    assert c_up["protocol_downgrade"] is False and c_up["mutation_class"] == "ADAPTIVE_ADDITIVE"
    c_up_deps = mod.classify_mutation(anc_v1, cand_up, dependents_count=4)
    assert c_up_deps["shock_index"] > c_up["shock_index"]
    # Exact shock_index == max_shock_index boundary MUST NOT trigger DELETERIOUS_SALTATION
    c_exact_shock = mod.classify_mutation(anc_v1, cand_up, max_shock_index=float(c_up["shock_index"]))
    assert c_exact_shock["mutation_class"] != "DELETERIOUS_SALTATION"

    # Multi-surface additive change -> PLEIOTROPIC_SHIFT
    cand_pleio = copy.deepcopy(anc)
    cand_pleio.mcp_tools = [*anc.mcp_tools, "t6"]
    cand_pleio.cli_commands = [*anc.cli_commands, "c3"]
    cand_pleio.mcp_resources = ["r1"]
    cand_pleio.workbench_views = [*anc.workbench_views, ("v2", 20)]
    c_pleio = mod.classify_mutation(anc, cand_pleio, max_shock_index=0.50)
    assert c_pleio["mutation_class"] == "PLEIOTROPIC_SHIFT" and c_pleio["shock_index"] > 0.0
    assert any("pleiotropic" in r.lower() for r in c_pleio["canalization_recipes"])

    # Unparsed custom protocol string equality vs mismatch
    anc_custom = copy.deepcopy(anc)
    anc_custom.pack_protocol = "custom-wire/alpha"
    cand_custom_same = copy.deepcopy(anc_custom)
    assert mod.classify_mutation(anc_custom, cand_custom_same)["protocol_downgrade"] is False
    cand_custom_diff = copy.deepcopy(anc_custom)
    cand_custom_diff.pack_protocol = "custom-wire/beta"
    assert mod.classify_mutation(anc_custom, cand_custom_diff)["protocol_downgrade"] is True

    cand_down = copy.deepcopy(anc)
    cand_down.pack_protocol = "harness-pack/v1"
    c_down = mod.classify_mutation(anc, cand_down)
    assert c_down["protocol_downgrade"] is True and c_down["mutation_class"] == "DELETERIOUS_SALTATION"

    # Function signature breaking diffs (removed fn, added req, removed req, removed opt, removed *args/**kwargs)
    broken = mod.GenotypeSnapshot(
        component_id="p1",
        version="2.3.0",
        pack_protocol="harness-pack/v1.1",
        public_functions={
            "mod.keep": {"required": ["new_req"], "optional": [], "has_vararg": False, "has_kwarg": False},
            "mod.added": {"required": [], "optional": ["o"], "has_vararg": True, "has_kwarg": True},
        },
        mcp_tools=[],
        cli_commands=[],
        workbench_views=[],
    )
    c_brk = mod.classify_mutation(anc, broken, max_shock_index=0.10, dependents_count=3)
    assert c_brk["mutation_class"] == "DELETERIOUS_SALTATION" and c_brk["breaking_count"] >= 6

    # Epistasis: reserved hijack + pairwise MCP/CLI/view collisions vs clean pair
    peer_clash = mod.GenotypeSnapshot(
        component_id="p2",
        version="2.3.0",
        cli_commands=["c1", "doctor"],
        mcp_tools=["t1", "core_tool"],
        workbench_views=[("v1", 10)],
    )
    epi_bad = mod.analyze_epistasis(
        [same, peer_clash],
        reserved_cli=("doctor",),
        reserved_mcp_tools=("core_tool",),
    )
    assert epi_bad["passed"] is False and epi_bad["conflict_count"] >= 3 and epi_bad["policing_violation_count"] >= 2

    peer_clean = mod.GenotypeSnapshot(component_id="p3", version="2.3.0", cli_commands=["c_uniq"], mcp_tools=["t_uniq"])
    epi_ok = mod.analyze_epistasis([same, peer_clean], reserved_cli=("doctor",), reserved_mcp_tools=("core_tool",))
    assert epi_ok["passed"] is True and epi_ok["conflict_count"] == 0


def run_core_ast_mutation_suite(*, max_mutants_per_module: int = 40) -> dict[str, Any]:
    t0 = time.perf_counter()
    targets: list[tuple[str, Path, tuple[str, ...], Callable[[types.ModuleType], None]]] = [
        (
            "tqr.protocols.toon",
            CORE_SRC / "tqr" / "protocols" / "toon.py",
            ("_escape_cell", "_unescape_cell", "_is_ambiguous_string", "_encode_value", "_decode_value", "encode_toon", "decode_toon"),
            _oracle_toon,
        ),
        (
            "tqr.kernel.fsm_pdd",
            CORE_SRC / "tqr" / "kernel" / "fsm_pdd.py",
            ("validate_sequence", "evaluate_progress_equilibrium"),
            _oracle_fsm_pdd,
        ),
        (
            "tqr.bridges.compute",
            CORE_SRC / "tqr" / "bridges" / "compute.py",
            ("evaluate_quota_governor", "check_drive_downgrade_guard", "route_compute"),
            _oracle_compute,
        ),
        (
            "tqr.kernel.fallback_py",
            CORE_SRC / "tqr" / "kernel" / "fallback_py.py",
            ("kahn_toposort_py", "fast_search_bytes_py", "rrf_score_py", "palace_fsrs_py"),
            _oracle_fallback_py,
        ),
        (
            "tqr.observability.exporter",
            CORE_SRC / "tqr" / "observability" / "exporter.py",
            ("neutralize_formula_cell", "normalize_export_format", "export_records"),
            _oracle_obs_exporter,
        ),
        (
            "tqr.evolution.genetics",
            CORE_SRC / "tqr" / "evolution" / "genetics.py",
            (
                "fisher_adaptation_probability",
                "classify_mutation",
                "analyze_epistasis",
                "_diff_ancestral_genotypes",
                "_diff_single_func_signature",
                "_check_symbiont_policing",
                "_check_pairwise_symbiont_conflicts",
            ),
            _oracle_evolution_genetics,
        ),
    ]

    reports = [
        evaluate_module_mutations(mod, path, fns, oracle, max_mutants=max_mutants_per_module)
        for mod, path, fns, oracle in targets
    ]
    total_tested = sum(int(r["mutants_tested"]) for r in reports)
    total_killed = sum(int(r["killed"]) for r in reports)
    agg_ops: dict[str, dict[str, int]] = {op: {"total": 0, "killed": 0} for op in OPERATOR_CLASSES}
    for r in reports:
        for op in OPERATOR_CLASSES:
            agg_ops[op]["total"] += int(r["by_operator"][op]["total"])
            agg_ops[op]["killed"] += int(r["by_operator"][op]["killed"])

    overall_pct = round((total_killed / total_tested) * 100.0, 2) if total_tested else 100.0
    return {
        "ok": overall_pct >= 90.0,
        "engine": "ast-7op-inmemory",
        "package": "tqr-core",
        "total_mutants": total_tested,
        "killed": total_killed,
        "survived": total_tested - total_killed,
        "kill_score_pct": overall_pct,
        "min_threshold_pct": 90.0,
        "by_operator": agg_ops,
        "modules": reports,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TQR Core 7-Operator AST Mutation Runner")
    parser.add_argument("--max-per-module", type=int, default=40)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    summary = run_core_ast_mutation_suite(max_mutants_per_module=args.max_per_module)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"[CORE MUTATION] killed={summary['killed']}/{summary['total_mutants']} "
            f"({summary['kill_score_pct']}%) ok={summary['ok']}"
        )
    return 0 if bool(summary["ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
