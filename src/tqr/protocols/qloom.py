"""QLOOM/2.0 Kahn DAG sorter, Bernstein disjointness verifier, and 6-plane packet validator."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import posixpath
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from tqr.kernel import get_kernel
from tqr.protocols.gate0 import DEFAULT_MAX_HOOK_CHARS, scan_text

QLOOM_VERSION = "QLOOM/2.0"
QLOOM_PLANES: tuple[str, ...] = (
    "@pulse",
    "@loom",
    "@weave",
    "@contracts",
    "@vault",
    "@seal",
)


@dataclass(frozen=True, slots=True)
class WeaveTask:
    """Single task node in a QLOOM parallel execution weave."""

    task_id: str
    depends_on: tuple[str, ...] = ()
    read_set: frozenset[str] = frozenset()
    write_set: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class BernsteinConflict:
    """Overlap violation between two concurrent tasks in the same execution wave."""

    wave_index: int
    task_a: str
    task_b: str
    conflict_type: str
    overlapping_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class WeavePlanResult:
    """Verification outcome for a QLOOM DAG weave."""

    valid: bool
    topo_order: tuple[str, ...]
    waves: tuple[tuple[str, ...], ...]
    conflicts: tuple[BernsteinConflict, ...]
    errors: tuple[str, ...]


_GLOB_CHARS = frozenset("*?[")


def _has_glob(text: str) -> bool:
    return any(ch in _GLOB_CHARS for ch in text)


def _static_dir_prefix(norm_path: str) -> str:
    if norm_path == "/":
        return "/"
    rooted = norm_path.startswith("/")
    parts = [p for p in norm_path.split("/") if p]
    static_parts: list[str] = []
    for part in parts:
        if _has_glob(part):
            break
        static_parts.append(part)
    if not static_parts:
        return "/" if rooted else ""
    joined = "/".join(static_parts)
    return f"/{joined}" if rooted else joined


def _glob_matches_path(glob_pat: str, target: str) -> bool:
    if fnmatch.fnmatchcase(target, glob_pat):
        return True
    if "**" in glob_pat:
        collapsed = glob_pat.replace("/**/", "/")
        if fnmatch.fnmatchcase(target, collapsed):
            return True
        if glob_pat.endswith("/**"):
            base = glob_pat[:-3]
            if not base or target == base or target.startswith(f"{base}/"):
                return True
    return False


def _normalize_scope_path(path_text: str) -> str:
    cleaned = path_text.strip().replace("\\", "/")
    if not cleaned:
        return ""
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    if cleaned == "/":
        return "/"
    rooted = cleaned.startswith("/")
    depth = 0
    for seg in cleaned.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            depth -= 1
            if depth < 0:
                raise ValueError(f"Scope path escapes root via '..': {path_text!r}")
        else:
            depth += 1
    norm = posixpath.normpath(cleaned)
    if not rooted:
        if norm == ".." or norm.startswith("../"):
            raise ValueError(f"Scope path escapes root via '..': {path_text!r}")
        if norm == ".":
            return "."
    return norm.rstrip("/") if norm != "/" else "/"


def _paths_overlap(a: str, b: str) -> bool:
    na = _normalize_scope_path(a)
    nb = _normalize_scope_path(b)
    if not na or not nb:
        return False
    if na == nb or na == "." or nb == "." or na == "/" or nb == "/":
        return True
    if na.startswith(f"{nb}/") or nb.startswith(f"{na}/"):
        return True
    ga = _has_glob(na)
    gb = _has_glob(nb)
    if ga and not gb:
        if _glob_matches_path(na, nb):
            return True
        pa = _static_dir_prefix(na)
        return not pa or pa == nb or pa.startswith(f"{nb}/")
    if gb and not ga:
        if _glob_matches_path(nb, na):
            return True
        pb = _static_dir_prefix(nb)
        return not pb or pb == na or pb.startswith(f"{na}/")
    if ga and gb:
        pa = _static_dir_prefix(na)
        pb = _static_dir_prefix(nb)
        if not pa or not pb or pa == pb:
            return True
        return pa.startswith(f"{pb}/") or pb.startswith(f"{pa}/")
    return False


def _overlapping_entries(left: frozenset[str], right: frozenset[str]) -> tuple[str, ...]:
    overlaps: set[str] = set()
    for a in left:
        for b in right:
            if _paths_overlap(a, b):
                overlaps.add(a if len(a) <= len(b) else b)
    return tuple(sorted(overlaps))


def topological_sort(
    nodes: Sequence[str], edges: Sequence[tuple[str, str]]
) -> list[str]:
    """Run deterministic Kahn DAG topological sort via active dual-kernel."""
    return get_kernel().kahn_toposort(nodes, edges)


def _strict_ancestors(norm_path: str) -> list[str]:
    """Return strict directory ancestor prefixes of a non-root normalized path."""
    if not norm_path or norm_path in (".", "/"):
        return []
    rooted = norm_path.startswith("/")
    parts = [p for p in norm_path.split("/") if p]
    if len(parts) <= 1:
        return []
    ancestors: list[str] = []
    prefix = ""
    for part in parts[:-1]:
        prefix = f"{prefix}/{part}" if (prefix or rooted) else part
        ancestors.append(prefix)
    return ancestors


@dataclass(frozen=True, slots=True)
class _NormEntry:
    raw: str
    norm: str
    is_glob: bool
    is_root: bool
    static_prefix: str


@dataclass(frozen=True, slots=True)
class _NormScopeSet:
    entries: tuple[_NormEntry, ...]
    exact_norms: frozenset[str]
    has_glob_or_root: bool


def _prepare_scope_set(raw_set: frozenset[str]) -> _NormScopeSet:
    entries: list[_NormEntry] = []
    exact_norms: set[str] = set()
    has_glob_or_root = False
    for raw in raw_set:
        norm = _normalize_scope_path(raw)
        if not norm:
            continue
        is_root = norm in (".", "/")
        is_glob = False if is_root else _has_glob(norm)
        static_prefix = _static_dir_prefix(norm) if is_glob else norm
        if is_root or is_glob:
            has_glob_or_root = True
        else:
            exact_norms.add(norm)
        entries.append(
            _NormEntry(
                raw=raw,
                norm=norm,
                is_glob=is_glob,
                is_root=is_root,
                static_prefix=static_prefix,
            )
        )
    return _NormScopeSet(
        entries=tuple(entries),
        exact_norms=frozenset(exact_norms),
        has_glob_or_root=has_glob_or_root,
    )


def _norm_entries_overlap(a: _NormEntry, b: _NormEntry) -> bool:
    na = a.norm
    nb = b.norm
    if na == nb or a.is_root or b.is_root:
        return True
    if na.startswith(f"{nb}/") or nb.startswith(f"{na}/"):
        return True
    if a.is_glob and not b.is_glob:
        if _glob_matches_path(na, nb):
            return True
        pa = a.static_prefix
        return not pa or pa == nb or pa.startswith(f"{nb}/")
    if b.is_glob and not a.is_glob:
        if _glob_matches_path(nb, na):
            return True
        pb = b.static_prefix
        return not pb or pb == na or pb.startswith(f"{na}/")
    if a.is_glob and b.is_glob:
        pa = a.static_prefix
        pb = b.static_prefix
        if not pa or not pb or pa == pb:
            return True
        return pa.startswith(f"{pb}/") or pb.startswith(f"{pa}/")
    return False


def _overlapping_norm_entries(left: _NormScopeSet, right: _NormScopeSet) -> tuple[str, ...]:
    if not left.entries or not right.entries:
        return ()
    overlaps: set[str] = set()
    for a in left.entries:
        for b in right.entries:
            if _norm_entries_overlap(a, b):
                overlaps.add(a.raw if len(a.raw) <= len(b.raw) else b.raw)
    return tuple(sorted(overlaps))


def _index_scope_sets(
    scopes: Sequence[_NormScopeSet],
) -> tuple[dict[str, list[int]], dict[str, list[int]], list[int], list[int]]:
    exact_idx: dict[str, list[int]] = {}
    under_idx: dict[str, list[int]] = {}
    glob_or_root_tasks: list[int] = []
    nonempty_tasks: list[int] = []
    for idx, sc in enumerate(scopes):
        if not sc.entries:
            continue
        nonempty_tasks.append(idx)
        if sc.has_glob_or_root:
            glob_or_root_tasks.append(idx)
        for norm in sc.exact_norms:
            exact_idx.setdefault(norm, []).append(idx)
            for anc in _strict_ancestors(norm):
                under_idx.setdefault(anc, []).append(idx)
    return exact_idx, under_idx, glob_or_root_tasks, nonempty_tasks


def _candidate_partners(
    idx: int,
    scope: _NormScopeSet,
    exact_idx: dict[str, list[int]],
    under_idx: dict[str, list[int]],
    glob_or_root_tasks: list[int],
    nonempty_tasks: list[int],
) -> set[int]:
    if not scope.entries:
        return set()
    if scope.has_glob_or_root:
        return {j for j in nonempty_tasks if j > idx}
    candidates: set[int] = {j for j in glob_or_root_tasks if j > idx}
    for norm in scope.exact_norms:
        for j in exact_idx.get(norm, ()):
            if j > idx:
                candidates.add(j)
        for j in under_idx.get(norm, ()):
            if j > idx:
                candidates.add(j)
        for anc in _strict_ancestors(norm):
            for j in exact_idx.get(anc, ()):
                if j > idx:
                    candidates.add(j)
    return candidates


def check_bernstein_disjoint(
    tasks: Sequence[WeaveTask], *, wave_index: int = 0
) -> list[BernsteinConflict]:
    """Verify Bernstein conditions across concurrent tasks: W_i ∩ W_j = ∅, W_i ∩ R_j = ∅, R_i ∩ W_j = ∅."""
    ordered = sorted(tasks, key=lambda t: t.task_id)
    count = len(ordered)
    if count < 2:
        # Still validate paths on single task if any are malformed
        for t in ordered:
            _prepare_scope_set(t.write_set)
            _prepare_scope_set(t.read_set)
        return []

    write_scopes = [_prepare_scope_set(t.write_set) for t in ordered]
    read_scopes = [_prepare_scope_set(t.read_set) for t in ordered]

    w_exact, w_under, w_glob, w_nonempty = _index_scope_sets(write_scopes)
    r_exact, r_under, r_glob, r_nonempty = _index_scope_sets(read_scopes)

    conflicts: list[BernsteinConflict] = []
    for i in range(count):
        w_i = write_scopes[i]
        r_i = read_scopes[i]
        cand_ww = _candidate_partners(i, w_i, w_exact, w_under, w_glob, w_nonempty)
        cand_wr = _candidate_partners(i, w_i, r_exact, r_under, r_glob, r_nonempty)
        cand_rw = _candidate_partners(i, r_i, w_exact, w_under, w_glob, w_nonempty)

        all_partners = cand_ww | cand_wr | cand_rw
        if not all_partners:
            continue

        task_a_id = ordered[i].task_id
        for j in sorted(all_partners):
            task_b_id = ordered[j].task_id
            if j in cand_ww:
                ww = _overlapping_norm_entries(w_i, write_scopes[j])
                if ww:
                    conflicts.append(
                        BernsteinConflict(
                            wave_index=wave_index,
                            task_a=task_a_id,
                            task_b=task_b_id,
                            conflict_type="write_write",
                            overlapping_paths=ww,
                        )
                    )
            if j in cand_wr:
                wr = _overlapping_norm_entries(w_i, read_scopes[j])
                if wr:
                    conflicts.append(
                        BernsteinConflict(
                            wave_index=wave_index,
                            task_a=task_a_id,
                            task_b=task_b_id,
                            conflict_type="write_read",
                            overlapping_paths=wr,
                        )
                    )
            if j in cand_rw:
                rw = _overlapping_norm_entries(r_i, write_scopes[j])
                if rw:
                    conflicts.append(
                        BernsteinConflict(
                            wave_index=wave_index,
                            task_a=task_a_id,
                            task_b=task_b_id,
                            conflict_type="read_write",
                            overlapping_paths=rw,
                        )
                    )
    return conflicts


def verify_weave(tasks: Sequence[WeaveTask]) -> WeavePlanResult:
    """Validate DAG acyclicity via Kahn sort and Bernstein disjointness per execution wave."""
    errors: list[str] = []
    task_map: dict[str, WeaveTask] = {}
    for task in tasks:
        if task.task_id in task_map:
            errors.append(f"Duplicate task_id in weave: {task.task_id!r}")
        task_map[task.task_id] = task

    nodes = [task.task_id for task in tasks]
    edges: list[tuple[str, str]] = []
    for task in tasks:
        for dep in task.depends_on:
            if dep not in task_map:
                errors.append(f"Task {task.task_id!r} depends on unknown task {dep!r}")
            else:
                edges.append((dep, task.task_id))
        for raw_scope in sorted(task.read_set | task.write_set):
            try:
                _normalize_scope_path(raw_scope)
            except ValueError as exc:
                errors.append(f"Task {task.task_id!r}: {exc}")

    if errors:
        return WeavePlanResult(
            valid=False,
            topo_order=(),
            waves=(),
            conflicts=(),
            errors=tuple(errors),
        )

    try:
        topo = topological_sort(nodes, edges)
    except ValueError as exc:
        return WeavePlanResult(
            valid=False,
            topo_order=(),
            waves=(),
            conflicts=(),
            errors=(str(exc),),
        )

    # Compute earliest execution wave index for each node in topological order.
    wave_level: dict[str, int] = {}
    for task_id in topo:
        deps = task_map[task_id].depends_on
        wave_level[task_id] = 0 if not deps else max(wave_level[d] for d in deps) + 1

    max_wave = max(wave_level.values(), default=-1)
    grouped_waves: list[tuple[str, ...]] = []
    all_conflicts: list[BernsteinConflict] = []
    for w_idx in range(max_wave + 1):
        wave_ids = tuple(sorted(tid for tid, lvl in wave_level.items() if lvl == w_idx))
        grouped_waves.append(wave_ids)
        wave_tasks = [task_map[tid] for tid in wave_ids]
        all_conflicts.extend(check_bernstein_disjoint(wave_tasks, wave_index=w_idx))

    return WeavePlanResult(
        valid=len(all_conflicts) == 0,
        topo_order=tuple(topo),
        waves=tuple(grouped_waves),
        conflicts=tuple(all_conflicts),
        errors=(),
    )


# ---------------------------------------------------------------------------
# QLOOM/2.0 6-Plane State Packet Verification & L4->L0 Context Projection
# ---------------------------------------------------------------------------


def compute_qloom_seal(packet: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 knot seal over all non-@seal planes of a QLOOM/2.0 packet."""
    body = {k: v for k, v in packet.items() if k != "@seal"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def seal_qloom_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of a QLOOM/2.0 packet sealed with its deterministic SHA-256 knot digest."""
    out = dict(packet)
    out.setdefault("version", QLOOM_VERSION)
    digest = compute_qloom_seal(out)
    out["@seal"] = {"algorithm": "sha256", "sha256": digest, "knot": digest[:16]}
    return out


def project_qloom_level(packet: Mapping[str, Any], *, level: str = "L0") -> dict[str, Any]:
    """Project a QLOOM/2.0 packet to progressive disclosure level L4..L0."""
    lvl = level.strip().upper()
    if lvl not in {"L0", "L1", "L2", "L3", "L4"}:
        raise ValueError(f"Unsupported QLOOM projection level {level!r}; expected L0..L4.")
    keep_by_level: dict[str, tuple[str, ...]] = {
        "L0": ("version", "@pulse", "@seal"),
        "L1": ("version", "@pulse", "@contracts", "@seal"),
        "L2": ("version", "@pulse", "@weave", "@contracts", "@seal"),
        "L3": ("version", "@pulse", "@loom", "@weave", "@contracts", "@seal"),
        "L4": ("version", "@pulse", "@loom", "@weave", "@contracts", "@vault", "@seal"),
    }
    projected = {k: packet[k] for k in keep_by_level[lvl] if k in packet}
    projected["projection_level"] = lvl
    return projected


def verify_qloom_packet(
    packet_or_text: Mapping[str, Any] | str,
    *,
    max_wire_chars: int = DEFAULT_MAX_HOOK_CHARS,
    allow_loopback: bool = True,
) -> dict[str, Any]:
    """Verify QLOOM/2.0 packet seal, Gate-0 safety, Bernstein @weave DAG, and wire ceiling."""
    findings: list[dict[str, Any]] = []
    if isinstance(packet_or_text, str):
        raw_text = packet_or_text
        try:
            parsed = json.loads(packet_or_text)
        except json.JSONDecodeError as exc:
            return {
                "valid": False,
                "version": QLOOM_VERSION,
                "wire_chars": len(raw_text),
                "findings": [
                    {
                        "law": "LAW_00_SYNTAX",
                        "severity": "error",
                        "message": f"Invalid QLOOM JSON packet: {exc}",
                    }
                ],
                "errors": [f"Invalid QLOOM JSON packet: {exc}"],
            }
        if not isinstance(parsed, Mapping):
            return {
                "valid": False,
                "version": QLOOM_VERSION,
                "wire_chars": len(raw_text),
                "findings": [
                    {
                        "law": "LAW_00_SYNTAX",
                        "severity": "error",
                        "message": "QLOOM packet root must be an object.",
                    }
                ],
                "errors": ["QLOOM packet root must be an object."],
            }
        packet: Mapping[str, Any] = parsed
    else:
        packet = packet_or_text
        raw_text = json.dumps(packet, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    wire_chars = len(raw_text)

    # LAW_01_KNOT_SEAL: verify cryptographic seal when present
    seal = packet.get("@seal")
    if isinstance(seal, Mapping) and seal.get("sha256"):
        expected = compute_qloom_seal(packet)
        actual = str(seal.get("sha256", "")).strip().lower()
        if not hmac.compare_digest(expected, actual):
            findings.append(
                {
                    "law": "LAW_01_KNOT_SEAL",
                    "severity": "error",
                    "message": "QLOOM @seal SHA-256 digest mismatch.",
                }
            )

    # LAW_02_GATE0: verify zero secrets/BiDi/CWE-78 in non-vault active planes
    active_blob = json.dumps(
        {k: v for k, v in packet.items() if k != "@vault"},
        sort_keys=True,
        ensure_ascii=True,
    )
    for hit in scan_text(active_blob, allow_loopback=allow_loopback):
        findings.append(
            {
                "law": "LAW_02_GATE0",
                "severity": "error",
                "message": f"[{hit.rule_id}] {hit.message}",
            }
        )

    # LAW_03_BERNSTEIN_WEAVE: verify @weave tasks if present
    weave_plane = packet.get("@weave")
    raw_tasks: list[Any] = []
    if isinstance(weave_plane, Mapping) and isinstance(weave_plane.get("tasks"), list):
        raw_tasks = weave_plane["tasks"]
    elif isinstance(weave_plane, list):
        raw_tasks = weave_plane
    if raw_tasks:
        tasks = [
            WeaveTask(
                task_id=str(item.get("task_id") or item.get("id") or f"task-{idx}"),
                depends_on=tuple(str(d) for d in item.get("depends_on", [])),
                read_set=frozenset(str(r) for r in item.get("read_set", [])),
                write_set=frozenset(str(w) for w in item.get("write_set", [])),
            )
            for idx, item in enumerate(raw_tasks, start=1)
            if isinstance(item, Mapping)
        ]
        weave_res = verify_weave(tasks)
        if not weave_res.valid:
            for err in weave_res.errors:
                findings.append(
                    {"law": "LAW_03_BERNSTEIN_WEAVE", "severity": "error", "message": err}
                )
            for conflict in weave_res.conflicts:
                findings.append(
                    {
                        "law": "LAW_03_BERNSTEIN_WEAVE",
                        "severity": "error",
                        "message": (
                            f"Wave {conflict.wave_index} {conflict.conflict_type} conflict "
                            f"between {conflict.task_a} and {conflict.task_b}: "
                            f"{list(conflict.overlapping_paths)}"
                        ),
                    }
                )

    # LAW_07_CEILING: enforce hook/wire character budget
    if wire_chars > max_wire_chars:
        findings.append(
            {
                "law": "LAW_07_CEILING",
                "severity": "error",
                "message": f"QLOOM packet size ({wire_chars} chars) exceeds ceiling ({max_wire_chars}).",
            }
        )

    errors = [str(f["message"]) for f in findings if f.get("severity") == "error"]
    return {
        "valid": len(errors) == 0,
        "version": str(packet.get("version") or QLOOM_VERSION),
        "wire_chars": wire_chars,
        "max_wire_chars": max_wire_chars,
        "finding_count": len(findings),
        "findings": findings,
        "errors": errors,
    }
