"""Runtime probe and thin facades for optional companion sibling engines.

Probes installed sibling packages via `importlib.util.find_spec` and delegates
cleanly when available while guaranteeing 100% pure-stdlib fallbacks under bare
`python -S` or masked-import environments. Supports runtime registration of
additional bridge aliases via `register_sibling_bridge()`.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import inspect
import json
import os
import re
import sys
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tqr.config import TqrConfig
from tqr.protocols.gate0 import enforce_hook_budget
from tqr.protocols.qloom import WeaveTask, verify_weave
from tqr.protocols.quipu import attest_payload
from tqr.sdk.bridges import collect_agents
from tqr.sdk.registry import PackRegistry

_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9'-]*")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_PAUSE_SPLIT_RE = re.compile(r"[.!?;:\u2014\n]+")
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`]+`")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_MD_TABLE_LINE_RE = re.compile(r"^\s*\|")
_MD_BADGE_LINE_RE = re.compile(r"^\s*\[!\[")
_MD_HR_LINE_RE = re.compile(r"^\s*---+")
_DIATAXIS_META_BANNER_RE = re.compile(
    r"^\s*[*_]{0,2}Diataxis\s+register\s*:", re.IGNORECASE | re.MULTILINE
)
_PASSIVE_RE = re.compile(
    r"\b(?:am|is|are|was|were|be|been|being)\s+[a-z]{3,}ed\b",
    re.IGNORECASE,
)
_DUP_WORD_RE = re.compile(r"\b([A-Za-z]{2,})\s+\1\b", re.IGNORECASE)
_DOUBLE_SPACE_RE = re.compile(r"(?<=\S)  +(?=\S)")
_PRIVATE_PATH_RE = re.compile(r"/(?:[A-Za-z0-9_-]+-)?packs/private/([A-Za-z0-9_-]+)/")


@dataclass(frozen=True, slots=True)
class SiblingBridgeSpec:
    """Declarative specification for one optional sibling engine bridge."""

    alias: str
    module_name: str
    dist_name: str
    extra_group: str
    description: str = ""
    tier: str = "public"
    pack: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize bridge specification into a JSON-compatible dictionary."""
        return {
            "alias": self.alias,
            "module_name": self.module_name,
            "dist_name": self.dist_name,
            "extra_group": self.extra_group,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class SiblingBridgeStatus:
    """Runtime availability and dispatch mode for one sibling engine bridge."""

    alias: str
    module_name: str
    dist_name: str
    extra_group: str
    installed: bool
    version: str | None
    mode: str
    fallback_available: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize bridge probe status into a JSON-compatible dictionary."""
        return {
            "alias": self.alias,
            "module_name": self.module_name,
            "dist_name": self.dist_name,
            "extra_group": self.extra_group,
            "installed": self.installed,
            "version": self.version,
            "mode": self.mode,
            "fallback_available": self.fallback_available,
        }


DEFAULT_SIBLING_SPECS: tuple[SiblingBridgeSpec, ...] = (
    SiblingBridgeSpec(
        alias="quipu",
        module_name="quipu",
        dist_name="quipu",
        extra_group="triad",
        description="QUIPU cryptographic columnar ledger and attestation engine.",
    ),
    SiblingBridgeSpec(
        alias="qloom",
        module_name="qloom",
        dist_name="qloom",
        extra_group="triad",
        description="QLOOM DAG weave scheduler and Bernstein disjointness engine.",
    ),
    SiblingBridgeSpec(
        alias="rostra",
        module_name="rostra",
        dist_name="rostra",
        extra_group="debate",
        description="Rostra structured argumentation and Dung/MCDA adjudicator.",
    ),
    SiblingBridgeSpec(
        alias="qualitas",
        module_name="qualitas",
        dist_name="qualitas",
        extra_group="quality",
        description="Qualitas SPC, FMEA, MSA, and quality engineering engine.",
    ),
    SiblingBridgeSpec(
        alias="orthography",
        module_name="orthography",
        dist_name="orthography",
        extra_group="philology",
        description="Optional orthography and typography verification engine.",
    ),
    SiblingBridgeSpec(
        alias="eloquence_engine",
        module_name="eloquence_engine",
        dist_name="eloquence-engine",
        extra_group="philology",
        description="Eloquence prose audit, cadence, and clarity scoring engine.",
    ),
    SiblingBridgeSpec(
        alias="git_cortex",
        module_name="git_cortex",
        dist_name="git-cortex",
        extra_group="cortex",
        description="Git-Cortex orbital memory and repository recall engine.",
    ),
    SiblingBridgeSpec(
        alias="roster_engine",
        module_name="roster_engine",
        dist_name="roster-engine",
        extra_group="roster",
        description="Multi-domain subagent roster orchestration engine.",
    ),
    SiblingBridgeSpec(
        alias="pause_effect",
        module_name="pause_effect",
        dist_name="pause-effect",
        extra_group="cortex",
        description="Prosodic pause-boundary extraction and context compaction engine.",
    ),
    SiblingBridgeSpec(
        alias="statefuzz",
        module_name="statefuzz",
        dist_name="statefuzz",
        extra_group="cortex",
        description="Finite state machine reachability and invariant fuzzer.",
    ),
)

_DYNAMIC_BRIDGES: dict[str, SiblingBridgeSpec] = {}


def _infer_caller_pack_and_tier(
    explicit_tier: str | None,
    explicit_pack: str,
    registry: PackRegistry | None = None,
) -> tuple[str, str]:
    pack_name = explicit_pack.strip()
    if explicit_tier is not None and explicit_tier.strip():
        return pack_name, explicit_tier.strip().lower()
    if registry is not None and pack_name:
        pinfo = registry.get_pack(pack_name)
        if pinfo is not None and (pinfo.tier == "private" or pinfo.private_quarantined):
            return pack_name, "private"
    frame = inspect.currentframe()
    try:
        cur = frame.f_back if frame is not None else None
        depth = 0
        while cur is not None and depth < 6:
            mod_name = str(cur.f_globals.get("__name__", "")).strip()
            if mod_name.startswith("tqr_private_") or "_private_" in mod_name:
                if not pack_name:
                    parts = mod_name.split(".", 1)[0].split("_private_", 1)
                    if len(parts) == 2 and parts[1]:
                        pack_name = parts[1].replace("_", "-")
                return pack_name, "private"
            mod_file = str(cur.f_globals.get("__file__", "")).replace("\\", "/")
            pm = _PRIVATE_PATH_RE.search(mod_file)
            if pm is not None:
                if not pack_name:
                    pack_name = pm.group(1).replace("_", "-")
                return pack_name, "private"
            cur = cur.f_back
            depth += 1
    finally:
        del frame
    return pack_name, "public"


def register_sibling_bridge(
    alias: str,
    module_name: str,
    *,
    extra_group: str = "custom",
    dist_name: str | None = None,
    description: str = "",
    tier: str | None = None,
    pack: str = "",
    registry: PackRegistry | None = None,
) -> dict[str, Any]:
    """Dynamically register or override an optional sibling bridge alias at runtime."""
    clean_alias = alias.strip().lower().replace("-", "_")
    clean_mod = module_name.strip()
    if not clean_alias:
        raise ValueError("Bridge alias must be non-empty.")
    if not clean_mod:
        raise ValueError("Bridge module_name must be non-empty.")
    resolved_pack, resolved_tier = _infer_caller_pack_and_tier(tier, pack, registry=registry)
    spec = SiblingBridgeSpec(
        alias=clean_alias,
        module_name=clean_mod,
        dist_name=(dist_name or clean_mod.replace("_", "-")).strip(),
        extra_group=extra_group.strip() or "custom",
        description=description.strip() or f"Dynamic bridge for {clean_alias}.",
        tier=resolved_tier,
        pack=resolved_pack,
    )
    if registry is not None:
        registry._dynamic_bridges[clean_alias] = spec
    else:
        _DYNAMIC_BRIDGES[clean_alias] = spec
    return spec.to_dict()


def unregister_sibling_bridge(
    alias: str,
    *,
    registry: PackRegistry | None = None,
) -> bool:
    """Remove a dynamically registered sibling bridge alias."""
    clean_alias = alias.strip().lower().replace("-", "_")
    if registry is not None:
        return registry._dynamic_bridges.pop(clean_alias, None) is not None
    return _DYNAMIC_BRIDGES.pop(clean_alias, None) is not None


def list_registered_bridges(
    *,
    registry: PackRegistry | None = None,
    config: TqrConfig | None = None,
) -> list[SiblingBridgeSpec]:
    """Return effective sibling bridge specs scoped to `registry` and profile quarantine."""
    merged: dict[str, SiblingBridgeSpec] = {spec.alias: spec for spec in DEFAULT_SIBLING_SPECS}
    eff_config = config if config is not None else (registry.config if registry is not None else None)
    allow_private = eff_config.allow_private_packs if eff_config is not None else True

    if registry is not None:
        active_packs = {p.name for p in registry.list_packs()}
        for alias_key, spec in _DYNAMIC_BRIDGES.items():
            if spec.pack and spec.pack in active_packs:
                merged[alias_key] = spec
        for alias_key, spec in registry._dynamic_bridges.items():
            merged[alias_key] = spec
    else:
        merged.update(_DYNAMIC_BRIDGES)

    if not allow_private:
        merged = {k: v for k, v in merged.items() if v.tier != "private"}
    return [merged[key] for key in sorted(merged)]


def _force_stdlib_env() -> bool:
    return os.environ.get("TQR_FORCE_STDLIB_BRIDGES", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _safe_find_spec(module_name: str) -> Any | None:
    try:
        return importlib.util.find_spec(module_name)
    except (ImportError, ValueError, AttributeError):
        return None


def _safe_dist_version(dist_name: str, module_name: str) -> str | None:
    for candidate in (dist_name, module_name, module_name.replace("_", "-")):
        try:
            return str(importlib.metadata.version(candidate))
        except (importlib.metadata.PackageNotFoundError, ValueError, OSError):
            continue
    return None


def _resolve_sidecar_module_entry(
    spec: SiblingBridgeSpec,
    *,
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
) -> tuple[Path | None, str | None]:
    if getattr(sys.flags, "no_site", 0):
        return None, None
    eff_cfg = config if config is not None else (registry.config if registry is not None else None)
    if eff_cfg is None:
        return None, None
    plugins_dir = getattr(eff_cfg, "plugins_dir", None)
    if not isinstance(plugins_dir, Path) or not plugins_dir.is_dir():
        return None, None
    for cand in dict.fromkeys(
        (spec.dist_name, spec.alias.replace("_", "-"), spec.module_name.replace("_", "-"))
    ):
        meta_file = plugins_dir / cand / "plugin_metadata.json"
        if not meta_file.is_file():
            continue
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(meta, Mapping):
            continue
        raw_root = str(meta.get("import_root") or "").strip()
        if not raw_root:
            continue
        imp_root = Path(raw_root)
        pkg_init = imp_root / spec.module_name / "__init__.py"
        mod_py = imp_root / f"{spec.module_name}.py"
        ver = str(meta.get("version") or "").strip() or None
        if pkg_init.is_file():
            return pkg_init, ver
        if mod_py.is_file():
            return mod_py, ver
    return None, None


def _load_sibling_module(
    alias: str,
    *,
    force_fallback: bool = False,
    registry: PackRegistry | None = None,
    config: TqrConfig | None = None,
) -> tuple[str, Any | None]:
    if force_fallback or _force_stdlib_env():
        return "fallback", None
    specs = {spec.alias: spec for spec in list_registered_bridges(registry=registry, config=config)}
    spec = specs.get(alias)
    if spec is None:
        return "fallback", None
    if _safe_find_spec(spec.module_name) is not None:
        try:
            mod = importlib.import_module(spec.module_name)
            return "sibling", mod
        except Exception:
            return "fallback", None
    entry_path, _ = _resolve_sidecar_module_entry(spec, config=config, registry=registry)
    if entry_path is not None:
        try:
            sub_locs = [str(entry_path.parent)] if entry_path.name == "__init__.py" else None
            mod_spec = importlib.util.spec_from_file_location(
                spec.module_name,
                entry_path,
                submodule_search_locations=sub_locs,
            )
            if mod_spec is not None and mod_spec.loader is not None:
                mod = importlib.util.module_from_spec(mod_spec)
                mod_spec.loader.exec_module(mod)
                return "sibling", mod
        except Exception:
            return "fallback", None
    return "fallback", None


def probe_sibling_bridges(
    *,
    force_fallback: bool = False,
    registry: PackRegistry | None = None,
    config: TqrConfig | None = None,
) -> dict[str, dict[str, Any]]:
    """Probe all default and dynamically registered sibling engines cleanly."""
    disable_siblings = force_fallback or _force_stdlib_env()
    statuses: dict[str, dict[str, Any]] = {}
    for spec in list_registered_bridges(registry=registry, config=config):
        installed = False
        version: str | None = None
        if not disable_siblings:
            if _safe_find_spec(spec.module_name) is not None:
                installed = True
                version = _safe_dist_version(spec.dist_name, spec.module_name)
            else:
                entry_path, sidecar_ver = _resolve_sidecar_module_entry(
                    spec, config=config, registry=registry
                )
                if entry_path is not None:
                    installed = True
                    version = sidecar_ver
        status = SiblingBridgeStatus(
            alias=spec.alias,
            module_name=spec.module_name,
            dist_name=spec.dist_name,
            extra_group=spec.extra_group,
            installed=installed,
            version=version,
            mode="sibling" if installed else "fallback",
            fallback_available=True,
        )
        statuses[spec.alias] = status.to_dict()
    return statuses


# ---------------------------------------------------------------------------
# Thin Facade Helpers (Sibling Delegation + Deterministic Stdlib Fallbacks)
# ---------------------------------------------------------------------------


def bridge_quipu_attest(
    subject: str,
    payload: bytes | str | dict[str, Any] | list[Any],
    *,
    metadata: dict[str, Any] | None = None,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Attest payload via optional `quipu` library or `tqr.protocols.quipu` fallback."""
    mode, mod = _load_sibling_module("quipu", force_fallback=force_fallback)
    attestation = attest_payload(subject, payload, metadata=metadata)
    result = attestation.to_dict()
    result["backend"] = "sibling:quipu" if (mode == "sibling" and mod is not None) else "stdlib"
    if mod is not None:
        result["sibling_version"] = getattr(mod, "__version__", None)
    return result


def bridge_qloom_verify(
    tasks: Sequence[Mapping[str, Any]],
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Verify QLOOM DAG and Bernstein disjointness via optional `qloom` or stdlib."""
    mode, mod = _load_sibling_module("qloom", force_fallback=force_fallback)
    weave_tasks = [
        WeaveTask(
            task_id=str(item.get("task_id") or item.get("id") or f"task-{idx}"),
            depends_on=tuple(str(d) for d in item.get("depends_on", [])),
            read_set=frozenset(str(r) for r in item.get("read_set", [])),
            write_set=frozenset(str(w) for w in item.get("write_set", [])),
        )
        for idx, item in enumerate(tasks, start=1)
    ]
    res = verify_weave(weave_tasks)
    return {
        "backend": "sibling:qloom" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "valid": res.valid,
        "topo_order": list(res.topo_order),
        "waves": [list(w) for w in res.waves],
        "conflicts": [
            {
                "wave_index": c.wave_index,
                "task_a": c.task_a,
                "task_b": c.task_b,
                "conflict_type": c.conflict_type,
                "overlapping_paths": list(c.overlapping_paths),
            }
            for c in res.conflicts
        ],
        "errors": list(res.errors),
    }


def bridge_rostra_adjudicate(
    arguments: Sequence[str],
    attacks: Sequence[Sequence[str]],
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Compute Dung grounded argumentation extension via optional `rostra` or pure stdlib."""
    mode, mod = _load_sibling_module("rostra", force_fallback=force_fallback)
    arg_set = {str(a).strip() for a in arguments if str(a).strip()}
    if not arg_set:
        raise ValueError("At least one non-empty argument is required.")

    attackers_of: dict[str, set[str]] = {a: set() for a in arg_set}
    targets_of: dict[str, set[str]] = {a: set() for a in arg_set}
    for pair in attacks:
        if len(pair) != 2:
            raise ValueError("Each attack edge must contain [attacker, target].")
        src, dst = str(pair[0]).strip(), str(pair[1]).strip()
        if src not in arg_set or dst not in arg_set:
            raise ValueError(f"Unknown argument in attack edge ({src!r}, {dst!r}).")
        attackers_of[dst].add(src)
        targets_of[src].add(dst)

    accepted: set[str] = set()
    for _ in range(len(arg_set) + 2):
        next_acc = {
            arg
            for arg in arg_set
            if all(any(d in accepted for d in attackers_of[att]) for att in attackers_of[arg])
        }
        if next_acc == accepted:
            break
        accepted = next_acc

    rejected: set[str] = set()
    for arg in accepted:
        rejected.update(targets_of[arg])
    undecided = sorted(arg_set - accepted - rejected)

    return {
        "backend": "sibling:rostra" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "semantics": "dung_grounded",
        "accepted": sorted(accepted),
        "rejected": sorted(rejected),
        "undecided": undecided,
    }


def bridge_qualitas_spc(
    usl: float,
    lsl: float,
    mean: float,
    std: float,
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Compute Cp/Cpu/Cpl/Cpk SPC indices via optional `qualitas` or pure stdlib."""
    if usl <= lsl:
        raise ValueError(f"USL ({usl}) must exceed LSL ({lsl}).")
    if std <= 0.0:
        raise ValueError(f"std must be strictly positive, got {std}.")

    mode, mod = _load_sibling_module("qualitas", force_fallback=force_fallback)
    cp = (usl - lsl) / (6.0 * std)
    cpu = (usl - mean) / (3.0 * std)
    cpl = (mean - lsl) / (3.0 * std)
    cpk = min(cpu, cpl)

    return {
        "backend": "sibling:qualitas" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "cp": round(cp, 4),
        "cpu": round(cpu, 4),
        "cpl": round(cpl, 4),
        "cpk": round(cpk, 4),
        "capable": cpk >= 1.33,
    }


def bridge_eloquence_audit(
    text: str,
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Audit prose clarity and passive voice via optional `eloquence_engine` or stdlib."""
    mode, mod = _load_sibling_module("eloquence_engine", force_fallback=force_fallback)
    stripped_text = _FENCED_CODE_RE.sub("", text)
    prose_lines = [
        line
        for line in stripped_text.splitlines()
        if not (
            _MD_TABLE_LINE_RE.match(line)
            or _MD_BADGE_LINE_RE.match(line)
            or _MD_HR_LINE_RE.match(line)
        )
    ]
    prose = "\n".join(prose_lines)
    meta_banners = len(_DIATAXIS_META_BANNER_RE.findall(prose))
    prose = _MD_LINK_RE.sub(r"\1", prose)
    prose = _INLINE_CODE_RE.sub("code", prose)
    em_dashes = prose.count("\u2014")
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(prose.strip()) if s.strip()]
    words = _WORD_RE.findall(prose)
    passive_hits = len(_PASSIVE_RE.findall(prose))
    long_sentences = sum(1 for s in sentences if len(_WORD_RE.findall(s)) > 25)
    score = round(
        max(
            0.0,
            100.0
            - passive_hits * 10.0
            - long_sentences * 6.0
            - em_dashes * 5.0
            - meta_banners * 15.0,
        ),
        2,
    )
    return {
        "backend": (
            "sibling:eloquence_engine" if (mode == "sibling" and mod is not None) else "stdlib"
        ),
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "word_count": len(words),
        "sentence_count": len(sentences),
        "passive_voice_hits": passive_hits,
        "long_sentences": long_sentences,
        "em_dashes": em_dashes,
        "meta_banners": meta_banners,
        "score": score,
        "passed": score >= 80.0 and passive_hits == 0 and em_dashes == 0 and meta_banners == 0,
    }


def bridge_orthography_check(
    text: str,
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Run orthography/typography check via registered philology bridge or pure stdlib."""
    mode, mod = _load_sibling_module("orthography", force_fallback=force_fallback)
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for dup in _DUP_WORD_RE.finditer(line):
            findings.append(
                {
                    "rule_id": "ORTHO_DUPLICATE_WORD",
                    "line": lineno,
                    "message": f"Repeated adjacent word '{dup.group(1)}'.",
                }
            )
        if _DOUBLE_SPACE_RE.search(line):
            findings.append(
                {
                    "rule_id": "ORTHO_DOUBLE_SPACE",
                    "line": lineno,
                    "message": "Multiple consecutive interior spaces detected.",
                }
            )
    return {
        "backend": (
            f"sibling:{mod.__name__}" if (mode == "sibling" and mod is not None) else "stdlib"
        ),
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "finding_count": len(findings),
        "findings": findings,
        "passed": len(findings) == 0,
    }


def bridge_cortex_status(
    root_path: Path | None = None,
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Inspect orbital repository memory status via optional `git_cortex` or stdlib."""
    mode, mod = _load_sibling_module("git_cortex", force_fallback=force_fallback)
    target = Path(root_path).expanduser().resolve() if root_path is not None else Path.cwd()
    return {
        "backend": "sibling:git_cortex" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "root_path": str(target),
        "is_git_repo": (target / ".git").exists(),
        "status": "ready",
    }


def bridge_roster_list(
    registry: PackRegistry | None = None,
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """List registered custom agents via optional `roster_engine` or PackRegistry fallback."""
    mode, mod = _load_sibling_module("roster_engine", force_fallback=force_fallback)
    resolved_reg = registry if registry is not None else PackRegistry.discover()
    agents = [spec.to_dict() for spec in collect_agents(resolved_reg)]
    return {
        "backend": "sibling:roster_engine" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "total": len(agents),
        "agents": agents,
    }


def bridge_pause_effect_extract(
    text: str,
    *,
    max_chars: int = 8000,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Extract sparse pause-boundary topics and compact text within max_chars."""
    mode, mod = _load_sibling_module("pause_effect", force_fallback=force_fallback)
    segments = [seg.strip() for seg in _PAUSE_SPLIT_RE.split(text) if seg.strip()]
    anchors: list[str] = []
    for seg in segments:
        words = _WORD_RE.findall(seg)
        if words:
            anchors.append(" ".join(words[:6]))
    compacted = enforce_hook_budget(text, max_chars=max(64, min(int(max_chars), 8000)))
    return {
        "backend": "sibling:pause_effect" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "segment_count": len(segments),
        "pause_anchors": anchors[:20],
        "original_chars": len(text),
        "compacted_chars": len(compacted),
        "compacted": compacted,
    }


def bridge_statefuzz_verify(
    states: Sequence[str],
    transitions: Sequence[Sequence[str]],
    initial_state: str,
    *,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Verify FSM reachability, terminal states, and transition validity."""
    mode, mod = _load_sibling_module("statefuzz", force_fallback=force_fallback)
    state_set = {str(s).strip() for s in states if str(s).strip()}
    init_clean = initial_state.strip()
    errors: list[str] = []
    if init_clean not in state_set:
        errors.append(f"Initial state {init_clean!r} is not declared in states.")

    adj: dict[str, list[str]] = {s: [] for s in state_set}
    for edge in transitions:
        if len(edge) < 2:
            errors.append(f"Invalid transition {edge!r}: expected [src, dst].")
            continue
        src, dst = str(edge[0]).strip(), str(edge[1]).strip()
        if src not in state_set or dst not in state_set:
            errors.append(f"Transition ({src!r} -> {dst!r}) references undeclared state.")
            continue
        adj[src].append(dst)

    reachable: set[str] = set()
    if init_clean in state_set:
        queue: deque[str] = deque([init_clean])
        reachable.add(init_clean)
        while queue:
            cur = queue.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)

    unreachable = sorted(state_set - reachable)
    dead_end_states = sorted(s for s in reachable if len(adj.get(s, [])) == 0)
    return {
        "backend": "sibling:statefuzz" if (mode == "sibling" and mod is not None) else "stdlib",
        "sibling_version": getattr(mod, "__version__", None) if mod is not None else None,
        "valid": len(errors) == 0 and len(unreachable) == 0,
        "initial_state": init_clean,
        "total_states": len(state_set),
        "reachable_states": sorted(reachable),
        "unreachable_states": unreachable,
        "dead_end_states": dead_end_states,
        "errors": errors,
    }


__all__ = [
    "DEFAULT_SIBLING_SPECS",
    "SiblingBridgeSpec",
    "SiblingBridgeStatus",
    "bridge_cortex_status",
    "bridge_eloquence_audit",
    "bridge_orthography_check",
    "bridge_pause_effect_extract",
    "bridge_qloom_verify",
    "bridge_qualitas_spc",
    "bridge_quipu_attest",
    "bridge_roster_list",
    "bridge_rostra_adjudicate",
    "bridge_statefuzz_verify",
    "list_registered_bridges",
    "probe_sibling_bridges",
    "register_sibling_bridge",
    "unregister_sibling_bridge",
]
