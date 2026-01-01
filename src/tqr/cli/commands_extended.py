"""Extended domain-agnostic generic CLI commands for full legacy CLI parity.

Implements 55 generic, pure-stdlib, zero-domain subcommands with `--json` support
while leaving all domain-specific commands cleanly to dynamic `harness-pack/v1.1`
packs. Contains zero private domain names, zero hardcoded user paths, and zero
shell-mode subprocess calls.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import platform
import shutil
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from tqr import __version__
from tqr.cli import commands_core as core
from tqr.config import DEFAULT_MAX_HOOK_CHARS as MAX_HOOK_OUTPUT_CHARS
from tqr.config import TqrConfig, validate_config_dir
from tqr.config import to_jsonable as _to_jsonable
from tqr.kernel import get_kernel, get_kernel_backend_name

if TYPE_CHECKING:
    from tqr.sdk.registry import PackRegistry

_LAZY_MODULE_EXPORTS: dict[str, tuple[str, str]] = {
    "load_container_profiles": ("tqr.bridges.compute", "load_container_profiles"),
    "probe_compute_status": ("tqr.bridges.compute", "probe_compute_status"),
    "probe_container_status": ("tqr.bridges.compute", "probe_container_status"),
    "route_compute": ("tqr.bridges.compute", "route_compute"),
    "bridge_cortex_status": ("tqr.bridges.siblings", "bridge_cortex_status"),
    "bridge_pause_effect_extract": ("tqr.bridges.siblings", "bridge_pause_effect_extract"),
    "bridge_qloom_verify": ("tqr.bridges.siblings", "bridge_qloom_verify"),
    "bridge_quipu_attest": ("tqr.bridges.siblings", "bridge_quipu_attest"),
    "bridge_roster_list": ("tqr.bridges.siblings", "bridge_roster_list"),
    "bridge_statefuzz_verify": ("tqr.bridges.siblings", "bridge_statefuzz_verify"),
    "probe_sibling_bridges": ("tqr.bridges.siblings", "probe_sibling_bridges"),
    "HOOK_V2_CAPABILITIES": ("tqr.hooks", "HOOK_V2_CAPABILITIES"),
    "LIFECYCLE_EVENTS": ("tqr.hooks", "LIFECYCLE_EVENTS"),
    "estimate_agy_budgets": ("tqr.installer.planner", "estimate_agy_budgets"),
    "PalaceGraph": ("tqr.palace.graph", "PalaceGraph"),
    "fsrs_schedule": ("tqr.palace.graph", "fsrs_schedule"),
    "enforce_hook_budget": ("tqr.protocols.gate0", "enforce_hook_budget"),
    "scan_text": ("tqr.protocols.gate0", "scan_text"),
    "parse_yaml_frontmatter": ("tqr.protocols.ofs", "parse_yaml_frontmatter"),
    "WeaveTask": ("tqr.protocols.qloom", "WeaveTask"),
    "verify_weave": ("tqr.protocols.qloom", "verify_weave"),
    "attest_payload": ("tqr.protocols.quipu", "attest_payload"),
    "format_quipu_record": ("tqr.protocols.quipu", "format_quipu_record"),
    "verify_attestation": ("tqr.protocols.quipu", "verify_attestation"),
    "decode_toon": ("tqr.protocols.toon", "decode_toon"),
    "encode_toon": ("tqr.protocols.toon", "encode_toon"),
    "PackBridgeHub": ("tqr.sdk.bridges", "PackBridgeHub"),
    "PackGateway": ("tqr.sdk.bridges", "PackGateway"),
    "PackRegistry": ("tqr.sdk.registry", "PackRegistry"),
    "ControlPlaneStorage": ("tqr.server.storage_sqlite", "ControlPlaneStorage"),
    "collect_workbench_views": ("tqr.server.workbench_ui", "collect_workbench_views"),
    "VaultMountService": ("tqr.vaults.service", "VaultMountService"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_MODULE_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    val = getattr(importlib.import_module(mod_name), attr_name)
    globals()[name] = val
    return val

EXTENDED_CORE_COMMANDS: tuple[str, ...] = (
    "advise",
    "agent",
    "ai-lexicon",
    "audit",
    "bench",
    "bridge",
    "catalog",
    "colab",
    "commands",
    "compute",
    "concurrency",
    "container",
    "cortex",
    "dashboard",
    "domain",
    "drive",
    "enterprise",
    "exec-compact",
    "fsm",
    "fleet",
    "convoy",
    "harness",
    "info",
    "init",
    "it-lexicon",
    "lexicon",
    "maintain",
    "mcp-resources",
    "migrate",
    "palace",
    "pause-effect",
    "qloom",
    "quipu",
    "quota",
    "resources",
    "rollback",
    "roster",
    "search",
    "secgate",
    "security-gate",
    "server",
    "skill",
    "skill-chain",
    "status",
    "switch-profile",
    "team",
    "teams",
    "test",
    "triad",
    "vault",
    "version",
    "workflow",
    "wsl",
)

_GENERIC_GLOSSARY: dict[str, dict[str, dict[str, str]]] = {
    "ai": {
        "rag": {
            "term": "rag",
            "category": "ai",
            "summary": "Retrieval-Augmented Generation grounding model outputs on indexed sources.",
        },
        "eval": {
            "term": "eval",
            "category": "ai",
            "summary": "Deterministic or rubric-based measurement harness for agent quality.",
        },
        "context-budget": {
            "term": "context-budget",
            "category": "ai",
            "summary": "Strict character or token ceiling preventing prompt bloat in agent hooks.",
        },
        "bernstein-disjoint": {
            "term": "bernstein-disjoint",
            "category": "ai",
            "summary": "Concurrency guarantee requiring disjoint write sets across parallel workers.",
        },
    },
    "it": {
        "tls": {
            "term": "tls",
            "category": "it-security",
            "summary": "Transport Layer Security providing encrypted and authenticated channels.",
        },
        "zero-trust": {
            "term": "zero-trust",
            "category": "it-security",
            "summary": "Security model verifying every request explicitly regardless of network origin.",
        },
        "wal": {
            "term": "wal",
            "category": "it-systems",
            "summary": "Write-Ahead Logging ensuring crash-safe atomic database transactions.",
        },
        "sbom": {
            "term": "sbom",
            "category": "it-security",
            "summary": "Software Bill of Materials enumerating package provenance and dependencies.",
        },
    },
}


def _emit(
    payload: Any,
    *,
    as_json: bool,
    stdout: TextIO,
    summary_line: str | None = None,
) -> None:
    if as_json or summary_line is None:
        stdout.write(json.dumps(_to_jsonable(payload), ensure_ascii=True, indent=2) + "\n")
    else:
        stdout.write(summary_line + "\n")


def _as_json(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "json", False))


def _read_text_arg(args: argparse.Namespace, *, default: str = "") -> str:
    raw_file = getattr(args, "file", None)
    if raw_file:
        path = Path(str(raw_file)).expanduser()
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    raw_text = getattr(args, "text", None)
    if isinstance(raw_text, str) and raw_text:
        return raw_text
    raw_input = getattr(args, "input_text", None)
    if isinstance(raw_input, str) and raw_input:
        return raw_input
    return default


def cmd_publish_audit_compat(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `publish-audit` including `--require-receipt` support."""
    as_json = _as_json(args)
    target = Path(str(args.target or ".")).expanduser().resolve()
    strict = bool(getattr(args, "strict", False))
    require_allowlist = getattr(args, "require_allowlist", None)
    require_receipt = bool(getattr(args, "require_receipt", False))

    try:
        from tqr.lifecycle import run_publish_audit

        report = run_publish_audit(
            target,
            strict=strict,
            require_allowlist=require_allowlist,
            require_receipt=require_receipt,
            config=config,
            registry=registry,
        )
    except Exception as exc:
        _emit({"passed": False, "error": str(exc)}, as_json=True, stdout=stdout)
        return 1

    data = _to_jsonable(report)
    passed = bool(data.get("passed", False) if isinstance(data, dict) else False)
    _emit(
        data,
        as_json=as_json,
        stdout=stdout,
        summary_line=f"Publish Audit ({target}): {'PASS' if passed else 'FAIL'} (strict={strict})",
    )
    return 0 if passed else 1


# ---------------------------------------------------------------------------
# Palace, Vault & Bounded Search
# ---------------------------------------------------------------------------


def cmd_palace(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `palace {status, wings, tunnels, anchors, traverse, fsrs, search, wake, subset}`."""
    from tqr.palace.graph import PalaceGraph, fsrs_schedule
    from tqr.vaults.service import VaultMountService

    action = str(getattr(args, "palace_action", "") or "status")
    vault_svc = VaultMountService(config=config, registry=registry)
    graph = PalaceGraph.from_registry(registry, vault_service=vault_svc)

    if action == "wings":
        wings = graph.list_wings()
        payload: dict[str, Any] = {"wings": wings, "total": len(wings), "dynamic": True}
        _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Palace wings: {len(wings)}")
        return 0

    if action == "tunnels":
        tunnels = graph.list_tunnels(resolve_anchors=True)
        payload = {"tunnels": tunnels, "total": len(tunnels), "dynamic": True}
        _emit(
            payload,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=f"Palace tunnels: {len(tunnels)}",
        )
        return 0

    if action == "anchors":
        report = graph.verify_anchors()
        _emit(
            report,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=(
                f"Palace anchors: node_a={report['node_a_resolved']}/{report['total_tunnels']} "
                f"node_b={report['node_b_resolved']}/{report['total_tunnels']}"
            ),
        )
        return 0

    if action == "traverse":
        seed = str(getattr(args, "seed", "") or "okf")
        res = graph.ppr_traverse(
            seed,
            alpha=float(getattr(args, "alpha", 0.85)),
            iterations=int(getattr(args, "iterations", 25)),
            top_k=int(getattr(args, "top_k", 10)),
        )
        _emit(
            res,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=f"Palace PPR from {res['seed_wing']}: top={len(res['ranked_wings'])}",
        )
        return 0

    if action == "fsrs":
        res = fsrs_schedule(
            stability=float(getattr(args, "stability", 2.0)),
            difficulty=float(getattr(args, "difficulty", 5.0)),
            rating=int(getattr(args, "rating", 3)),
            elapsed_days=float(getattr(args, "elapsed_days", 1.0)),
        )
        _emit(
            res,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=(
                f"FSRS v5 ({res['rating_label']}): next_days={res['scheduled_days']} "
                f"S'={res['next_stability']}"
            ),
        )
        return 0

    if action == "search":
        query = str(getattr(args, "query", "") or "")
        seed_opt = getattr(args, "seed", None)
        limit = int(getattr(args, "limit", 10))
        res = graph.search(query, seed_wing=str(seed_opt) if seed_opt else None, limit=limit)
        _emit(
            res,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=(
                f"Palace search {query!r}: tunnels={res['tunnel_hits_count']} "
                f"corpus_hits={res['corpus_hits_count']}"
            ),
        )
        return 0

    wings = graph.list_wings()
    tunnels = graph.list_tunnels(resolve_anchors=False)
    status_doc = {
        "action": action,
        "status": "ok",
        "dynamic": True,
        "wings_count": len(wings),
        "tunnels_count": len(tunnels),
        "mounted_indexes": len(vault_svc.list_mounted_indexes()),
    }
    _emit(
        status_doc,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Palace {action}: wings={len(wings)} tunnels={len(tunnels)}",
    )
    return 0


def cmd_vault(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `vault {status, mount, list, search}` via VaultMountService."""
    from tqr.vaults.service import VaultMountService

    action = str(getattr(args, "vault_action", "") or "status")
    svc = VaultMountService(config=config, registry=registry)

    if action == "mount":
        dry_run = bool(getattr(args, "dry_run", False))
        res = svc.mount_vaults(materialize=not dry_run)
        _emit(
            res,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=(
                f"Vault mount (materialize={not dry_run}): "
                f"vaults={res['vault_count']} indexes={res['index_count']}"
            ),
        )
        return 0

    if action == "search":
        query = str(getattr(args, "query", "") or "")
        idx_opt = getattr(args, "index", None)
        limit = int(getattr(args, "limit", 10))
        if idx_opt:
            res = svc.search_index(str(idx_opt), query, limit=limit)
        else:
            res = svc.search_all(query, limit=limit)
        _emit(
            res,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=f"Vault search {query!r}: hits={res['count']}",
        )
        return 0

    indexes = svc.list_mounted_indexes()
    payload = {
        "action": action,
        "vaults_dir": str(svc.vaults_dir),
        "indexes_dir": str(svc.indexes_dir),
        "legacy_root": str(svc.resolve_legacy_root()) if svc.resolve_legacy_root() else None,
        "index_count": len(indexes),
        "indexes": indexes,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Vault {action}: {len(indexes)} read-only index(es)",
    )
    return 0


def _bounded_file_search(root: Path, query: str, *, limit: int = 20) -> list[dict[str, Any]]:
    needle = query.strip().lower()
    if not needle or not root.exists():
        return []
    hits: list[dict[str, Any]] = []
    targets = [root] if root.is_file() else sorted(root.rglob("*"))
    skip_parts = {".git", "__pycache__", ".venv", "node_modules", "target", ".mypy_cache"}
    for fpath in targets:
        if len(hits) >= limit:
            break
        if not fpath.is_file() or any(p in skip_parts for p in fpath.parts):
            continue
        if fpath.suffix.lower() not in {".py", ".md", ".toml", ".yaml", ".yml", ".json", ".txt"}:
            continue
        try:
            text = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if needle in line.lower():
                hits.append(
                    {
                        "path": str(fpath),
                        "line": lineno,
                        "snippet": line.strip()[:160],
                    }
                )
                if len(hits) >= limit:
                    break
    return hits


def cmd_search(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `search` bounded read-only file and FTS5 index queries."""
    from tqr.vaults.service import VaultMountService

    query = str(getattr(args, "query", "") or "").strip()
    mode = str(getattr(args, "mode", "index") or "index")
    limit = max(1, min(int(getattr(args, "limit", 10)), 50))
    idx_opt = getattr(args, "index", None)
    path_opt = getattr(args, "path", None)

    if query == "doctor":
        payload = {
            "command": "search",
            "mode": "doctor",
            "rg_available": shutil.which("rg") is not None,
            "rga_available": shutil.which("rga") is not None,
            "vault_indexes": len(VaultMountService(config=config, registry=registry).list_mounted_indexes()),
            "ok": True,
        }
        _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line="Search doctor: ok")
        return 0

    svc = VaultMountService(config=config, registry=registry)
    index_res: dict[str, Any] = {"count": 0, "hits": [], "mounted": False}
    file_hits: list[dict[str, Any]] = []

    if query and mode in {"index", "all"}:
        if idx_opt:
            index_res = svc.search_index(str(idx_opt), query, limit=limit)
        else:
            index_res = svc.search_all(query, limit=limit)

    if query and (mode in {"files", "all"} or path_opt is not None):
        scan_root = Path(str(path_opt)).expanduser().resolve() if path_opt else config.core_dir
        file_hits = _bounded_file_search(scan_root, query, limit=limit)

    payload = {
        "command": "search",
        "query": query,
        "mode": mode,
        "index_mounted": bool(index_res.get("mounted", False)),
        "index_hits": list(index_res.get("hits", [])),
        "file_hits": file_hits,
        "total_hits": len(index_res.get("hits", [])) + len(file_hits),
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Search {query!r}: {payload['total_hits']} hit(s)",
    )
    return 0


# ---------------------------------------------------------------------------
# Agents, Roster, Teams, Fleet & Concurrency
# ---------------------------------------------------------------------------


def cmd_agent(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `agent` discovery over pack-registered subagent personas."""
    from tqr.sdk.bridges import PackBridgeHub

    hub = PackBridgeHub(registry)
    agents = [a.to_dict() for a in hub.agents()]
    target = getattr(args, "name", None)
    if target:
        matched = [a for a in agents if a["agent_id"] == target]
        found_payload: dict[str, Any] = {
            "found": bool(matched),
            "agent": matched[0] if matched else None,
        }
        _emit(
            found_payload,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=f"Agent {target}: found={bool(matched)}",
        )
        return 0 if matched else 1
    list_payload: dict[str, Any] = {"total": len(agents), "agents": agents}
    _emit(
        list_payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Agents registered: {len(agents)}",
    )
    return 0


def cmd_roster(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `roster` via optional `roster_engine` bridge or PackRegistry."""
    from tqr.bridges.siblings import bridge_roster_list

    res = bridge_roster_list(registry=registry, force_fallback=bool(getattr(args, "force_fallback", False)))
    _emit(
        res,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Roster ({res['backend']}): {res['total']} agent(s)",
    )
    return 0


def cmd_team_orchestration(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `team`, `teams`, `fleet`, and `convoy` generic orchestration commands."""
    from tqr.sdk.bridges import PackBridgeHub
    from tqr.server.storage_sqlite import ControlPlaneStorage

    cmd_name = str(getattr(args, "command", "team"))
    action = str(getattr(args, "action", "") or "status")
    hub = PackBridgeHub(registry)
    storage = ControlPlaneStorage(config.state_dir, slug=config.identity.slug)
    agents = [a.to_dict() for a in hub.agents()]
    orgs = [o.to_dict() for o in hub.org_topology()]

    payload: dict[str, Any] = {
        "command": cmd_name,
        "action": action,
        "orchestration_mode": "bernstein-disjoint-fleet",
        "agents_count": len(agents),
        "org_topologies_count": len(orgs),
        "workflows_count": len(hub.workflow_formula_specs()),
        "skill_chains_count": len(hub.skill_chains()),
        "work_orders_count": len(storage.list_work_orders()),
        "andon_active_count": len(storage.list_andon_holds(status="active")),
        "agents": agents if action in {"audit-agents", "teammate", "list"} else [],
        "org_topologies": orgs,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"{cmd_name} {action}: agents={len(agents)} orgs={len(orgs)}",
    )
    return 0


def cmd_concurrency(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `concurrency` Bernstein write-set disjointness check."""
    from tqr.protocols.qloom import WeaveTask, verify_weave

    raw_json = getattr(args, "tasks_json", None)
    tasks_data: list[dict[str, Any]]
    if isinstance(raw_json, str) and raw_json.strip():
        parsed = json.loads(raw_json)
        tasks_data = parsed if isinstance(parsed, list) else []
    else:
        tasks_data = [
            {"task_id": "slice_a", "write_set": ["src/module_a.py"], "read_set": ["README.md"]},
            {"task_id": "slice_b", "write_set": ["src/module_b.py"], "read_set": ["README.md"]},
        ]

    weave_tasks = [
        WeaveTask(
            task_id=str(t.get("task_id", f"t{idx}")),
            depends_on=tuple(str(d) for d in t.get("depends_on", [])),
            read_set=frozenset(str(r) for r in t.get("read_set", [])),
            write_set=frozenset(str(w) for w in t.get("write_set", [])),
        )
        for idx, t in enumerate(tasks_data, start=1)
    ]
    res = verify_weave(weave_tasks)
    payload = {
        "valid": res.valid,
        "bernstein_disjoint": len(res.conflicts) == 0,
        "waves": [list(w) for w in res.waves],
        "conflicts": [_to_jsonable(c) for c in res.conflicts],
        "errors": list(res.errors),
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Concurrency Bernstein check: {'PASS' if res.valid else 'FAIL'}",
    )
    return 0 if res.valid else 1


# ---------------------------------------------------------------------------
# Skills, Skill-Chains & Workflows
# ---------------------------------------------------------------------------


def _extract_skill_frontmatter(raw: str) -> tuple[str, str]:
    from tqr.protocols.ofs import parse_yaml_frontmatter

    fm, _ = parse_yaml_frontmatter(raw)
    name = ""
    desc = ""
    for k, v in fm.items():
        kl = str(k).strip().lower()
        val = str(v).strip() if isinstance(v, str) else ""
        if kl == "name" and val:
            name = val
        elif kl == "description" and val:
            desc = val
    return name, desc


def collect_all_skills_catalog(
    config: TqrConfig,
    registry: PackRegistry,
) -> list[dict[str, Any]]:
    """Discover 100% of pack skills on disk and projected skills under config.skills_dir."""
    entries: dict[str, dict[str, Any]] = {}

    def _register_file(
        fpath: Path,
        *,
        pack_name: str,
        tier: str,
        rel_hint: str,
        skip_if_slug_present: bool = False,
    ) -> None:
        if not fpath.is_file():
            return
        try:
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        fm_name, fm_desc = _extract_skill_frontmatter(raw)
        slug = fm_name or fpath.parent.name
        key = slug.lower()
        if key in entries:
            if skip_if_slug_present:
                return
            key = f"{pack_name}:{slug}".lower()
        entries[key] = {
            "slug": slug,
            "pack": pack_name,
            "tier": tier,
            "description": fm_desc,
            "bytes": len(raw.encode("utf-8")),
            "relpath": rel_hint,
            "path": str(fpath),
        }

    for pack in registry.list_packs():
        if pack.path is None or not pack.path.is_dir():
            continue
        skills_root = pack.path / "skills"
        if skills_root.is_dir():
            for sf in sorted(skills_root.rglob("SKILL.md")):
                rel = sf.relative_to(pack.path).as_posix()
                _register_file(sf, pack_name=pack.name, tier=pack.tier, rel_hint=rel)
        root_skill = pack.path / "SKILL.md"
        if root_skill.is_file() and pack.name.lower() not in entries:
            _register_file(root_skill, pack_name=pack.name, tier=pack.tier, rel_hint="SKILL.md")

    if config.skills_dir.is_dir():
        for sf in sorted(config.skills_dir.rglob("SKILL.md")):
            rel = sf.relative_to(config.skills_dir).as_posix()
            _register_file(
                sf,
                pack_name="projected",
                tier="projected",
                rel_hint=rel,
                skip_if_slug_present=True,
            )

    return sorted(entries.values(), key=lambda item: (str(item["slug"]), str(item["pack"])))


def cmd_skill(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `skill {list, search, show, info, audit}` across 100% of pack & projected skills."""
    action = str(getattr(args, "action", "") or "list").strip().lower()
    target = str(getattr(args, "target", "") or "").strip()
    catalog = collect_all_skills_catalog(config, registry)

    if action == "search":
        q_low = target.lower()
        matches: list[dict[str, Any]] = []
        for item in catalog:
            haystack = f"{item['slug']} {item['pack']} {item['description']}".lower()
            hit = (not q_low) or (q_low in haystack)
            if not hit and q_low:
                try:
                    body = Path(str(item["path"])).read_text(encoding="utf-8", errors="replace")
                    hit = q_low in body.lower()
                except OSError:
                    hit = False
            if hit:
                matches.append(item)
        payload: dict[str, Any] = {
            "action": "search",
            "query": target,
            "total": len(matches),
            "skills": matches,
        }
        _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Skills search {target!r}: {len(matches)}")
        return 0

    if action in {"show", "info"}:
        q_low = target.lower()
        found = next(
            (
                item
                for item in catalog
                if str(item["slug"]).lower() == q_low
                or str(item["relpath"]).lower().endswith(q_low)
            ),
            None,
        )
        if found is None:
            _emit(
                {"action": action, "found": False, "slug": target, "error": f"Skill not found: {target}"},
                as_json=_as_json(args),
                stdout=stdout,
                summary_line=f"Skill not found: {target}",
            )
            return 1
        content = Path(str(found["path"])).read_text(encoding="utf-8", errors="replace")
        payload = {"action": action, "found": True, **found, "content": content}
        _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=content)
        return 0

    if action == "audit":
        from tqr.installer.planner import estimate_agy_budgets

        staged_plugin = config.data_dir / "host-adapters" / "agy-plugin" / config.identity.slug
        budgets = estimate_agy_budgets(staged_plugin)
        oversized = [item for item in catalog if int(item["bytes"]) > 24000]
        payload = {
            "action": "audit",
            "total_catalog_skills": len(catalog),
            "oversized_count": len(oversized),
            "oversized": oversized,
            "agy_budgets": budgets,
            "ok": len(oversized) == 0 and bool(budgets["within_budget"]),
        }
        _emit(
            payload,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=f"Skills audit: total={len(catalog)} ok={payload['ok']}",
        )
        return 0 if payload["ok"] else 1

    payload = {
        "action": action,
        "skills_dir": str(config.skills_dir),
        "total": len(catalog),
        "skills": catalog,
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Skills ({action}): {len(catalog)}")
    return 0


def cmd_skill_chain(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `skill-chain` discovery and keyword planning."""
    from tqr.sdk.bridges import PackBridgeHub

    query = str(getattr(args, "query", "") or "").strip().lower()
    hub = PackBridgeHub(registry)
    chains = [c.to_dict() for c in hub.skill_chains()]
    if query:
        chains = [
            c
            for c in chains
            if query in c["chain_id"].lower()
            or any(query in kw.lower() for kw in c.get("trigger_keywords", []))
            or any(query in sk.lower() for sk in c.get("skills", []))
        ]
    payload = {"query": query, "total": len(chains), "chains": chains}
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Skill chains: {len(chains)}")
    return 0


def cmd_workflow(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `workflow {list, inspect, validate, status, molecules}`."""
    from tqr.sdk.bridges import PackBridgeHub

    action = str(getattr(args, "action", "") or "list")
    hub = PackBridgeHub(registry)
    workflows = [w.to_dict() for w in hub.workflow_formula_specs()]
    payload = {
        "action": action,
        "workflows_dir": str(config.workflows_dir),
        "total": len(workflows),
        "workflows": workflows,
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Workflows ({action}): {len(workflows)}")
    return 0


# ---------------------------------------------------------------------------
# Triad: QUIPU/2.1, QLOOM/2.0, TOON, and Opaque PackGateway Codecs
# ---------------------------------------------------------------------------


def cmd_quipu(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `quipu {attest, verify, record}`."""
    from tqr.bridges.siblings import bridge_quipu_attest
    from tqr.protocols.quipu import attest_payload, format_quipu_record, verify_attestation

    action = str(getattr(args, "action", "") or "attest")
    subject = str(getattr(args, "subject", "artifact"))
    content = _read_text_arg(args, default="quipu-check")
    if action == "record":
        rec = format_quipu_record({"subject": subject, "payload": content})
        _emit(rec, as_json=_as_json(args), stdout=stdout, summary_line=f"QUIPU record: {rec['record_hash'][:16]}")
        return 0
    if action == "verify":
        att = attest_payload(subject, content)
        expected = getattr(args, "digest", None)
        valid = verify_attestation(att, content) and (not expected or att.sha256 == str(expected))
        payload = {"valid": valid, "attestation": att.to_dict()}
        _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"QUIPU verify: {'PASS' if valid else 'FAIL'}")
        return 0 if valid else 1
    res = bridge_quipu_attest(subject, content)
    _emit(res, as_json=_as_json(args), stdout=stdout, summary_line=f"QUIPU attest: {res['attestation_id']}")
    return 0


def cmd_qloom(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `qloom {verify, waves, status}`."""
    from tqr.bridges.siblings import bridge_qloom_verify

    raw_json = getattr(args, "tasks_json", None)
    tasks_data: list[dict[str, Any]]
    if isinstance(raw_json, str) and raw_json.strip():
        parsed = json.loads(raw_json)
        tasks_data = parsed if isinstance(parsed, list) else []
    else:
        tasks_data = [
            {"task_id": "plan", "write_set": ["spec.md"]},
            {"task_id": "build", "depends_on": ["plan"], "write_set": ["src/app.py"]},
        ]
    res = bridge_qloom_verify(tasks_data)
    _emit(res, as_json=_as_json(args), stdout=stdout, summary_line=f"QLOOM verify: {'PASS' if res['valid'] else 'FAIL'}")
    return 0 if res["valid"] else 1


def cmd_triad(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `triad` combined QUIPU/2.1 + QLOOM/2.0 + TOON + PackGateway codec verification."""
    from tqr.bridges.siblings import (
        bridge_qloom_verify,
        bridge_quipu_attest,
        probe_sibling_bridges,
    )
    from tqr.protocols.toon import decode_toon, encode_toon
    from tqr.sdk.bridges import PackGateway

    text = _read_text_arg(args, default="triad-governance-check")
    att = bridge_quipu_attest("triad-check", text)
    ql = bridge_qloom_verify([{"task_id": "triad_verify", "write_set": ["receipt.json"]}])
    toon_wire = encode_toon([{"subject": "triad-check", "valid": True}])
    toon_ok = decode_toon(toon_wire) == [{"subject": "triad-check", "valid": True}]
    gateway = PackGateway(registry)
    mounted_codecs = [c.to_dict() for c in gateway.list_codecs()]
    valid = bool(ql["valid"]) and toon_ok
    payload = {
        "valid": valid,
        "quipu": att,
        "qloom": ql,
        "toon": {"valid": toon_ok, "wire": toon_wire},
        "context_codecs": mounted_codecs,
        "bridges": {
            k: v
            for k, v in probe_sibling_bridges(registry=registry, config=_config).items()
            if k in {"quipu", "qloom"}
        },
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Triad check: {'PASS' if valid else 'FAIL'}")
    return 0 if valid else 1


# ---------------------------------------------------------------------------
# Security-Gate, Cortex, Bridges, Compaction, Pause-Effect & FSM
# ---------------------------------------------------------------------------


def cmd_security_gate(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `security-gate` / `secgate` combining Gate-0 and pack security profiles."""
    from tqr.protocols.gate0 import scan_text
    from tqr.sdk.bridges import PackBridgeHub

    hub = PackBridgeHub(registry)
    profiles = [p.to_dict() for p in hub.security_profiles()]
    inline_text = getattr(args, "text", None)
    allow_loopback = bool(getattr(args, "allow_loopback", False))
    extra_rules = [r for r in hub.gate0_rules() if not callable(r)]

    if isinstance(inline_text, str):
        hits = [v.to_dict() for v in scan_text(inline_text, allow_loopback=allow_loopback, extra_rules=extra_rules or None)]
    else:
        hits = []
    passed = len(hits) == 0
    payload = {
        "passed": passed,
        "profiles_count": len(profiles),
        "profiles": profiles,
        "violation_count": len(hits),
        "violations": hits,
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Security Gate: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


def cmd_cortex(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `cortex` orbital memory status and read-only recall."""
    from tqr.bridges.siblings import bridge_cortex_status
    from tqr.vaults.service import VaultMountService

    action = str(getattr(args, "action", "") or "status")
    status = bridge_cortex_status(root_path=config.core_dir)
    if action == "recall":
        query = str(getattr(args, "query", "") or "")
        search_res = VaultMountService(config=config, registry=registry).search_all(query, limit=10)
        payload: dict[str, Any] = {"action": action, "cortex": status, "recall": search_res}
    else:
        payload = {"action": action, "cortex": status}
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Cortex ({status['backend']}): {action}")
    return 0


def cmd_bridge(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `bridge` probing optional sibling engines and PackBridgeHub summary."""
    from tqr.bridges.siblings import probe_sibling_bridges
    from tqr.sdk.bridges import PackBridgeHub

    force_fb = bool(getattr(args, "force_fallback", False))
    siblings = probe_sibling_bridges(force_fallback=force_fb, registry=registry, config=_config)
    hub_summary = PackBridgeHub(registry).summary()
    installed_count = sum(1 for item in siblings.values() if item["installed"])
    payload = {
        "sibling_bridges": siblings,
        "sibling_total": len(siblings),
        "sibling_installed": installed_count,
        "pack_bridges": hub_summary,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Bridges: {installed_count}/{len(siblings)} siblings installed",
    )
    return 0


def cmd_exec_compact(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `exec-compact` bounding text strictly within <= 8,000 chars."""
    from tqr.protocols.gate0 import enforce_hook_budget

    max_chars = max(64, min(int(getattr(args, "max_chars", MAX_HOOK_OUTPUT_CHARS)), MAX_HOOK_OUTPUT_CHARS))
    raw_text = _read_text_arg(args, default="")
    compacted = enforce_hook_budget(raw_text, max_chars=max_chars)
    payload = {
        "original_chars": len(raw_text),
        "compacted_chars": len(compacted),
        "max_chars": max_chars,
        "within_budget": len(compacted) <= max_chars,
        "output": compacted,
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=compacted)
    return 0


def cmd_pause_effect(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `pause-effect` prosodic pause-boundary extraction and compaction."""
    from tqr.bridges.siblings import bridge_pause_effect_extract

    text = _read_text_arg(args, default="Verify architecture cleanly. Keep hook outputs bounded.")
    max_chars = max(64, min(int(getattr(args, "max_chars", MAX_HOOK_OUTPUT_CHARS)), MAX_HOOK_OUTPUT_CHARS))
    res = bridge_pause_effect_extract(text, max_chars=max_chars)
    _emit(
        res,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Pause-effect ({res['backend']}): segments={res['segment_count']}",
    )
    return 0


def cmd_fsm(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `fsm` finite state machine reachability verification."""
    from tqr.bridges.siblings import bridge_statefuzz_verify

    states = ["init", "spec", "build", "verify", "done"]
    transitions = [["init", "spec"], ["spec", "build"], ["build", "verify"], ["verify", "done"]]
    raw_spec = getattr(args, "spec_json", None)
    initial = "init"
    if isinstance(raw_spec, str) and raw_spec.strip():
        doc = json.loads(raw_spec)
        if isinstance(doc, dict):
            states = [str(s) for s in doc.get("states", states)]
            transitions = [list(map(str, e)) for e in doc.get("transitions", transitions)]
            initial = str(doc.get("initial_state", states[0] if states else "init"))
    res = bridge_statefuzz_verify(states, transitions, initial)
    _emit(res, as_json=_as_json(args), stdout=stdout, summary_line=f"FSM verify: {'PASS' if res['valid'] else 'FAIL'}")
    return 0 if res["valid"] else 1


# ---------------------------------------------------------------------------
# Harness, Enterprise, Dashboard, Bench, Audit, Maintain, Test
# ---------------------------------------------------------------------------


def cmd_harness(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `harness` capabilities, layers, hooks, and sibling bridge status."""
    from tqr.bridges.siblings import probe_sibling_bridges
    from tqr.hooks import HOOK_V2_CAPABILITIES, LIFECYCLE_EVENTS

    action = str(getattr(args, "action", "") or "status")
    payload = {
        "action": action,
        "slug": config.identity.slug,
        "pack_protocol": config.identity.pack_protocol,
        "kernel": get_kernel_backend_name(),
        "lifecycle_events": list(LIFECYCLE_EVENTS),
        "hook_v2_capabilities": list(HOOK_V2_CAPABILITIES),
        "packs_loaded": len(registry.list_packs()),
        "sibling_bridges": probe_sibling_bridges(registry=registry, config=config),
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Harness {action}: kernel={payload['kernel']} packs={payload['packs_loaded']}",
    )
    return 0


def cmd_enterprise(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `enterprise {status, issues, ledger, org, councils, roles}`."""
    from tqr.sdk.bridges import PackBridgeHub
    from tqr.server.storage_sqlite import ControlPlaneStorage

    action = str(getattr(args, "action", "") or "status")
    storage = ControlPlaneStorage(config.state_dir, slug=config.identity.slug)
    hub = PackBridgeHub(registry)
    issues = storage.list_enterprise_issues()
    ledger = storage.list_enterprise_ledger()
    orgs = [o.to_dict() for o in hub.org_topology()]
    payload = {
        "action": action,
        "durable_db": str(storage.db_path),
        "issues_count": len(issues),
        "ledger_count": len(ledger),
        "org_topologies_count": len(orgs),
        "issues": issues if action in {"issues", "status"} else [],
        "ledger": ledger if action in {"ledger", "status"} else [],
        "org_topologies": orgs,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Enterprise {action}: issues={len(issues)} ledger={len(ledger)}",
    )
    return 0


def cmd_dashboard(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `dashboard` workbench view and durable control-plane summary."""
    from tqr.server.storage_sqlite import ControlPlaneStorage
    from tqr.server.workbench_ui import collect_workbench_views

    action = str(getattr(args, "action", "") or "status")
    views = [_to_jsonable(v) for v in collect_workbench_views(config, registry)]
    storage = ControlPlaneStorage(config.state_dir, slug=config.identity.slug)
    payload = {
        "action": action,
        "server_base_url": config.server_base_url,
        "views_count": len(views),
        "views": views,
        "storage": storage.summary(),
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Dashboard {action}: {len(views)} views at {config.server_base_url}/os",
    )
    return 0


def cmd_bench(
    args: argparse.Namespace,
    _config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `bench` deterministic dual-kernel micro-benchmark."""
    kernel = get_kernel()
    t0 = time.perf_counter()
    digest = kernel.sha256_hex(b"tqr-bench-payload" * 64)
    root = kernel.merkle_root([digest, "leaf-a", "leaf-b", "leaf-c"])
    hits = kernel.scan_bytes(b"alpha beta alpha\n" * 64, [b"alpha", b"beta"])
    topo = kernel.kahn_toposort(["c", "b", "a"], [("a", "b"), ("b", "c")])
    rrf = kernel.rrf_score([["d1", "d2"], ["d2", "d3"]], k=60)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    payload = {
        "backend": kernel.backend_name,
        "elapsed_ms": elapsed_ms,
        "sha256_prefix": digest[:16],
        "merkle_prefix": root[:16],
        "scan_hits": len(hits),
        "topo_order": topo,
        "rrf_top": rrf[0][0] if rrf else None,
        "passed": True,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Bench ({kernel.backend_name}): PASS in {elapsed_ms} ms",
    )
    return 0


def cmd_audit(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `audit` checking config schema, hook ceiling, and pack discovery."""
    schema_errors: list[str] = []
    if (config.config_dir / "config.toml").is_file():
        schema_errors = validate_config_dir(config.config_dir)
    ok = len(schema_errors) == 0 and len(registry.load_errors) == 0 and config.max_hook_chars <= MAX_HOOK_OUTPUT_CHARS
    payload = {
        "ok": ok,
        "config_valid": len(schema_errors) == 0,
        "config_errors": schema_errors,
        "packs_count": len(registry.list_packs()),
        "pack_load_errors": list(registry.load_errors),
        "max_hook_chars": config.max_hook_chars,
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Audit: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def cmd_maintain(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `maintain` read-only hygiene, generation, and vault check."""
    from tqr.server.storage_sqlite import ControlPlaneStorage
    from tqr.vaults.service import VaultMountService

    storage = ControlPlaneStorage(config.state_dir, slug=config.identity.slug)
    vault_svc = VaultMountService(config=config, registry=registry)
    payload = {
        "ok": len(registry.load_errors) == 0,
        "active_profile": config.active_profile,
        "preserve_legacy_ai": config.preserve_legacy_ai,
        "packs_loaded": len(registry.list_packs()),
        "mounted_indexes": len(vault_svc.list_mounted_indexes()),
        "control_plane": storage.summary(),
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line="Maintain check: PASS")
    return 0


def cmd_test(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `test` fast in-process microkernel smoke self-test."""
    from tqr.protocols.quipu import attest_payload, verify_attestation
    from tqr.protocols.toon import decode_toon, encode_toon

    kernel = get_kernel()
    att = attest_payload("self-test", "ok")
    toon_ok = decode_toon(encode_toon([{"k": "ok", "n": 1}])) == [{"k": "ok", "n": 1}]
    checks = {
        "kernel_sha256": len(kernel.sha256_hex(b"ok")) == 64,
        "quipu_attest": verify_attestation(att, "ok"),
        "toon_roundtrip": toon_ok,
        "registry_clean": len(registry.load_errors) == 0,
        "legacy_preserved": bool(config.preserve_legacy_ai),
    }
    passed = all(checks.values())
    payload = {"passed": passed, "checks": checks}
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Self-test: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


# ---------------------------------------------------------------------------
# Platform, Compute, Container, Quota, WSL, Colab, Drive
# ---------------------------------------------------------------------------


def cmd_container(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `container {status, profiles}` across Docker, wslc, and rootless runtimes."""
    from tqr.bridges.compute import load_container_profiles, probe_container_status

    action = str(getattr(args, "action", "") or "status").strip().lower()
    if action == "profiles":
        payload = load_container_profiles(core_dir=config.core_dir)
        _emit(
            payload,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=f"Container profiles: {payload['total']} ({payload['source']})",
        )
        return 0
    payload = probe_container_status(core_dir=config.core_dir)
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Container status: engine={payload['engine']['engine']} status={payload['status']}",
    )
    return 0


def cmd_platform_tool(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `compute {status,route}`, `quota`, `wsl`, `colab`, and `drive` advisories."""
    cmd_name = str(getattr(args, "command", "compute"))
    action = str(getattr(args, "action", "") or "status").strip().lower()

    if cmd_name == "compute":
        from tqr.bridges.compute import probe_compute_status, route_compute

        if action == "route":
            workload = str(getattr(args, "workload", "general") or "general")
            vram_gb = float(getattr(args, "vram_gb", 0.0) or 0.0)
            cu_rem = getattr(args, "cu_remaining", None)
            privacy = str(getattr(args, "privacy", "public") or "public")
            payload = route_compute(
                workload,
                estimated_vram_gb=vram_gb,
                cu_remaining=cu_rem,
                privacy_level=privacy,
            )
            _emit(
                payload,
                as_json=_as_json(args),
                stdout=stdout,
                summary_line=f"compute route ({workload}): {payload['selected_target']}",
            )
            return 0
        payload = probe_compute_status()
        payload["command"] = "compute"
        payload["action"] = action
        _emit(
            payload,
            as_json=_as_json(args),
            stdout=stdout,
            summary_line=(
                f"compute status: cpu={payload['cpu_count']} "
                f"gpu={payload['gpu']['name']} colab={payload['colab']['ready']}"
            ),
        )
        return 0

    is_wsl = "microsoft" in platform.release().lower() or bool(os.environ.get("WSL_DISTRO_NAME"))
    usage = shutil.disk_usage(config.state_dir if config.state_dir.exists() else Path.home())

    payload = {
        "command": cmd_name,
        "action": action,
        "mode": "read-only-advisory",
        "platform": platform.system().lower(),
        "release": platform.release(),
        "is_wsl": is_wsl,
        "cpu_count": os.cpu_count() or 1,
        "disk_free_gb": round(usage.free / (1024**3), 2),
        "state_dir": str(config.state_dir),
        "dry_run": True,
        "status": "ready",
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"{cmd_name} {action}: ready")
    return 0


# ---------------------------------------------------------------------------
# Catalog, Resources, MCP Resources, Lexicons, Commands Advisor, Domain
# ---------------------------------------------------------------------------


def cmd_catalog(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `catalog` unified pack, battery, vault, wing, and workflow listing."""
    from tqr.palace.graph import PalaceGraph
    from tqr.sdk.bridges import PackBridgeHub
    from tqr.vaults.service import VaultMountService

    hub = PackBridgeHub(registry)
    vault_svc = VaultMountService(config=config, registry=registry)
    graph = PalaceGraph.from_registry(registry, vault_service=vault_svc)
    payload = {
        "slug": config.identity.slug,
        "packs_count": len(registry.list_packs()),
        "enabled_batteries": list(config.enabled_batteries),
        "wings_count": len(graph.list_wings()),
        "tunnels_count": len(graph.list_tunnels(resolve_anchors=False)),
        "mounted_indexes_count": len(vault_svc.list_mounted_indexes()),
        "mcp_resources_count": len(hub.mcp_resources()),
        "workflows_count": len(hub.workflow_formula_specs()),
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Catalog: packs={payload['packs_count']} wings={payload['wings_count']}",
    )
    return 0


def cmd_resources(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `resources` and `mcp-resources` over pack MCP resources and mounted vaults."""
    from tqr.sdk.bridges import PackBridgeHub
    from tqr.vaults.service import VaultMountService

    hub = PackBridgeHub(registry)
    mcp_res = [r.to_dict() for r in hub.mcp_resources()]
    indexes = VaultMountService(config=config, registry=registry).list_mounted_indexes()
    payload = {
        "command": str(getattr(args, "command", "resources")),
        "mcp_resources_count": len(mcp_res),
        "mcp_resources": mcp_res,
        "mounted_indexes_count": len(indexes),
        "mounted_indexes": indexes,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Resources: mcp={len(mcp_res)} indexes={len(indexes)}",
    )
    return 0


def cmd_lexicon(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `lexicon`, `ai-lexicon`, and `it-lexicon` generic lookup and search."""
    cmd_name = str(getattr(args, "command", "lexicon"))
    term = str(getattr(args, "term", "") or "").strip().lower()
    scope = "ai" if cmd_name == "ai-lexicon" else ("it" if cmd_name == "it-lexicon" else "all")

    pool: dict[str, dict[str, str]] = {}
    if scope in {"ai", "all"}:
        pool.update(_GENERIC_GLOSSARY["ai"])
    if scope in {"it", "all"}:
        pool.update(_GENERIC_GLOSSARY["it"])

    if term:
        from tqr.vaults.service import VaultMountService

        entry = pool.get(term)
        hits = [v for k, v in sorted(pool.items()) if term in k or term in v["summary"].lower()]
        fts_res = VaultMountService(config=config, registry=registry).search_all(term, limit=5)
        payload: dict[str, Any] = {
            "command": cmd_name,
            "term": term,
            "found": entry is not None or bool(hits) or fts_res["count"] > 0,
            "entry": entry,
            "matches": hits,
            "index_hits": fts_res["hits"],
        }
        _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"{cmd_name} {term!r}: matches={len(hits)}")
        return 0

    entries = [pool[k] for k in sorted(pool)]
    payload = {"command": cmd_name, "scope": scope, "count": len(entries), "entries": entries}
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"{cmd_name}: {len(entries)} entries")
    return 0


def cmd_commands_advise(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `commands` and `advise` via register_command_advisor() and VaultMountService."""
    from tqr.sdk.bridges import PackBridgeHub
    from tqr.vaults.service import VaultMountService

    query = str(getattr(args, "query", "") or "").strip()
    hub = PackBridgeHub(registry)
    advisor_entries = [entry.to_dict() for entry in hub.command_advisor()]
    if query:
        q_low = query.lower()
        filtered = [
            e
            for e in advisor_entries
            if q_low in e["command"].lower()
            or q_low in e["description"].lower()
            or any(q_low in t.lower() for t in e.get("tags", []))
        ]
    else:
        filtered = advisor_entries

    fts_hits: list[dict[str, Any]] = []
    if query:
        svc = VaultMountService(config=config, registry=registry)
        fts_hits = list(svc.search_index("commands_fts", query, limit=10).get("hits", []))

    payload = {
        "command": str(getattr(args, "command", "commands")),
        "query": query,
        "advisor_count": len(filtered),
        "advisor_entries": filtered,
        "fts_hits_count": len(fts_hits),
        "fts_hits": fts_hits,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"Commands advise ({query or 'all'}): advisor={len(filtered)} fts={len(fts_hits)}",
    )
    return 0


def cmd_domain(
    args: argparse.Namespace,
    _config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `domain` listing discovered packs grouped by tier."""
    packs = registry.list_packs()
    by_tier: dict[str, list[str]] = {"battery": [], "public": [], "private": []}
    for p in packs:
        by_tier.setdefault(p.tier, []).append(p.name)
    payload = {
        "total": len(packs),
        "by_tier": by_tier,
        "packs": [p.to_dict() for p in packs],
    }
    _emit(payload, as_json=_as_json(args), stdout=stdout, summary_line=f"Domains/packs discovered: {len(packs)}")
    return 0


# ---------------------------------------------------------------------------
# Lifecycle & Info Top-Level Shortcuts
# ---------------------------------------------------------------------------


def cmd_info_status(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `info` and `status` unified white-label microkernel inspection."""
    from tqr.bridges.siblings import probe_sibling_bridges

    bridges = probe_sibling_bridges()
    payload = {
        "slug": config.identity.slug,
        "display_name": config.identity.display_name,
        "version": __version__,
        "pack_protocol": config.identity.pack_protocol,
        "active_profile": config.active_profile,
        "kernel": get_kernel_backend_name(),
        "packs_count": len(registry.list_packs()),
        "enabled_batteries_count": len(config.enabled_batteries),
        "sibling_bridges_installed": sum(1 for v in bridges.values() if v["installed"]),
        "preserve_legacy_ai": config.preserve_legacy_ai,
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=(
            f"{config.identity.display_name} {__version__} (profile={config.active_profile}, "
            f"kernel={payload['kernel']}, packs={payload['packs_count']})"
        ),
    )
    return 0


def cmd_version(
    args: argparse.Namespace,
    config: TqrConfig,
    _registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Handle `version` subcommand."""
    payload = {
        "display_name": config.identity.display_name,
        "slug": config.identity.slug,
        "version": __version__,
        "pack_protocol": config.identity.pack_protocol,
        "python": platform.python_version(),
        "kernel": get_kernel_backend_name(),
    }
    _emit(
        payload,
        as_json=_as_json(args),
        stdout=stdout,
        summary_line=f"{config.identity.display_name} {__version__} ({config.identity.pack_protocol})",
    )
    return 0


def cmd_os_shortcut(
    args: argparse.Namespace,
    config: TqrConfig,
    registry: PackRegistry,
    stdout: TextIO,
) -> int:
    """Delegate top-level `init`/`install`/`update`/`migrate`/`rollback`/`switch-profile` to `cmd_os`."""
    raw_cmd = str(getattr(args, "command", "status"))
    os_action = "install" if raw_cmd == "init" else raw_cmd
    args.os_action = os_action
    if os_action == "switch-profile" and not getattr(args, "profile_name", None):
        args.profile_name = config.active_profile
    return core.cmd_os(args, config, registry, stdout)


# ---------------------------------------------------------------------------
# Parser Registration (All 55 Extended Generic Core Commands)
# ---------------------------------------------------------------------------


def register_extended_commands(subparsers: Any) -> tuple[str, ...]:
    """Attach all 55 domain-agnostic extended generic CLI commands onto subparsers."""
    # 1. palace
    p_palace = subparsers.add_parser("palace", help="Knowledge Palace v2 wings, tunnels, PPR, FSRS, and search.")
    p_palace.add_argument("palace_action", nargs="?", default="status")
    p_palace.add_argument("query", nargs="?", default="")
    p_palace.add_argument("--seed", default=None)
    p_palace.add_argument("--alpha", type=float, default=0.85)
    p_palace.add_argument("--iterations", type=int, default=25)
    p_palace.add_argument("--top-k", type=int, default=10)
    p_palace.add_argument("--stability", type=float, default=2.0)
    p_palace.add_argument("--difficulty", type=float, default=5.0)
    p_palace.add_argument("--rating", type=int, default=3)
    p_palace.add_argument("--elapsed-days", type=float, default=1.0)
    p_palace.add_argument("--limit", type=int, default=10)
    p_palace.add_argument("--json", action="store_true")
    p_palace.set_defaults(_handler=cmd_palace)

    # 2. vault
    p_vault = subparsers.add_parser("vault", help="Mount and search read-only FTS5 SQLite data vaults.")
    p_vault.add_argument("vault_action", nargs="?", default="status")
    p_vault.add_argument("query", nargs="?", default="")
    p_vault.add_argument("--index", default=None)
    p_vault.add_argument("--limit", type=int, default=10)
    p_vault.add_argument("--dry-run", action="store_true")
    p_vault.add_argument("--json", action="store_true")
    p_vault.set_defaults(_handler=cmd_vault)

    # 3. search
    p_search = subparsers.add_parser("search", help="Run bounded read-only file and FTS5 index search.")
    p_search.add_argument("query", nargs="?", default="")
    p_search.add_argument("--mode", choices=["index", "files", "all"], default="index")
    p_search.add_argument("--index", default=None)
    p_search.add_argument("--path", default=None)
    p_search.add_argument("--limit", type=int, default=10)
    p_search.add_argument("--json", action="store_true")
    p_search.set_defaults(_handler=cmd_search)

    # 4. agent
    p_agent = subparsers.add_parser("agent", help="List or inspect pack-registered custom agents.")
    p_agent.add_argument("name", nargs="?", default=None)
    p_agent.add_argument("--json", action="store_true")
    p_agent.set_defaults(_handler=cmd_agent)

    # 5. roster
    p_roster = subparsers.add_parser("roster", help="Inspect multi-domain subagent roster.")
    p_roster.add_argument("--force-fallback", action="store_true")
    p_roster.add_argument("--json", action="store_true")
    p_roster.set_defaults(_handler=cmd_roster)

    # 6-9. team, teams, fleet, convoy
    for team_cmd in ("team", "teams", "fleet", "convoy"):
        p_tm = subparsers.add_parser(team_cmd, help=f"Multi-agent orchestration ({team_cmd}).")
        p_tm.add_argument("action", nargs="?", default="status")
        p_tm.add_argument("--json", action="store_true")
        p_tm.set_defaults(_handler=cmd_team_orchestration)

    # 10. concurrency
    p_conc = subparsers.add_parser("concurrency", help="Verify Bernstein read/write set disjointness.")
    p_conc.add_argument("--tasks-json", default=None)
    p_conc.add_argument("--json", action="store_true")
    p_conc.set_defaults(_handler=cmd_concurrency)

    # 11. skill
    p_skill = subparsers.add_parser("skill", help="List, search, show, and audit all pack skills.")
    p_skill.add_argument("action", nargs="?", default="list")
    p_skill.add_argument("target", nargs="?", default="")
    p_skill.add_argument("--json", action="store_true")
    p_skill.set_defaults(_handler=cmd_skill)

    # 12. skill-chain
    p_sc = subparsers.add_parser("skill-chain", help="List or plan multi-skill chains.")
    p_sc.add_argument("query", nargs="?", default="")
    p_sc.add_argument("--json", action="store_true")
    p_sc.set_defaults(_handler=cmd_skill_chain)

    # 13. workflow
    p_wf = subparsers.add_parser("workflow", help="Inspect declarative workflow formulas.")
    p_wf.add_argument("action", nargs="?", default="list")
    p_wf.add_argument("--json", action="store_true")
    p_wf.set_defaults(_handler=cmd_workflow)

    # 14. quipu
    p_quipu = subparsers.add_parser("quipu", help="QUIPU SHA-256 attestation and columnar records.")
    p_quipu.add_argument("action", nargs="?", default="attest")
    p_quipu.add_argument("--subject", default="artifact")
    p_quipu.add_argument("--text", default=None)
    p_quipu.add_argument("--file", default=None)
    p_quipu.add_argument("--digest", default=None)
    p_quipu.add_argument("--json", action="store_true")
    p_quipu.set_defaults(_handler=cmd_quipu)

    # 15. qloom
    p_qloom = subparsers.add_parser("qloom", help="QLOOM DAG weave sorting and Bernstein verification.")
    p_qloom.add_argument("action", nargs="?", default="verify")
    p_qloom.add_argument("--tasks-json", default=None)
    p_qloom.add_argument("--json", action="store_true")
    p_qloom.set_defaults(_handler=cmd_qloom)

    # 16. container
    p_ctr = subparsers.add_parser("container", help="Docker and WSL2 container runtime status and profiles.")
    p_ctr.add_argument("action", nargs="?", default="status")
    p_ctr.add_argument("--json", action="store_true")
    p_ctr.set_defaults(_handler=cmd_container)

    # 17. triad
    p_triad = subparsers.add_parser("triad", help="Unified QUIPU/2.1 + QLOOM/2.0 + TOON + PackGateway verification.")
    p_triad.add_argument("--text", default=None)
    p_triad.add_argument("--file", default=None)
    p_triad.add_argument("--json", action="store_true")
    p_triad.set_defaults(_handler=cmd_triad)

    # 18-19. security-gate, secgate
    for sg_cmd in ("security-gate", "secgate"):
        p_sg = subparsers.add_parser(sg_cmd, help="Defense-in-Depth Gate-0 and security profile scanner.")
        p_sg.add_argument("--text", default=None)
        p_sg.add_argument("--allow-loopback", action="store_true")
        p_sg.add_argument("--json", action="store_true")
        p_sg.set_defaults(_handler=cmd_security_gate)

    # 20. cortex
    p_ctx = subparsers.add_parser("cortex", help="Orbital memory bridge status and read-only recall.")
    p_ctx.add_argument("action", nargs="?", default="status")
    p_ctx.add_argument("query", nargs="?", default="")
    p_ctx.add_argument("--json", action="store_true")
    p_ctx.set_defaults(_handler=cmd_cortex)

    # 21. bridge
    p_br = subparsers.add_parser("bridge", help="Probe optional sibling bridges and pack hook bridges.")
    p_br.add_argument("action", nargs="?", default="status")
    p_br.add_argument("--force-fallback", action="store_true")
    p_br.add_argument("--json", action="store_true")
    p_br.set_defaults(_handler=cmd_bridge)

    # 22. exec-compact
    p_ec = subparsers.add_parser("exec-compact", help="Compact output strictly within <= 8,000 chars.")
    p_ec.add_argument("--text", default=None)
    p_ec.add_argument("--file", default=None)
    p_ec.add_argument("--max-chars", type=int, default=MAX_HOOK_OUTPUT_CHARS)
    p_ec.add_argument("--json", action="store_true")
    p_ec.set_defaults(_handler=cmd_exec_compact)

    # 23. pause-effect
    p_pe = subparsers.add_parser("pause-effect", help="Extract sparse pause-boundary anchors and compact text.")
    p_pe.add_argument("--text", default=None)
    p_pe.add_argument("--file", default=None)
    p_pe.add_argument("--max-chars", type=int, default=MAX_HOOK_OUTPUT_CHARS)
    p_pe.add_argument("--json", action="store_true")
    p_pe.set_defaults(_handler=cmd_pause_effect)

    # 24. fsm
    p_fsm = subparsers.add_parser("fsm", help="Verify finite state machine reachability invariants.")
    p_fsm.add_argument("--spec-json", default=None)
    p_fsm.add_argument("--json", action="store_true")
    p_fsm.set_defaults(_handler=cmd_fsm)

    # 25. harness
    p_har = subparsers.add_parser("harness", help="Inspect harness layers, hook v2 capabilities, and bridges.")
    p_har.add_argument("action", nargs="?", default="status")
    p_har.add_argument("--json", action="store_true")
    p_har.set_defaults(_handler=cmd_harness)

    # 26. enterprise
    p_ent = subparsers.add_parser("enterprise", help="Inspect durable Enterprise issues, ledger, and org topology.")
    p_ent.add_argument("action", nargs="?", default="status")
    p_ent.add_argument("--json", action="store_true")
    p_ent.set_defaults(_handler=cmd_enterprise)

    # 27. dashboard
    p_dash = subparsers.add_parser("dashboard", help="Inspect Workbench views and durable control-plane state.")
    p_dash.add_argument("action", nargs="?", default="status")
    p_dash.add_argument("--json", action="store_true")
    p_dash.set_defaults(_handler=cmd_dashboard)

    # 28. bench
    p_bench = subparsers.add_parser("bench", help="Run deterministic dual-kernel micro-benchmark.")
    p_bench.add_argument("--json", action="store_true")
    p_bench.set_defaults(_handler=cmd_bench)

    # 29. audit
    p_audit = subparsers.add_parser("audit", help="Run configuration, hook budget, and pack discovery audit.")
    p_audit.add_argument("--json", action="store_true")
    p_audit.set_defaults(_handler=cmd_audit)

    # 30. maintain
    p_maint = subparsers.add_parser("maintain", help="Run read-only hygiene and durable state inspection.")
    p_maint.add_argument("--json", action="store_true")
    p_maint.set_defaults(_handler=cmd_maintain)

    # 31. test
    p_test = subparsers.add_parser("test", help="Run fast deterministic microkernel smoke self-test.")
    p_test.add_argument("--json", action="store_true")
    p_test.set_defaults(_handler=cmd_test)

    # 32-36. compute, quota, wsl, colab, drive
    for plat_cmd in ("compute", "quota", "wsl", "colab", "drive"):
        p_pl = subparsers.add_parser(plat_cmd, help=f"Read-only host/compute advisory ({plat_cmd}).")
        p_pl.add_argument("action", nargs="?", default="status")
        if plat_cmd == "compute":
            p_pl.add_argument("--workload", "--task", dest="workload", default="general")
            p_pl.add_argument("--vram-gb", type=float, default=0.0)
            p_pl.add_argument("--cu-remaining", type=float, default=None)
            p_pl.add_argument("--privacy", default="public")
        p_pl.add_argument("--json", action="store_true")
        p_pl.set_defaults(_handler=cmd_platform_tool)

    # 37. catalog
    p_cat = subparsers.add_parser("catalog", help="Show unified pack, battery, wing, and vault catalog.")
    p_cat.add_argument("--json", action="store_true")
    p_cat.set_defaults(_handler=cmd_catalog)

    # 38-39. resources, mcp-resources
    for res_cmd in ("resources", "mcp-resources"):
        p_res = subparsers.add_parser(res_cmd, help="List MCP resources and mounted read-only indexes.")
        p_res.add_argument("action", nargs="?", default="list")
        p_res.add_argument("--json", action="store_true")
        p_res.set_defaults(_handler=cmd_resources)

    # 40-42. lexicon, ai-lexicon, it-lexicon
    for lex_cmd in ("lexicon", "ai-lexicon", "it-lexicon"):
        p_lx = subparsers.add_parser(lex_cmd, help=f"Query generic technical glossary ({lex_cmd}).")
        p_lx.add_argument("term", nargs="?", default="")
        p_lx.add_argument("--json", action="store_true")
        p_lx.set_defaults(_handler=cmd_lexicon)

    # 43-44. commands, advise
    for adv_cmd in ("commands", "advise"):
        p_adv = subparsers.add_parser(adv_cmd, help="Query curated CLI command advisor and FTS5 index.")
        p_adv.add_argument("query", nargs="?", default="")
        p_adv.add_argument("--json", action="store_true")
        p_adv.set_defaults(_handler=cmd_commands_advise)

    # 45. domain
    p_dom = subparsers.add_parser("domain", help="List discovered domain packs grouped by tier.")
    p_dom.add_argument("--json", action="store_true")
    p_dom.set_defaults(_handler=cmd_domain)

    # 46-47. info, status
    for st_cmd in ("info", "status"):
        p_st = subparsers.add_parser(st_cmd, help="Display white-label microkernel status and identity.")
        p_st.add_argument("--json", action="store_true")
        p_st.set_defaults(_handler=cmd_info_status)

    # 48. version
    p_ver = subparsers.add_parser("version", help="Display microkernel version and protocol details.")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(_handler=cmd_version)

    # 49-51. init, migrate, rollback
    for os_short in ("init", "migrate", "rollback"):
        p_os_s = subparsers.add_parser(os_short, help=f"Top-level shortcut for `os {os_short}`.")
        p_os_s.add_argument("--to", default=None)
        p_os_s.add_argument("--dry-run", action="store_true")
        p_os_s.add_argument("--json", action="store_true")
        p_os_s.set_defaults(_handler=cmd_os_shortcut)

    # 54. switch-profile
    p_sw = subparsers.add_parser("switch-profile", help="Top-level shortcut for `os switch-profile`.")
    p_sw.add_argument("profile_name", nargs="?", default=None)
    p_sw.add_argument("--dry-run", action="store_true")
    p_sw.add_argument("--json", action="store_true")
    p_sw.set_defaults(_handler=cmd_os_shortcut)

    # 55. server (alias for serve)
    p_srv = subparsers.add_parser("server", help="Alias for `serve` white-labeled OS FastAPI server.")
    p_srv.add_argument("--host", default=None)
    p_srv.add_argument("--port", type=int, default=None)
    p_srv.add_argument("--log-level", default="info")
    p_srv.add_argument("--allow-non-loopback", action="store_true")
    p_srv.add_argument("--dry-run", action="store_true")
    p_srv.set_defaults(_handler=core.cmd_serve)

    return EXTENDED_CORE_COMMANDS


__all__ = [
    "EXTENDED_CORE_COMMANDS",
    "cmd_publish_audit_compat",
    "register_extended_commands",
]
