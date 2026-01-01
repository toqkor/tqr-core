"""Pure-stdlib genotype extraction, Fisher Geometric Model, and pairwise epistasis analysis.

Provides deterministic AST and optional safe runtime inspection of core and pack
phenotypes without any hardcoded plugin or battery names, ensuring zero-domain
clean-room modularity and bare `python3 -S` stdlib importability.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import math
import os
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tqr import __version__ as CORE_VERSION
from tqr.config import TqrConfig
from tqr.config import canonical_json as _canonical_json
from tqr.sdk.hookspecs import HarnessPackSpec
from tqr.sdk.pack_manifest import MAX_HOOK_CHARS_CEILING, PackInfo, load_pack_manifest
from tqr.sdk.pack_manifest import satisfies_semver_range as _satisfies_semver_range
from tqr.sdk.registry import PackRegistry

_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "node_modules",
        "build",
        "dist",
        "tests",
        "target",
    }
)
_KNOWN_HOOKSPEC_NAMES: frozenset[str] = frozenset(
    name for name in dir(HarnessPackSpec) if name.startswith("register_")
)
_HTTP_DECORATOR_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "patch", "delete", "options", "head", "api_route"}
)
_PROTO_VER_RE = re.compile(r"/v(\d+)(?:\.(\d+))?$")
MAX_MCP_TOOL_NAME_CHARS: int = 48

_CORE_ROUTES_AST_CACHE: dict[tuple[str, int], tuple[str, ...]] = {}
_CORE_CONTRACT_AST_CACHE: dict[
    tuple[tuple[str, int], ...],
    tuple[dict[str, dict[str, Any]], set[str]],
] = {}
_PACK_DISK_SCAN_CACHE: dict[
    tuple[str, int, int, int],
    dict[str, Any],
] = {}
_CORE_GENOTYPE_CACHE: dict[
    tuple[str, int, int, str, int, tuple[tuple[str, int], ...]],
    GenotypeSnapshot,
] = {}


def _dir_fingerprint(root_dir: Path) -> tuple[str, int, int, int]:
    """Compute fast (resolved_dir, max_mtime_ns, file_count, total_size) cache key."""
    resolved = str(root_dir.resolve())
    max_mtime_ns = 0
    file_count = 0
    total_size = 0

    def _stat_file(path: Path) -> None:
        nonlocal max_mtime_ns, file_count, total_size
        try:
            st = path.stat()
        except OSError:
            return
        file_count += 1
        total_size += st.st_size
        if st.st_mtime_ns > max_mtime_ns:
            max_mtime_ns = st.st_mtime_ns

    _stat_file(root_dir / "pack.toml")
    _stat_file(root_dir / "hooks.json")
    hooks_dir = root_dir / "hooks"
    if hooks_dir.is_dir():
        with contextlib.suppress(OSError), os.scandir(hooks_dir) as it:
            for entry in it:
                if entry.name.endswith(".json") and entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    file_count += 1
                    total_size += st.st_size
                    if st.st_mtime_ns > max_mtime_ns:
                        max_mtime_ns = st.st_mtime_ns

    for meta_dir in ("genesis", "genome"):
        sub_dir = root_dir / meta_dir
        if sub_dir.is_dir():
            with contextlib.suppress(OSError), os.scandir(sub_dir) as it:
                for entry in it:
                    if entry.name.endswith(".json") and entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        file_count += 1
                        total_size += st.st_size
                        if st.st_mtime_ns > max_mtime_ns:
                            max_mtime_ns = st.st_mtime_ns

    scan_target = (root_dir / "src") if (root_dir / "src").is_dir() else root_dir
    if scan_target.is_dir():
        stack: list[str] = [str(scan_target)]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        name = entry.name
                        if entry.is_dir(follow_symlinks=False):
                            if name not in _SKIP_WALK_DIRS:
                                stack.append(entry.path)
                        elif name.endswith(".py") and entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            file_count += 1
                            total_size += st.st_size
                            if st.st_mtime_ns > max_mtime_ns:
                                max_mtime_ns = st.st_mtime_ns
            except OSError:
                continue

    return (resolved, max_mtime_ns, file_count, total_size)


def _copy_genotype_snapshot(snap: GenotypeSnapshot) -> GenotypeSnapshot:
    return GenotypeSnapshot(
        component_id=snap.component_id,
        version=snap.version,
        tier=snap.tier,
        private_quarantined=snap.private_quarantined,
        pack_protocol=snap.pack_protocol,
        core_api_range=snap.core_api_range,
        max_hook_chars=snap.max_hook_chars,
        dependencies=list(snap.dependencies),
        public_functions=_copy_func_sig_map(snap.public_functions),
        hookimpls=list(snap.hookimpls),
        cli_commands=list(snap.cli_commands),
        mcp_tools=list(snap.mcp_tools),
        mcp_resources=list(snap.mcp_resources),
        fastapi_routes=list(snap.fastapi_routes),
        workbench_views=list(snap.workbench_views),
        workbench_assets=list(snap.workbench_assets),
        gate0_rules_count=snap.gate0_rules_count,
        monitored_services=list(snap.monitored_services),
        evolution_policies_count=snap.evolution_policies_count,
        canalization_markers=list(snap.canalization_markers),
        genotype_sha256=snap.genotype_sha256,
    )


def _copy_func_sig_map(source: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    return {
        k: {
            "required": list(v["required"]),
            "optional": list(v["optional"]),
            "has_vararg": bool(v["has_vararg"]),
            "has_kwarg": bool(v["has_kwarg"]),
        }
        for k, v in source.items()
    }


def _parse_protocol_version(protocol: str) -> tuple[str, tuple[int, int]] | None:
    cleaned = str(protocol or "").strip()
    match = _PROTO_VER_RE.search(cleaned)
    if not match:
        return None
    prefix = cleaned[: match.start()]
    return prefix, (int(match.group(1)), int(match.group(2) or 0))


def _normalize_func_sig(raw: Mapping[str, Any]) -> dict[str, Any]:
    req = sorted({str(x) for x in raw.get("required", []) if str(x)})
    opt = sorted({str(x) for x in raw.get("optional", []) if str(x)})
    return {
        "required": req,
        "optional": opt,
        "has_vararg": bool(raw.get("has_vararg", False)),
        "has_kwarg": bool(raw.get("has_kwarg", False)),
    }


def _normalize_views(views: Iterable[Any]) -> list[tuple[str, int]]:
    by_id: dict[str, int] = {}
    for item in views:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            vid = str(item[0]).strip()
            try:
                order = int(item[1])
            except (TypeError, ValueError):
                order = 100
            if vid:
                by_id[vid] = order
        elif isinstance(item, Mapping):
            vid = str(item.get("id", "")).strip()
            try:
                order = int(item.get("order", 100))
            except (TypeError, ValueError):
                order = 100
            if vid:
                by_id[vid] = order
    return sorted(by_id.items(), key=lambda pair: (pair[1], pair[0]))


@dataclass
class GenotypeSnapshot:
    """Structural genotype and expressed phenotypic surface snapshot of a component."""

    component_id: str
    version: str
    tier: str = "public"
    private_quarantined: bool = False
    pack_protocol: str = "harness-pack/v1"
    core_api_range: str = ">=2.0.0,<3.0.0"
    max_hook_chars: int = MAX_HOOK_CHARS_CEILING
    dependencies: list[str] = field(default_factory=list)
    public_functions: dict[str, dict[str, Any]] = field(default_factory=dict)
    hookimpls: list[str] = field(default_factory=list)
    cli_commands: list[str] = field(default_factory=list)
    mcp_tools: list[str] = field(default_factory=list)
    mcp_resources: list[str] = field(default_factory=list)
    fastapi_routes: list[str] = field(default_factory=list)
    workbench_views: list[tuple[str, int]] = field(default_factory=list)
    workbench_assets: list[int] = field(default_factory=list)
    gate0_rules_count: int = 0
    monitored_services: list[str] = field(default_factory=list)
    evolution_policies_count: int = 0
    canalization_markers: list[str] = field(default_factory=list)
    genotype_sha256: str = ""

    def __post_init__(self) -> None:
        self.component_id = str(self.component_id or "unknown").strip()
        self.version = str(self.version or "0.0.0").strip()
        self.tier = str(self.tier or "public").strip().lower()
        self.private_quarantined = bool(self.private_quarantined)
        self.pack_protocol = str(self.pack_protocol or "harness-pack/v1").strip()
        self.core_api_range = str(self.core_api_range or "").strip()
        self.max_hook_chars = int(self.max_hook_chars)
        self.dependencies = sorted({str(d).strip() for d in self.dependencies if str(d).strip()})
        self.public_functions = {
            str(k): _normalize_func_sig(v)
            for k, v in sorted(self.public_functions.items())
            if isinstance(v, Mapping)
        }
        self.hookimpls = sorted({str(h).strip() for h in self.hookimpls if str(h).strip()})
        self.cli_commands = sorted({str(c).strip() for c in self.cli_commands if str(c).strip()})
        self.mcp_tools = sorted({str(t).strip() for t in self.mcp_tools if str(t).strip()})
        self.mcp_resources = sorted({str(r).strip() for r in self.mcp_resources if str(r).strip()})
        self.fastapi_routes = sorted({str(r).strip() for r in self.fastapi_routes if str(r).strip()})
        self.workbench_views = _normalize_views(self.workbench_views)
        self.workbench_assets = sorted(int(p) for p in self.workbench_assets if not isinstance(p, bool))
        self.gate0_rules_count = max(0, int(self.gate0_rules_count))
        self.monitored_services = sorted(
            {str(s).strip() for s in self.monitored_services if str(s).strip()}
        )
        self.evolution_policies_count = max(0, int(self.evolution_policies_count))
        self.canalization_markers = sorted(
            {str(m).strip() for m in self.canalization_markers if str(m).strip()}
        )
        if not self.genotype_sha256:
            self.genotype_sha256 = self._compute_digest()

    def _structural_payload(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "version": self.version,
            "tier": self.tier,
            "private_quarantined": self.private_quarantined,
            "pack_protocol": self.pack_protocol,
            "core_api_range": self.core_api_range,
            "max_hook_chars": self.max_hook_chars,
            "dependencies": list(self.dependencies),
            "public_functions": self.public_functions,
            "hookimpls": list(self.hookimpls),
            "cli_commands": list(self.cli_commands),
            "mcp_tools": list(self.mcp_tools),
            "mcp_resources": list(self.mcp_resources),
            "fastapi_routes": list(self.fastapi_routes),
            "workbench_views": [[vid, order] for vid, order in self.workbench_views],
            "workbench_assets": list(self.workbench_assets),
            "gate0_rules_count": self.gate0_rules_count,
            "monitored_services": list(self.monitored_services),
            "evolution_policies_count": self.evolution_policies_count,
            "canalization_markers": list(self.canalization_markers),
        }

    def _compute_digest(self) -> str:
        return hashlib.sha256(_canonical_json(self._structural_payload()).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Serialize GenotypeSnapshot into a JSON-compatible dictionary."""
        payload = self._structural_payload()
        payload["genotype_sha256"] = self.genotype_sha256
        return payload


def _extract_str_constant(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        val = node.value.strip()
        return val or None
    return None


def _extract_int_constant(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
        and not isinstance(node.operand.value, bool)
    ):
        return -int(node.operand.value)
    return None


def _dict_lookup_str(node: ast.Dict, keys: tuple[str, ...]) -> str | None:
    for k_node, v_node in zip(node.keys, node.values, strict=False):
        k_str = _extract_str_constant(k_node)
        if k_str in keys:
            val = _extract_str_constant(v_node)
            if val:
                return val
    return None


def _dict_lookup_int(node: ast.Dict, keys: tuple[str, ...]) -> int | None:
    for k_node, v_node in zip(node.keys, node.values, strict=False):
        k_str = _extract_str_constant(k_node)
        if k_str in keys:
            val = _extract_int_constant(v_node)
            if val is not None:
                return val
    return None


def _extract_function_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    is_method: bool,
) -> dict[str, Any]:
    args = node.args
    pos_args = list(args.posonlyargs) + list(args.args)
    if is_method and pos_args and pos_args[0].arg in {"self", "cls"}:
        pos_args = pos_args[1:]

    defaults_count = len(args.defaults)
    req_split = max(0, len(pos_args) - defaults_count)
    required = [a.arg for a in pos_args[:req_split]]
    optional = [a.arg for a in pos_args[req_split:]]

    for kw_arg, kw_def in zip(args.kwonlyargs, args.kw_defaults, strict=False):
        if kw_def is None:
            required.append(kw_arg.arg)
        else:
            optional.append(kw_arg.arg)

    return {
        "required": sorted(set(required)),
        "optional": sorted(set(optional)),
        "has_vararg": args.vararg is not None,
        "has_kwarg": args.kwarg is not None,
    }


def _count_returned_items(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    best = 0
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Return) and sub.value is not None:
            val = sub.value
            if isinstance(val, (ast.List, ast.Tuple)):
                best = max(best, len(val.elts))
            elif isinstance(val, ast.Dict):
                best = max(best, 1 if val.keys else 0)
            elif not (isinstance(val, ast.Constant) and val.value is None):
                best = max(best, 1)
    return best


def _ast_callee_name(call_node: ast.Call) -> str:
    if isinstance(call_node.func, ast.Attribute):
        return call_node.func.attr
    if isinstance(call_node.func, ast.Name):
        return call_node.func.id
    return ""


def _ast_call_kw_or_arg0_str(call_node: ast.Call, kw_name: str) -> str | None:
    for kw in call_node.keywords:
        if kw.arg == kw_name:
            val = _extract_str_constant(kw.value)
            if val:
                return val
    return _extract_str_constant(call_node.args[0]) if call_node.args else None


def _inspect_ast_cli_commands(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, ctx: dict[str, Any]) -> None:
    pos_args = [a.arg for a in fn_node.args.posonlyargs] + [a.arg for a in fn_node.args.args]
    if pos_args and pos_args[0] in {"self", "cls"}:
        pos_args = pos_args[1:]
    subparsers_names: set[str] = {pos_args[0]} if pos_args else {"subparsers"}
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Name) and sub.value.id in subparsers_names:
            for tgt in sub.targets:
                if isinstance(tgt, ast.Name):
                    subparsers_names.add(tgt.id)
    cli_commands: set[str] = ctx["cli_commands"]
    for sub in ast.walk(fn_node):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "add_parser"
            and isinstance(sub.func.value, ast.Name)
            and sub.func.value.id in subparsers_names
        ):
            cmd = _ast_call_kw_or_arg0_str(sub, "name")
            if cmd:
                cli_commands.add(cmd)
        elif isinstance(sub, ast.Return) and isinstance(sub.value, (ast.List, ast.Tuple)):
            for elt in sub.value.elts:
                cmd = _extract_str_constant(elt)
                if cmd:
                    cli_commands.add(cmd)


def _inspect_ast_named_specs(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    sink: set[str],
    dict_key: str,
    class_names: frozenset[str],
) -> None:
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Dict):
            val = _dict_lookup_str(sub, (dict_key,))
            if val:
                sink.add(val)
        elif isinstance(sub, ast.Call) and _ast_callee_name(sub) in class_names:
            val = _ast_call_kw_or_arg0_str(sub, dict_key)
            if val:
                sink.add(val)


def _inspect_ast_workbench_views(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, ctx: dict[str, Any]) -> None:
    views: dict[str, int] = ctx["workbench_views"]
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Dict):
            vid = _dict_lookup_str(sub, ("id",))
            if vid:
                order = _dict_lookup_int(sub, ("order",))
                views[vid] = order if order is not None else 100
        elif isinstance(sub, ast.Call) and _ast_callee_name(sub) in {"WorkbenchView", "WorkbenchViewSpec"}:
            vid = _ast_call_kw_or_arg0_str(sub, "id")
            order = 100
            for kw in sub.keywords:
                if kw.arg == "order":
                    parsed_o = _extract_int_constant(kw.value)
                    if parsed_o is not None:
                        order = parsed_o
            if vid:
                views[vid] = order


def _inspect_ast_workbench_assets(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, ctx: dict[str, Any]) -> None:
    found_prio = False
    has_assets = False
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Dict):
            prio = _dict_lookup_int(sub, ("priority",))
            if prio is not None:
                ctx["workbench_assets"].append(prio)
                found_prio = True
            if any(_extract_str_constant(k) in {"stylesheets", "module_scripts"} for k in sub.keys):
                has_assets = True
    if has_assets and not found_prio:
        ctx["workbench_assets"].append(10)


def _inspect_ast_monitored_services(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, ctx: dict[str, Any]) -> None:
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Dict):
            sid = _dict_lookup_str(sub, ("service_id",))
            if sid:
                ctx["monitored_services"].add(sid)


def _inspect_ast_evolution_policies(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, ctx: dict[str, Any]) -> None:
    dict_count = sum(
        1 for sub in ast.walk(fn_node) if isinstance(sub, ast.Dict) and _dict_lookup_str(sub, ("policy_id", "id"))
    )
    counters: dict[str, int] = ctx["counters"]
    counters["evolution_policies_count"] = max(
        counters["evolution_policies_count"],
        dict_count if dict_count > 0 else _count_returned_items(fn_node),
    )


_AST_HOOK_INSPECTORS: dict[str, Any] = {
    "register_cli_commands": _inspect_ast_cli_commands,
    "register_mcp_tools": lambda fn, ctx: _inspect_ast_named_specs(
        fn, sink=ctx["mcp_tools"], dict_key="name", class_names=frozenset({"McpTool", "McpToolSpec"})
    ),
    "register_mcp_resources": lambda fn, ctx: _inspect_ast_named_specs(
        fn, sink=ctx["mcp_resources"], dict_key="uri", class_names=frozenset({"McpResource", "McpResourceSpec"})
    ),
    "register_workbench_views": _inspect_ast_workbench_views,
    "register_workbench_assets": _inspect_ast_workbench_assets,
    "register_gate0_rules": lambda fn, ctx: ctx["counters"].__setitem__(
        "gate0_rules_count", max(ctx["counters"]["gate0_rules_count"], _count_returned_items(fn))
    ),
    "register_monitored_services": _inspect_ast_monitored_services,
    "register_evolution_policies": _inspect_ast_evolution_policies,
}


def _inspect_hook_ast(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    cli_commands: set[str],
    mcp_tools: set[str],
    mcp_resources: set[str],
    workbench_views: dict[str, int],
    workbench_assets: list[int],
    monitored_services: set[str],
    counters: dict[str, int],
) -> None:
    visitor = _AST_HOOK_INSPECTORS.get(fn_node.name)
    if visitor is None:
        return
    visitor(
        fn_node,
        {
            "cli_commands": cli_commands,
            "mcp_tools": mcp_tools,
            "mcp_resources": mcp_resources,
            "workbench_views": workbench_views,
            "workbench_assets": workbench_assets,
            "monitored_services": monitored_services,
            "counters": counters,
        },
    )


def _extract_route_decorators(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    routes: list[str] = []
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
            continue
        method = dec.func.attr.lower()
        if method not in _HTTP_DECORATOR_METHODS:
            continue
        path_val: str | None = None
        if dec.args:
            path_val = _extract_str_constant(dec.args[0])
        if path_val is None:
            for kw in dec.keywords:
                if kw.arg == "path":
                    path_val = _extract_str_constant(kw.value)
        if path_val and path_val.startswith("/"):
            verb = "ANY" if method == "api_route" else method.upper()
            routes.append(f"{verb} {path_val}")
    return routes


class _RecordingParser:
    """Minimal argparse stub recording registered CLI commands without side effects."""

    def __init__(self, sink: set[str]) -> None:
        self._sink = sink

    def add_argument(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def set_defaults(self, **_kwargs: Any) -> None:
        return None

    def add_subparsers(self, **_kwargs: Any) -> _RecordingSubparsers:
        return _RecordingSubparsers(self._sink, record=False)


class _RecordingSubparsers:
    """Minimal subparsers stub capturing top-level pack CLI command registrations."""

    def __init__(self, sink: set[str], *, record: bool = True) -> None:
        self._sink = sink
        self._record = record

    def add_parser(self, name: str, *_args: Any, **_kwargs: Any) -> _RecordingParser:
        if self._record and isinstance(name, str) and name.strip():
            self._sink.add(name.strip())
        return _RecordingParser(self._sink)


def _inspect_inst_cli(fn: Any, ctx: dict[str, Any]) -> None:
    recorder = _RecordingSubparsers(ctx["cli_commands"], record=True)
    res = fn(subparsers=recorder)
    if isinstance(res, (list, tuple)):
        for item in res:
            if isinstance(item, str) and item.strip():
                ctx["cli_commands"].add(item.strip())


def _inspect_inst_attr_list(fn: Any, sink: set[str], attr_name: str) -> None:
    raw = fn() or []
    for item in raw if isinstance(raw, (list, tuple)) else [raw]:
        val = item.get(attr_name) if isinstance(item, Mapping) else getattr(item, attr_name, None)
        if isinstance(val, str) and val.strip():
            sink.add(val.strip())


def _inspect_inst_views(fn: Any, ctx: dict[str, Any]) -> None:
    raw = fn() or []
    views: dict[str, int] = ctx["workbench_views"]
    for item in raw if isinstance(raw, (list, tuple)) else [raw]:
        if isinstance(item, Mapping) and item.get("id"):
            vid = str(item["id"]).strip()
            try:
                order = int(item.get("order", 100))
            except (TypeError, ValueError):
                order = 100
            if vid:
                views[vid] = order
        elif getattr(item, "id", None):
            vid = str(item.id).strip()
            if vid:
                views[vid] = int(getattr(item, "order", 100))


def _inspect_inst_assets(fn: Any, ctx: dict[str, Any]) -> None:
    raw = fn()
    if not isinstance(raw, Mapping):
        return
    for key in ("stylesheets", "module_scripts"):
        entries = raw.get(key)
        if not isinstance(entries, (list, tuple)):
            continue
        for entry in entries:
            if isinstance(entry, Mapping):
                try:
                    ctx["workbench_assets"].append(int(entry.get("priority", 10)))
                except (TypeError, ValueError):
                    ctx["workbench_assets"].append(10)
            elif isinstance(entry, str) and entry.strip():
                ctx["workbench_assets"].append(10)


def _inspect_inst_count(fn: Any, counters: dict[str, int], key: str) -> None:
    raw = fn()
    if isinstance(raw, (list, tuple)):
        counters[key] = max(counters[key], len(raw))
    elif raw is not None:
        counters[key] = max(counters[key], 1)


def _inspect_inst_services(fn: Any, ctx: dict[str, Any]) -> None:
    raw = fn() or []
    for item in raw if isinstance(raw, (list, tuple)) else [raw]:
        if isinstance(item, Mapping) and item.get("service_id"):
            ctx["monitored_services"].add(str(item["service_id"]).strip())


def _inspect_inst_routers(fn: Any, ctx: dict[str, Any]) -> None:
    raw = fn() or []
    for entry in raw if isinstance(raw, (list, tuple)) else [raw]:
        router = entry.get("router") if isinstance(entry, Mapping) else (
            entry[1] if isinstance(entry, tuple) and len(entry) == 2 else entry
        )
        routes = getattr(router, "routes", None)
        if not isinstance(routes, (list, tuple)):
            continue
        for route in routes:
            r_path = getattr(route, "path", None)
            r_methods = getattr(route, "methods", None)
            if isinstance(r_path, str) and r_path:
                if r_methods:
                    for m in sorted(str(x).upper() for x in r_methods):
                        ctx["fastapi_routes"].add(f"{m} {r_path}")
                else:
                    ctx["fastapi_routes"].add(f"ANY {r_path}")


_INSTANCE_HOOK_INSPECTORS: dict[str, Any] = {
    "register_cli_commands": _inspect_inst_cli,
    "register_mcp_tools": lambda fn, ctx: _inspect_inst_attr_list(fn, ctx["mcp_tools"], "name"),
    "register_mcp_resources": lambda fn, ctx: _inspect_inst_attr_list(fn, ctx["mcp_resources"], "uri"),
    "register_workbench_views": _inspect_inst_views,
    "register_workbench_assets": _inspect_inst_assets,
    "register_gate0_rules": lambda fn, ctx: _inspect_inst_count(fn, ctx["counters"], "gate0_rules_count"),
    "register_monitored_services": _inspect_inst_services,
    "register_evolution_policies": lambda fn, ctx: _inspect_inst_count(
        fn, ctx["counters"], "evolution_policies_count"
    ),
    "register_fastapi_routers": _inspect_inst_routers,
}


def _inspect_plugin_instance(
    instance: Any,
    *,
    hookimpls: set[str],
    cli_commands: set[str],
    mcp_tools: set[str],
    mcp_resources: set[str],
    workbench_views: dict[str, int],
    workbench_assets: list[int],
    monitored_services: set[str],
    fastapi_routes: set[str],
    counters: dict[str, int],
) -> None:
    ctx: dict[str, Any] = {
        "cli_commands": cli_commands,
        "mcp_tools": mcp_tools,
        "mcp_resources": mcp_resources,
        "workbench_views": workbench_views,
        "workbench_assets": workbench_assets,
        "monitored_services": monitored_services,
        "fastapi_routes": fastapi_routes,
        "counters": counters,
    }
    for h_name in _KNOWN_HOOKSPEC_NAMES:
        fn = getattr(instance, h_name, None)
        if not callable(fn):
            continue
        hookimpls.add(h_name)
        inspector = _INSTANCE_HOOK_INSPECTORS.get(h_name)
        if inspector is not None:
            with contextlib.suppress(Exception):
                inspector(fn, ctx)


def _scan_python_tree(
    scan_root: Path,
    *,
    public_functions: dict[str, dict[str, Any]],
    hookimpls: set[str],
    cli_commands: set[str],
    mcp_tools: set[str],
    mcp_resources: set[str],
    fastapi_routes: set[str],
    workbench_views: dict[str, int],
    workbench_assets: list[int],
    monitored_services: set[str],
    canalization_markers: set[str],
    counters: dict[str, int],
) -> None:
    if not scan_root.is_dir():
        return
    for root, dirnames, filenames in os.walk(scan_root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SKIP_WALK_DIRS]
        root_p = Path(root)
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            fpath = root_p / fname
            try:
                source_text = fpath.read_text(encoding="utf-8")
                tree = ast.parse(source_text, filename=str(fpath))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue

            rel_mod = fpath.relative_to(scan_root).with_suffix("").as_posix().replace("/", ".")
            if rel_mod.endswith(".__init__"):
                rel_mod = rel_mod[:-9] or "pkg"

            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not node.name.startswith("_"):
                        sig = _extract_function_signature(node, is_method=False)
                        public_functions[f"{rel_mod}.{node.name}"] = sig
                        if sig["has_kwarg"]:
                            canalization_markers.add("kwargs_buffering")
                        if sig["optional"]:
                            canalization_markers.add("default_param_buffering")
                    for route_str in _extract_route_decorators(node):
                        fastapi_routes.add(route_str)
                    if node.name in _KNOWN_HOOKSPEC_NAMES:
                        hookimpls.add(node.name)
                        _inspect_hook_ast(
                            node,
                            cli_commands=cli_commands,
                            mcp_tools=mcp_tools,
                            mcp_resources=mcp_resources,
                            workbench_views=workbench_views,
                            workbench_assets=workbench_assets,
                            monitored_services=monitored_services,
                            counters=counters,
                        )
                elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if not item.name.startswith("_"):
                                sig = _extract_function_signature(item, is_method=True)
                                public_functions[f"{rel_mod}.{node.name}.{item.name}"] = sig
                                if sig["has_kwarg"]:
                                    canalization_markers.add("kwargs_buffering")
                                if sig["optional"]:
                                    canalization_markers.add("default_param_buffering")
                            for route_str in _extract_route_decorators(item):
                                fastapi_routes.add(route_str)
                            if item.name in _KNOWN_HOOKSPEC_NAMES:
                                hookimpls.add(item.name)
                                _inspect_hook_ast(
                                    item,
                                    cli_commands=cli_commands,
                                    mcp_tools=mcp_tools,
                                    mcp_resources=mcp_resources,
                                    workbench_views=workbench_views,
                                    workbench_assets=workbench_assets,
                                    monitored_services=monitored_services,
                                    counters=counters,
                                )

            # Nested route decorators and fallback error isolation markers
            for sub in ast.walk(tree):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for route_str in _extract_route_decorators(sub):
                        fastapi_routes.add(route_str)
                elif isinstance(sub, ast.Try):
                    canalization_markers.add("fallback_error_isolation")


def extract_pack_genotype(
    pack_dir: Path | None,
    pack_info: PackInfo | None = None,
    *,
    instance: Any = None,
) -> GenotypeSnapshot:
    """Extract a deterministic GenotypeSnapshot from a pack directory and optional live instance."""
    root_dir: Path | None = Path(pack_dir).expanduser() if pack_dir is not None else None
    manifest_path: Path | None = (root_dir / "pack.toml") if root_dir is not None else None

    raw_pack_tbl: dict[str, Any] = {}
    if manifest_path is not None and manifest_path.is_file():
        with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
            parsed = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            tbl = parsed.get("pack") if isinstance(parsed.get("pack"), dict) else parsed
            if isinstance(tbl, dict):
                raw_pack_tbl = tbl

    resolved_info = pack_info
    if resolved_info is None and manifest_path is not None and manifest_path.is_file():
        with contextlib.suppress(OSError, tomllib.TOMLDecodeError, ValueError):
            resolved_info = load_pack_manifest(
                manifest_path,
                accepted_protocols=("harness-pack/v1", "harness-pack/v1.1"),
            )

    component_id = (
        resolved_info.name
        if resolved_info is not None
        else str(raw_pack_tbl.get("name") or (root_dir.name if root_dir is not None else "") or "unknown-pack").strip()
    )
    version = (
        resolved_info.version
        if resolved_info is not None
        else str(raw_pack_tbl.get("version") or "0.0.0").strip()
    )
    tier = (
        resolved_info.tier
        if resolved_info is not None
        else str(raw_pack_tbl.get("tier") or "public").strip().lower()
    )
    private_q = (
        resolved_info.private_quarantined
        if resolved_info is not None
        else bool(raw_pack_tbl.get("private_quarantined", tier == "private"))
    )
    protocol = (
        resolved_info.protocol
        if resolved_info is not None
        else str(raw_pack_tbl.get("pack_protocol") or raw_pack_tbl.get("protocol") or "harness-pack/v1").strip()
    )
    core_api_range = (
        resolved_info.core_api_range
        if resolved_info is not None
        else str(raw_pack_tbl.get("core_api_range") or raw_pack_tbl.get("requires_core") or ">=2.0.0,<3.0.0").strip()
    )
    raw_max_hook = (
        resolved_info.max_hook_chars
        if resolved_info is not None
        else raw_pack_tbl.get("max_hook_chars", MAX_HOOK_CHARS_CEILING)
    )
    try:
        max_hook_chars = int(raw_max_hook)
    except (TypeError, ValueError):
        max_hook_chars = MAX_HOOK_CHARS_CEILING

    raw_deps = raw_pack_tbl.get("depends_on") or raw_pack_tbl.get("dependencies") or []
    dependencies = [str(d).strip() for d in raw_deps if isinstance(d, str) and str(d).strip()]

    public_functions: dict[str, dict[str, Any]] = {}
    hookimpls: set[str] = set()
    cli_commands: set[str] = set()
    mcp_tools: set[str] = set()
    mcp_resources: set[str] = set()
    fastapi_routes: set[str] = set()
    workbench_views: dict[str, int] = {}
    workbench_assets: list[int] = []
    monitored_services: set[str] = set()
    canalization_markers: set[str] = set()
    counters: dict[str, int] = {"gate0_rules_count": 0, "evolution_policies_count": 0}

    if root_dir is not None and root_dir.is_dir():
        fp = _dir_fingerprint(root_dir)
        cached_disk = _PACK_DISK_SCAN_CACHE.get(fp)
        if cached_disk is not None:
            public_functions = _copy_func_sig_map(cached_disk["public_functions"])
            hookimpls = set(cached_disk["hookimpls"])
            cli_commands = set(cached_disk["cli_commands"])
            mcp_tools = set(cached_disk["mcp_tools"])
            mcp_resources = set(cached_disk["mcp_resources"])
            fastapi_routes = set(cached_disk["fastapi_routes"])
            workbench_views = dict(cached_disk["workbench_views"])
            workbench_assets = list(cached_disk["workbench_assets"])
            monitored_services = set(cached_disk["monitored_services"])
            canalization_markers = set(cached_disk["canalization_markers"])
            counters = dict(cached_disk["counters"])
            if cached_disk["disk_max_hook_chars"] > max_hook_chars:
                max_hook_chars = int(cached_disk["disk_max_hook_chars"])
        else:
            scan_target = (root_dir / "src") if (root_dir / "src").is_dir() else root_dir
            _scan_python_tree(
                scan_target,
                public_functions=public_functions,
                hookimpls=hookimpls,
                cli_commands=cli_commands,
                mcp_tools=mcp_tools,
                mcp_resources=mcp_resources,
                fastapi_routes=fastapi_routes,
                workbench_views=workbench_views,
                workbench_assets=workbench_assets,
                monitored_services=monitored_services,
                canalization_markers=canalization_markers,
                counters=counters,
            )

            # Inspect hook payload sizes on disk to catch silent hook budget overflows.
            disk_max_hook = 0
            hook_candidates: list[Path] = []
            if (root_dir / "hooks.json").is_file():
                hook_candidates.append(root_dir / "hooks.json")
            if (root_dir / "hooks").is_dir():
                hook_candidates.extend(sorted((root_dir / "hooks").glob("*.json")))
            for h_file in hook_candidates:
                with contextlib.suppress(OSError, UnicodeDecodeError):
                    h_len = len(h_file.read_text(encoding="utf-8"))
                    if h_len > disk_max_hook:
                        disk_max_hook = h_len
            if disk_max_hook > max_hook_chars:
                max_hook_chars = disk_max_hook

            for meta_dir in ("genesis", "genome"):
                sub_dir = root_dir / meta_dir
                if sub_dir.is_dir() and any(sub_dir.glob("*.json")):
                    canalization_markers.add("genesis_schema_present")

            if len(_PACK_DISK_SCAN_CACHE) >= 256:
                _PACK_DISK_SCAN_CACHE.clear()
            _PACK_DISK_SCAN_CACHE[fp] = {
                "public_functions": _copy_func_sig_map(public_functions),
                "hookimpls": frozenset(hookimpls),
                "cli_commands": frozenset(cli_commands),
                "mcp_tools": frozenset(mcp_tools),
                "mcp_resources": frozenset(mcp_resources),
                "fastapi_routes": frozenset(fastapi_routes),
                "workbench_views": dict(workbench_views),
                "workbench_assets": tuple(workbench_assets),
                "monitored_services": frozenset(monitored_services),
                "canalization_markers": frozenset(canalization_markers),
                "counters": dict(counters),
                "disk_max_hook_chars": disk_max_hook,
            }

    if instance is not None:
        _inspect_plugin_instance(
            instance,
            hookimpls=hookimpls,
            cli_commands=cli_commands,
            mcp_tools=mcp_tools,
            mcp_resources=mcp_resources,
            workbench_views=workbench_views,
            workbench_assets=workbench_assets,
            monitored_services=monitored_services,
            fastapi_routes=fastapi_routes,
            counters=counters,
        )

    if max_hook_chars <= MAX_HOOK_CHARS_CEILING:
        canalization_markers.add("hook_budget_bounded")
    if protocol.endswith("/v1.1"):
        canalization_markers.add("protocol_compat_v1_1")
    if workbench_assets:
        canalization_markers.add("priority_asset_ordering")

    return GenotypeSnapshot(
        component_id=component_id,
        version=version,
        tier=tier,
        private_quarantined=private_q,
        pack_protocol=protocol,
        core_api_range=core_api_range,
        max_hook_chars=max_hook_chars,
        dependencies=dependencies,
        public_functions=public_functions,
        hookimpls=sorted(hookimpls),
        cli_commands=sorted(cli_commands),
        mcp_tools=sorted(mcp_tools),
        mcp_resources=sorted(mcp_resources),
        fastapi_routes=sorted(fastapi_routes),
        workbench_views=sorted(workbench_views.items(), key=lambda p: (p[1], p[0])),
        workbench_assets=sorted(workbench_assets),
        gate0_rules_count=counters["gate0_rules_count"],
        monitored_services=sorted(monitored_services),
        evolution_policies_count=counters["evolution_policies_count"],
        canalization_markers=sorted(canalization_markers),
    )


def _extract_core_api_routes_stdlib() -> list[str]:
    """Return CORE_API_ROUTES via import or pure-stdlib AST fallback when FastAPI is absent."""
    try:
        from tqr.server.app import CORE_API_ROUTES

        return sorted(str(r) for r in CORE_API_ROUTES)
    except ImportError:
        app_py = Path(__file__).resolve().parents[1] / "server" / "app.py"
        if not app_py.is_file():
            return []
        try:
            cache_key = (str(app_py), app_py.stat().st_mtime_ns)
        except OSError:
            return []
        cached = _CORE_ROUTES_AST_CACHE.get(cache_key)
        if cached is not None:
            return list(cached)
        try:
            tree = ast.parse(app_py.read_text(encoding="utf-8"), filename=str(app_py))
        except (OSError, SyntaxError):
            return []
        routes: list[str] = []
        for node in tree.body:
            target_name = None
            val_node = None
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                target_name = node.target.id
                val_node = node.value
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                val_node = node.value
            if target_name == "CORE_API_ROUTES" and val_node is not None:
                for sub in ast.walk(val_node):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        routes.append(sub.value)
        result = tuple(sorted(set(routes)))
        if len(_CORE_ROUTES_AST_CACHE) >= 8:
            _CORE_ROUTES_AST_CACHE.clear()
        _CORE_ROUTES_AST_CACHE[cache_key] = result
        return list(result)


def extract_core_genotype(
    config: TqrConfig,
    registry: PackRegistry | None = None,
) -> GenotypeSnapshot:
    """Extract the GenotypeSnapshot of the core microkernel."""
    from tqr.cli.main import CORE_COMMANDS
    from tqr.mcp.server import CORE_RESOURCE_URIS, CORE_TOOL_NAMES
    from tqr.server.workbench_ui import collect_workbench_views

    empty_reg = PackRegistry(config=config, verify_lock=False, include_disabled=False)
    core_views = [(v.id, v.order) for v in collect_workbench_views(config, empty_reg)]
    pkg_root = Path(__file__).resolve().parents[1]
    key_modules = (
        pkg_root / "config.py",
        pkg_root / "identity.py",
        pkg_root / "sdk" / "hookspecs.py",
        pkg_root / "sdk" / "bridges.py",
        pkg_root / "sdk" / "pack_manifest.py",
        pkg_root / "sdk" / "registry.py",
        pkg_root / "evolution" / "genetics.py",
    )
    contract_key = tuple((str(p), p.stat().st_mtime_ns) for p in key_modules if p.is_file())
    max_mtime = max((mt for _, mt in contract_key), default=0)
    core_cache_key = (
        str(pkg_root),
        max_mtime,
        len(contract_key),
        config.identity.pack_protocol,
        int(config.max_hook_chars),
        tuple(core_views),
    )
    cached_core_snap = _CORE_GENOTYPE_CACHE.get(core_cache_key)
    if cached_core_snap is not None:
        return _copy_genotype_snapshot(cached_core_snap)

    core_routes = _extract_core_api_routes_stdlib()

    cached_contract = _CORE_CONTRACT_AST_CACHE.get(contract_key)
    if cached_contract is not None:
        cached_funcs, cached_markers = cached_contract
        public_functions = _copy_func_sig_map(cached_funcs)
        canalization_markers = set(cached_markers)
    else:
        public_functions = {}
        canalization_markers = {
            "hook_budget_bounded",
            "fallback_error_isolation",
            "protocol_compat_v1_1",
            "priority_asset_ordering",
        }
        for mod_path in key_modules:
            if not mod_path.is_file():
                continue
            with contextlib.suppress(OSError, UnicodeDecodeError, SyntaxError):
                tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
                rel_mod = "tqr." + mod_path.relative_to(pkg_root).with_suffix("").as_posix().replace("/", ".")
                for node in tree.body:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                        sig = _extract_function_signature(node, is_method=False)
                        public_functions[f"{rel_mod}.{node.name}"] = sig
                        if sig["has_kwarg"]:
                            canalization_markers.add("kwargs_buffering")
                        if sig["optional"]:
                            canalization_markers.add("default_param_buffering")
        if len(_CORE_CONTRACT_AST_CACHE) >= 8:
            _CORE_CONTRACT_AST_CACHE.clear()
        _CORE_CONTRACT_AST_CACHE[contract_key] = (
            _copy_func_sig_map(public_functions),
            set(canalization_markers),
        )

    monitored = [
        "core:config-xdg",
        "core:dual-kernel",
        "core:generations-wal",
        "core:hook-runner",
        "core:mcp-server",
        "core:os-server",
        "core:sqlite-stores",
    ]
    _ = registry
    snap = GenotypeSnapshot(
        component_id="core",
        version=CORE_VERSION,
        tier="core",
        private_quarantined=False,
        pack_protocol=config.identity.pack_protocol,
        core_api_range=f"=={CORE_VERSION}",
        max_hook_chars=config.max_hook_chars,
        dependencies=[],
        public_functions=public_functions,
        hookimpls=sorted(_KNOWN_HOOKSPEC_NAMES),
        cli_commands=sorted(str(c) for c in CORE_COMMANDS),
        mcp_tools=sorted(str(t) for t in CORE_TOOL_NAMES),
        mcp_resources=sorted(str(u) for u in CORE_RESOURCE_URIS),
        fastapi_routes=core_routes,
        workbench_views=core_views,
        workbench_assets=[-10],
        gate0_rules_count=6,
        monitored_services=monitored,
        evolution_policies_count=0,
        canalization_markers=sorted(canalization_markers),
    )
    if len(_CORE_GENOTYPE_CACHE) >= 16:
        _CORE_GENOTYPE_CACHE.clear()
    _CORE_GENOTYPE_CACHE[core_cache_key] = snap
    return _copy_genotype_snapshot(snap)


def fisher_adaptation_probability(
    shock_radius: float,
    pleiotropy_dim: int,
    distance_to_optimum: float = 1.0,
) -> float:
    """Compute Fisher (1930) Geometric Model adaptation probability: 0.5 * erfc(r * sqrt(n) / (2d))."""
    r = max(0.0, float(shock_radius))
    n = max(1, int(pleiotropy_dim))
    d = max(1e-6, float(distance_to_optimum))
    x = (r * math.sqrt(n)) / (2.0 * d)
    return float(0.5 * math.erfc(x))


def _count_expressed_surfaces(snap: GenotypeSnapshot) -> int:
    surfaces = (
        bool(snap.public_functions),
        bool(snap.hookimpls),
        bool(snap.cli_commands),
        bool(snap.mcp_tools),
        bool(snap.mcp_resources),
        bool(snap.fastapi_routes),
        bool(snap.workbench_views),
        bool(snap.workbench_assets),
        snap.gate0_rules_count > 0,
        bool(snap.monitored_services),
        snap.evolution_policies_count > 0,
    )
    return sum(1 for active in surfaces if active)


def _compute_canalization_score(snap: GenotypeSnapshot, *, protocol_downgrade: bool = False) -> float:
    total_req = 0
    total_opt = 0
    total_kw = 0
    for sig in snap.public_functions.values():
        total_req += len(sig.get("required", []))
        total_opt += len(sig.get("optional", []))
        if sig.get("has_kwarg"):
            total_kw += 1
    if not snap.public_functions:
        sig_ratio = 1.0
    else:
        denom = max(1, total_req + total_opt + total_kw)
        sig_ratio = (total_opt + total_kw) / denom

    if protocol_downgrade:
        proto_score = 0.0
    elif snap.pack_protocol in {"harness-pack/v1", "harness-pack/v1.1"}:
        proto_score = 1.0 if "fallback_error_isolation" in snap.canalization_markers else 0.8
    else:
        proto_score = 0.4

    if snap.max_hook_chars <= MAX_HOOK_CHARS_CEILING:
        hook_score = 1.0
    else:
        overflow = snap.max_hook_chars - MAX_HOOK_CHARS_CEILING
        hook_score = max(0.0, 1.0 - (overflow / float(MAX_HOOK_CHARS_CEILING)))

    score = (0.45 * sig_ratio) + (0.25 * proto_score) + (0.30 * hook_score)
    return round(max(0.0, min(1.0, score)), 4)


def _diff_single_func_signature(
    qual: str,
    anc_sig: dict[str, Any],
    cand_sig: dict[str, Any],
    *,
    touched_surfaces: set[str],
    breaking_alleles: list[dict[str, Any]],
    additive_alleles: list[dict[str, Any]],
    recipes: list[str],
) -> None:
    anc_req = set(anc_sig.get("required", []))
    cand_req = set(cand_sig.get("required", []))
    anc_opt = set(anc_sig.get("optional", []))
    cand_opt = set(cand_sig.get("optional", []))

    for added_req in sorted(cand_req - anc_req):
        touched_surfaces.add("public_functions")
        breaking_alleles.append(
            {
                "surface": "public_functions",
                "symbol": f"{qual}({added_req})",
                "kind": "ADDED_REQUIRED_ARG",
                "detail": f"Required parameter '{added_req}' added to {qual}.",
            }
        )
        recipes.append(
            f"PHASE_1_EXPAND_ADDITIVE: Give parameter '{added_req}' on '{qual}' a safe default value "
            f"and accept **kwargs; PHASE_2_MIGRATE_SYMBIONTS: update callers to pass '{added_req}'; "
            f"PHASE_3_CONTRACT_LEGACY: require '{added_req}' in a later major wave."
        )

    for removed_req in sorted(anc_req - cand_req - cand_opt):
        touched_surfaces.add("public_functions")
        breaking_alleles.append(
            {
                "surface": "public_functions",
                "symbol": f"{qual}({removed_req})",
                "kind": "REMOVED_REQUIRED_ARG",
                "detail": f"Required parameter '{removed_req}' removed from {qual}.",
            }
        )
        recipes.append(
            f"PHASE_1_EXPAND_ADDITIVE: Keep '{removed_req}' as an optional deprecated parameter on '{qual}'; "
            f"PHASE_2_MIGRATE_SYMBIONTS: update callers; PHASE_3_CONTRACT_LEGACY: retire '{removed_req}'."
        )

    for removed_opt in sorted(anc_opt - cand_opt - cand_req):
        touched_surfaces.add("public_functions")
        breaking_alleles.append(
            {
                "surface": "public_functions",
                "symbol": f"{qual}({removed_opt})",
                "kind": "REMOVED_OPTIONAL_ARG",
                "detail": f"Optional parameter '{removed_opt}' removed from {qual}.",
            }
        )
        recipes.append(
            f"PHASE_1_EXPAND_ADDITIVE: Preserve optional parameter '{removed_opt}' (or accept **kwargs) "
            f"on '{qual}' during transition; PHASE_2_MIGRATE_SYMBIONTS: migrate callers; "
            f"PHASE_3_CONTRACT_LEGACY: drop '{removed_opt}' after deprecation window."
        )

    if anc_sig.get("has_vararg") and not cand_sig.get("has_vararg"):
        touched_surfaces.add("public_functions")
        breaking_alleles.append(
            {
                "surface": "public_functions",
                "symbol": f"{qual}(*args)",
                "kind": "REMOVED_VARARG",
                "detail": f"*args removed from {qual}.",
            }
        )
    if anc_sig.get("has_kwarg") and not cand_sig.get("has_kwarg"):
        touched_surfaces.add("public_functions")
        breaking_alleles.append(
            {
                "surface": "public_functions",
                "symbol": f"{qual}(**kwargs)",
                "kind": "REMOVED_KWARG",
                "detail": f"**kwargs removed from {qual}.",
            }
        )
        recipes.append(
            f"PHASE_1_EXPAND_ADDITIVE: Retain **kwargs canalization buffer on '{qual}'."
        )

    for added_opt in sorted(cand_opt - anc_opt):
        touched_surfaces.add("public_functions")
        additive_alleles.append(
            {"surface": "public_functions", "symbol": f"{qual}({added_opt}=...)", "kind": "ADDED_OPTIONAL_ARG"}
        )
    if not anc_sig.get("has_vararg") and cand_sig.get("has_vararg"):
        touched_surfaces.add("public_functions")
        additive_alleles.append(
            {"surface": "public_functions", "symbol": f"{qual}(*args)", "kind": "ADDED_VARARG"}
        )
    if not anc_sig.get("has_kwarg") and cand_sig.get("has_kwarg"):
        touched_surfaces.add("public_functions")
        additive_alleles.append(
            {"surface": "public_functions", "symbol": f"{qual}(**kwargs)", "kind": "ADDED_KWARG"}
        )


def _diff_ancestral_genotypes(
    ancestral: GenotypeSnapshot,
    candidate: GenotypeSnapshot,
    *,
    touched_surfaces: set[str],
    breaking_alleles: list[dict[str, Any]],
    additive_alleles: list[dict[str, Any]],
    recipes: list[str],
) -> bool:
    anc_funcs = ancestral.public_functions
    cand_funcs = candidate.public_functions
    for qual, anc_sig in sorted(anc_funcs.items()):
        if qual not in cand_funcs:
            touched_surfaces.add("public_functions")
            breaking_alleles.append(
                {
                    "surface": "public_functions",
                    "symbol": qual,
                    "kind": "REMOVED_FUNCTION",
                    "detail": f"Public function {qual} removed.",
                }
            )
            recipes.append(
                f"PHASE_1_EXPAND_ADDITIVE: Retain '{qual}' as a deprecated forwarding wrapper; "
                f"PHASE_2_MIGRATE_SYMBIONTS: migrate downstream callers; "
                f"PHASE_3_CONTRACT_LEGACY: remove '{qual}' in next major wave."
            )
            continue
        _diff_single_func_signature(
            qual,
            anc_sig,
            cand_funcs[qual],
            touched_surfaces=touched_surfaces,
            breaking_alleles=breaking_alleles,
            additive_alleles=additive_alleles,
            recipes=recipes,
        )

    for qual in sorted(set(cand_funcs) - set(anc_funcs)):
        touched_surfaces.add("public_functions")
        additive_alleles.append(
            {"surface": "public_functions", "symbol": qual, "kind": "ADDED_FUNCTION"}
        )

    surface_pairs: tuple[tuple[str, Sequence[str], Sequence[str]], ...] = (
        ("hookimpls", ancestral.hookimpls, candidate.hookimpls),
        ("cli_commands", ancestral.cli_commands, candidate.cli_commands),
        ("mcp_tools", ancestral.mcp_tools, candidate.mcp_tools),
        ("mcp_resources", ancestral.mcp_resources, candidate.mcp_resources),
        ("fastapi_routes", ancestral.fastapi_routes, candidate.fastapi_routes),
    )
    for surf_name, anc_vals, cand_vals in surface_pairs:
        anc_set, cand_set = set(anc_vals), set(cand_vals)
        for removed in sorted(anc_set - cand_set):
            touched_surfaces.add(surf_name)
            breaking_alleles.append(
                {
                    "surface": surf_name,
                    "symbol": removed,
                    "kind": f"REMOVED_{surf_name.upper()}",
                    "detail": f"Removed {surf_name} entry '{removed}'.",
                }
            )
            recipes.append(
                f"PHASE_1_EXPAND_ADDITIVE: Preserve legacy {surf_name} '{removed}' as a forwarding alias; "
                f"PHASE_2_MIGRATE_SYMBIONTS: migrate consumers; PHASE_3_CONTRACT_LEGACY: retire '{removed}'."
            )
        for added in sorted(cand_set - anc_set):
            touched_surfaces.add(surf_name)
            additive_alleles.append(
                {"surface": surf_name, "symbol": added, "kind": f"ADDED_{surf_name.upper()}"}
            )

    anc_views = dict(ancestral.workbench_views)
    cand_views = dict(candidate.workbench_views)
    for removed_vid in sorted(set(anc_views) - set(cand_views)):
        touched_surfaces.add("workbench_views")
        breaking_alleles.append(
            {
                "surface": "workbench_views",
                "symbol": removed_vid,
                "kind": "REMOVED_WORKBENCH_VIEW",
                "detail": f"Removed workbench view '{removed_vid}'.",
            }
        )
        recipes.append(
            f"PHASE_1_EXPAND_ADDITIVE: Keep workbench view route '{removed_vid}' redirecting to its successor."
        )
    for added_vid in sorted(set(cand_views) - set(anc_views)):
        touched_surfaces.add("workbench_views")
        additive_alleles.append(
            {"surface": "workbench_views", "symbol": added_vid, "kind": "ADDED_WORKBENCH_VIEW"}
        )

    anc_proto = _parse_protocol_version(ancestral.pack_protocol)
    cand_proto = _parse_protocol_version(candidate.pack_protocol)
    if anc_proto is not None and cand_proto is not None:
        if cand_proto[0] != anc_proto[0] or cand_proto[1] < anc_proto[1]:
            touched_surfaces.add("pack_protocol")
            breaking_alleles.append(
                {
                    "surface": "pack_protocol",
                    "symbol": candidate.pack_protocol,
                    "kind": "PROTOCOL_DOWNGRADE",
                    "detail": (
                        f"Protocol downgraded or altered from {ancestral.pack_protocol!r} "
                        f"to {candidate.pack_protocol!r}."
                    ),
                }
            )
            recipes.append(
                "PHASE_1_EXPAND_ADDITIVE: Maintain dual compatibility with 'harness-pack/v1' and "
                "'harness-pack/v1.1' instead of downgrading pack_protocol."
            )
            return True
        if cand_proto[1] > anc_proto[1]:
            touched_surfaces.add("pack_protocol")
            additive_alleles.append(
                {"surface": "pack_protocol", "symbol": candidate.pack_protocol, "kind": "PROTOCOL_UPGRADE"}
            )
    elif ancestral.pack_protocol != candidate.pack_protocol:
        touched_surfaces.add("pack_protocol")
        breaking_alleles.append(
            {
                "surface": "pack_protocol",
                "symbol": candidate.pack_protocol,
                "kind": "PROTOCOL_DOWNGRADE",
                "detail": (
                    f"Protocol changed incompatibly from {ancestral.pack_protocol!r} "
                    f"to {candidate.pack_protocol!r}."
                ),
            }
        )
        recipes.append(
            "PHASE_1_EXPAND_ADDITIVE: Preserve accepted wire protocol compatibility during migration."
        )
        return True
    return False


def classify_mutation(
    ancestral: GenotypeSnapshot | None,
    candidate: GenotypeSnapshot,
    *,
    max_shock_index: float = 0.25,
    dependents_count: int = 0,
) -> dict[str, Any]:
    """Classify evolutionary mutation between ancestral and candidate genotypes.

    Produces mutation_class in {NEUTRAL, ADAPTIVE_ADDITIVE, PLEIOTROPIC_SHIFT,
    DELETERIOUS_SALTATION}, shock_index, pleiotropy_index, canalization_score,
    fisher_survival_prob, and expand-and-contract canalization_recipes.
    """
    breaking_alleles: list[dict[str, Any]] = []
    additive_alleles: list[dict[str, Any]] = []
    recipes: list[str] = []
    touched_surfaces: set[str] = set()
    protocol_downgrade = False
    hook_overflow = candidate.max_hook_chars > MAX_HOOK_CHARS_CEILING

    if hook_overflow:
        touched_surfaces.add("hook_budget")
        breaking_alleles.append(
            {
                "surface": "hook_budget",
                "symbol": "max_hook_chars",
                "kind": "HOOK_BUDGET_OVERFLOW",
                "detail": f"max_hook_chars={candidate.max_hook_chars} exceeds {MAX_HOOK_CHARS_CEILING}",
            }
        )
        recipes.append(
            "PHASE_1_EXPAND_ADDITIVE: Compress or split hook payloads so max_hook_chars <= 8000 characters."
        )

    if ancestral is None:
        initial_surfaces: tuple[tuple[str, Sequence[str], str], ...] = (
            ("public_functions", sorted(candidate.public_functions), "ADDED_FUNCTION"),
            ("hookimpls", candidate.hookimpls, "ADDED_HOOKIMPL"),
            ("cli_commands", candidate.cli_commands, "ADDED_CLI"),
            ("mcp_tools", candidate.mcp_tools, "ADDED_MCP_TOOL"),
            ("mcp_resources", candidate.mcp_resources, "ADDED_MCP_RESOURCE"),
            ("fastapi_routes", candidate.fastapi_routes, "ADDED_ROUTE"),
            ("workbench_views", [vid for vid, _ in candidate.workbench_views], "ADDED_VIEW"),
        )
        for surf_name, vals, kind_lbl in initial_surfaces:
            for sym in vals:
                additive_alleles.append({"surface": surf_name, "symbol": sym, "kind": kind_lbl})
        if additive_alleles:
            touched_surfaces.update(item["surface"] for item in additive_alleles)
    else:
        protocol_downgrade = _diff_ancestral_genotypes(
            ancestral,
            candidate,
            touched_surfaces=touched_surfaces,
            breaking_alleles=breaking_alleles,
            additive_alleles=additive_alleles,
            recipes=recipes,
        )

    expressed_surfaces = _count_expressed_surfaces(candidate)
    pleiotropy_index = expressed_surfaces + max(0, int(dependents_count))
    canalization_score = _compute_canalization_score(candidate, protocol_downgrade=protocol_downgrade)

    if ancestral is None:
        if hook_overflow:
            shock_index = min(
                1.0,
                round(0.55 + (candidate.max_hook_chars - MAX_HOOK_CHARS_CEILING) / 8000.0, 4),
            )
        elif not additive_alleles:
            shock_index = 0.0
        else:
            shock_index = round(min(0.12, 0.015 * len(additive_alleles)), 4)
    else:
        ancestral_total = max(
            1,
            len(ancestral.public_functions)
            + len(ancestral.hookimpls)
            + len(ancestral.cli_commands)
            + len(ancestral.mcp_tools)
            + len(ancestral.mcp_resources)
            + len(ancestral.fastapi_routes)
            + len(ancestral.workbench_views),
        )
        if not breaking_alleles and not additive_alleles and not protocol_downgrade and not hook_overflow:
            shock_index = 0.0
        else:
            breaking_ratio = len(breaking_alleles) / float(ancestral_total)
            additive_ratio = len(additive_alleles) / float(ancestral_total)
            b_term = min(1.0, (breaking_ratio * 0.85) + (0.28 if breaking_alleles else 0.0))
            if protocol_downgrade:
                b_term = max(b_term, 0.45)
            if hook_overflow:
                b_term = max(b_term, 0.55)
            dep_factor = 1.0 + 0.05 * min(10, max(0, int(dependents_count)))
            surface_jump = 0.045 * max(0, len(touched_surfaces) - 1)
            a_term = min(0.35, ((additive_ratio * 0.12) + surface_jump) * dep_factor)
            if not breaking_alleles and not protocol_downgrade and not hook_overflow:
                a_term = a_term * (1.0 - 0.15 * canalization_score)
            shock_index = round(min(1.0, max(0.0, b_term + a_term)), 4)

    fisher_survival_prob = round(
        fisher_adaptation_probability(shock_index, max(1, pleiotropy_index)), 6
    )

    if (
        len(breaking_alleles) > 0
        or protocol_downgrade
        or hook_overflow
        or shock_index > float(max_shock_index)
    ):
        mutation_class = "DELETERIOUS_SALTATION"
        if not recipes:
            recipes.append(
                "PHASE_1_EXPAND_ADDITIVE: Decompose this high-velocity change into smaller additive waves "
                "below max_shock_index so downstream symbionts can co-evolve gradually."
            )
    elif len(additive_alleles) == 0 and shock_index == 0.0:
        mutation_class = "NEUTRAL"
    elif (
        (0.15 < shock_index <= float(max_shock_index))
        or (ancestral is not None and len(touched_surfaces) >= 3 and pleiotropy_index >= 5)
    ):
        mutation_class = "PLEIOTROPIC_SHIFT"
        recipes.append(
            "PHASE_1_EXPAND_ADDITIVE: Multi-surface pleiotropic shift detected; consider staging across "
            "independent waves to maximize Fisher survival probability."
        )
    else:
        mutation_class = "ADAPTIVE_ADDITIVE"

    dedup_recipes = list(dict.fromkeys(recipes))
    return {
        "component_id": candidate.component_id,
        "ancestral_version": ancestral.version if ancestral is not None else None,
        "candidate_version": candidate.version,
        "ancestral_sha256": ancestral.genotype_sha256 if ancestral is not None else None,
        "candidate_sha256": candidate.genotype_sha256,
        "mutation_class": mutation_class,
        "shock_index": shock_index,
        "max_shock_index": float(max_shock_index),
        "pleiotropy_index": pleiotropy_index,
        "expressed_surfaces": expressed_surfaces,
        "dependents_count": max(0, int(dependents_count)),
        "touched_surfaces": sorted(touched_surfaces),
        "canalization_score": canalization_score,
        "fisher_survival_prob": fisher_survival_prob,
        "protocol_downgrade": protocol_downgrade,
        "hook_budget_overflow": hook_overflow,
        "breaking_count": len(breaking_alleles),
        "additive_count": len(additive_alleles),
        "breaking_alleles": breaking_alleles,
        "additive_alleles": additive_alleles,
        "canalization_recipes": dedup_recipes,
    }


def _check_symbiont_policing(
    snap: GenotypeSnapshot,
    *,
    reserved_cli_set: set[str],
    reserved_mcp_set: set[str],
    reserved_uri_set: set[str],
    accepted_proto_set: set[str],
    core_version: str,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for cmd in snap.cli_commands:
        if cmd in reserved_cli_set:
            violations.append(
                {
                    "kind": "RESERVED_CLI_HIJACK",
                    "component": snap.component_id,
                    "partner": "core",
                    "symbol": cmd,
                    "severity": "synthetic_lethal",
                    "detail": f"Symbiont {snap.component_id!r} attempts to hijack reserved core CLI command {cmd!r}.",
                    "recipe": f"Namespace CLI command under '{snap.component_id}-{cmd}' instead of hijacking core '{cmd}'.",
                }
            )
    for tool in snap.mcp_tools:
        if tool in reserved_mcp_set:
            violations.append(
                {
                    "kind": "RESERVED_MCP_TOOL_HIJACK",
                    "component": snap.component_id,
                    "partner": "core",
                    "symbol": tool,
                    "severity": "synthetic_lethal",
                    "detail": f"Symbiont {snap.component_id!r} attempts to hijack reserved core MCP tool {tool!r}.",
                    "recipe": f"Prefix MCP tool with pack namespace (e.g. '{snap.component_id.replace('-', '_')}_{tool}').",
                }
            )
        if len(tool) > MAX_MCP_TOOL_NAME_CHARS:
            violations.append(
                {
                    "kind": "TOOL_NAME_OVERFLOW",
                    "component": snap.component_id,
                    "partner": "core",
                    "symbol": tool,
                    "severity": "error",
                    "detail": f"MCP tool {tool!r} ({len(tool)} chars) exceeds {MAX_MCP_TOOL_NAME_CHARS}-char ceiling.",
                    "recipe": f"Shorten MCP tool name '{tool}' to <= {MAX_MCP_TOOL_NAME_CHARS} characters.",
                }
            )
    for uri in snap.mcp_resources:
        if uri in reserved_uri_set:
            violations.append(
                {
                    "kind": "RESERVED_URI_HIJACK",
                    "component": snap.component_id,
                    "partner": "core",
                    "symbol": uri,
                    "severity": "synthetic_lethal",
                    "detail": f"Symbiont {snap.component_id!r} attempts to hijack reserved core URI {uri!r}.",
                    "recipe": f"Expose pack resources under a pack-scoped URI such as 'tqr://packs/{snap.component_id}/...'.",
                }
            )
    if snap.max_hook_chars > MAX_HOOK_CHARS_CEILING:
        violations.append(
            {
                "kind": "HOOK_BUDGET_OVERFLOW",
                "component": snap.component_id,
                "partner": "core",
                "symbol": str(snap.max_hook_chars),
                "severity": "synthetic_lethal",
                "detail": (
                    f"Symbiont {snap.component_id!r} hook budget {snap.max_hook_chars} "
                    f"exceeds {MAX_HOOK_CHARS_CEILING} chars."
                ),
                "recipe": "Reduce hook output and manifest payloads to <= 8000 characters.",
            }
        )
    if accepted_proto_set and snap.pack_protocol not in accepted_proto_set:
        violations.append(
            {
                "kind": "PROTOCOL_INCOMPATIBLE",
                "component": snap.component_id,
                "partner": "core",
                "symbol": snap.pack_protocol,
                "severity": "synthetic_lethal",
                "detail": (
                    f"Symbiont {snap.component_id!r} declares unsupported protocol "
                    f"{snap.pack_protocol!r}; accepted={sorted(accepted_proto_set)}."
                ),
                "recipe": "Target an accepted wire protocol ('harness-pack/v1' or 'harness-pack/v1.1').",
            }
        )
    if snap.core_api_range and not _satisfies_semver_range(core_version, snap.core_api_range):
        violations.append(
            {
                "kind": "CORE_API_RANGE_INCOMPATIBLE",
                "component": snap.component_id,
                "partner": "core",
                "symbol": snap.core_api_range,
                "severity": "synthetic_lethal",
                "detail": (
                    f"Core version {core_version!r} does not satisfy {snap.component_id!r} "
                    f"core_api_range {snap.core_api_range!r}."
                ),
                "recipe": f"Update core_api_range to include core version {core_version}.",
            }
        )
    return violations


def _check_pairwise_symbiont_conflicts(
    a: GenotypeSnapshot,
    b: GenotypeSnapshot,
    *,
    has_reserved_cli: bool,
    has_reserved_mcp: bool,
    has_reserved_uri: bool,
) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    a_is_core = a.component_id == "core" or a.tier == "core"
    b_is_core = b.component_id == "core" or b.tier == "core"

    collision_specs: tuple[tuple[bool, Sequence[str], Sequence[str], str, str, str], ...] = (
        (
            not ((a_is_core or b_is_core) and has_reserved_cli),
            a.cli_commands,
            b.cli_commands,
            "CLI_COLLISION",
            "CLI command collision",
            "Namespace colliding CLI command '{sym}' with component prefix.",
        ),
        (
            not ((a_is_core or b_is_core) and has_reserved_mcp),
            a.mcp_tools,
            b.mcp_tools,
            "MCP_TOOL_COLLISION",
            "MCP tool collision",
            "Rename colliding MCP tool '{sym}' to include pack slug prefix.",
        ),
        (
            not ((a_is_core or b_is_core) and has_reserved_uri),
            a.mcp_resources,
            b.mcp_resources,
            "MCP_URI_COLLISION",
            "MCP resource URI collision",
            "Scope resource URI '{sym}' under component-owned URI prefix.",
        ),
    )
    for should_check, a_vals, b_vals, kind, label, recipe_tpl in collision_specs:
        if not should_check:
            continue
        for sym in sorted(set(a_vals) & set(b_vals)):
            conflicts.append(
                {
                    "kind": kind,
                    "component_a": a.component_id,
                    "component_b": b.component_id,
                    "symbol": sym,
                    "severity": "synthetic_lethal",
                    "detail": f"{label} on {sym!r} between {a.component_id!r} and {b.component_id!r}.",
                    "recipe": recipe_tpl.format(sym=sym),
                }
            )

    a_views = dict(a.workbench_views)
    b_views = dict(b.workbench_views)
    for shared_vid in sorted(set(a_views) & set(b_views)):
        if a_views[shared_vid] == b_views[shared_vid]:
            conflicts.append(
                {
                    "kind": "VIEW_PRIORITY_TIE_COLLISION",
                    "component_a": a.component_id,
                    "component_b": b.component_id,
                    "symbol": f"{shared_vid}@order={a_views[shared_vid]}",
                    "severity": "warning",
                    "detail": (
                        f"Workbench view {shared_vid!r} priority tie (order={a_views[shared_vid]}) "
                        f"between {a.component_id!r} and {b.component_id!r}."
                    ),
                    "recipe": (
                        f"Assign distinct ritualized order priorities for view '{shared_vid}' "
                        "(Maynard Smith priority signaling)."
                    ),
                }
            )
    return conflicts


def analyze_epistasis(
    snapshots: Sequence[GenotypeSnapshot],
    *,
    reserved_cli: Iterable[str] = (),
    reserved_mcp_tools: Iterable[str] = (),
    reserved_uris: Iterable[str] = (),
    core_version: str = CORE_VERSION,
    accepted_protocols: Iterable[str] = (),
) -> dict[str, Any]:
    """Check worker-policing invariants and pairwise epistasis across ecosystem symbionts."""
    reserved_cli_set = {str(c).strip() for c in reserved_cli if str(c).strip()}
    reserved_mcp_set = {str(t).strip() for t in reserved_mcp_tools if str(t).strip()}
    reserved_uri_set = {str(u).strip() for u in reserved_uris if str(u).strip()}
    accepted_proto_set = {str(p).strip() for p in accepted_protocols if str(p).strip()}

    policing_violations: list[dict[str, Any]] = []
    epistatic_conflicts: list[dict[str, Any]] = []
    present_ids = {snap.component_id for snap in snapshots}

    for snap in snapshots:
        if not (snap.component_id == "core" or snap.tier == "core"):
            policing_violations.extend(
                _check_symbiont_policing(
                    snap,
                    reserved_cli_set=reserved_cli_set,
                    reserved_mcp_set=reserved_mcp_set,
                    reserved_uri_set=reserved_uri_set,
                    accepted_proto_set=accepted_proto_set,
                    core_version=core_version,
                )
            )
        for dep in snap.dependencies:
            if dep != snap.component_id and dep not in present_ids:
                epistatic_conflicts.append(
                    {
                        "kind": "DEPENDENCY_MISSING",
                        "component_a": snap.component_id,
                        "component_b": dep,
                        "symbol": dep,
                        "severity": "synthetic_lethal",
                        "detail": f"Symbiont {snap.component_id!r} depends on missing symbiont {dep!r}.",
                        "recipe": f"Install and activate dependency '{dep}' before activating '{snap.component_id}'.",
                    }
                )

    pairs_checked = 0
    total = len(snapshots)
    for i in range(total):
        for j in range(i + 1, total):
            pairs_checked += 1
            epistatic_conflicts.extend(
                _check_pairwise_symbiont_conflicts(
                    snapshots[i],
                    snapshots[j],
                    has_reserved_cli=bool(reserved_cli_set),
                    has_reserved_mcp=bool(reserved_mcp_set),
                    has_reserved_uri=bool(reserved_uri_set),
                )
            )

    synthetic_lethal_count = sum(
        1 for item in (*policing_violations, *epistatic_conflicts) if item.get("severity") == "synthetic_lethal"
    )
    passed = synthetic_lethal_count == 0 and not epistatic_conflicts and not policing_violations

    return {
        "passed": passed,
        "synthetic_lethal_count": synthetic_lethal_count,
        "conflict_count": len(epistatic_conflicts),
        "policing_violation_count": len(policing_violations),
        "epistatic_conflicts": epistatic_conflicts,
        "policing_violations": policing_violations,
        "symbiont_count": len(snapshots),
        "matrix_pairs_checked": pairs_checked,
    }
