"""Composable JSON-RPC 2.0 MCP server over stdio and HTTP (`POST /mcp`)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import hmac
import importlib.util
import inspect
import json
import os
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, is_dataclass
from pathlib import Path
from typing import Any, TextIO

from tqr import __version__
from tqr.bridges.compute import route_compute
from tqr.config import TqrConfig, load_config, validate_config_dir
from tqr.kernel import get_kernel_backend_name
from tqr.kernel.fast_search import bounded_fast_search, bounded_rga_search
from tqr.palace.graph import PalaceGraph
from tqr.protocols import qloom as qloom_mod
from tqr.protocols import quipu as quipu_mod
from tqr.protocols.gate0 import scan_text
from tqr.sdk.bridges import PackGateway
from tqr.sdk.registry import PackRegistry
from tqr.vaults.service import VaultMountService

MCP_PROTOCOL_VERSION: str = "2025-03-26"

CORE_TOOL_NAMES: tuple[str, ...] = (
    "harness_status",
    "harness_doctor",
    "config_inspect",
    "packs_list",
    "plugin_manage",
    "batteries_list",
    "gate0_check",
    "quipu_verify",
    "qloom_verify",
    "compute_route",
    "skill_list",
    "skill_search",
    "skill_show",
    "gateway_codecs",
    "vault_search",
    "palace_search",
    "rg_search",
    "rga_search",
    "obs_monitor",
    "evo_governor",
)

VALID_MCP_PROFILES: tuple[str, ...] = ("full", "triad", "minimal")

TRIAD_PROFILE_CORE_TOOLS: tuple[str, ...] = (
    "harness_status",
    "harness_doctor",
    "gate0_check",
    "quipu_verify",
    "qloom_verify",
    "skill_list",
    "skill_search",
    "skill_show",
    "vault_search",
    "palace_search",
    "rg_search",
    "rga_search",
    "obs_monitor",
    "evo_governor",
)

MINIMAL_PROFILE_CORE_TOOLS: tuple[str, ...] = (
    "harness_status",
    "harness_doctor",
    "config_inspect",
    "gate0_check",
)

SHORTLIST_TOOL_NAMES: tuple[str, ...] = (
    "harness_status",
    "harness_doctor",
    "gate0_check",
    "quipu_verify",
    "qloom_verify",
    "skill_list",
    "skill_search",
    "skill_show",
    "vault_search",
    "palace_search",
)

_TRIAD_PACK_KEYWORDS: tuple[str, ...] = (
    "triad",
    "quipu",
    "qloom",
    "codec",
    "toon",
    "gate0",
)

CORE_RESOURCE_URIS: tuple[str, ...] = (
    "tqr://identity",
    "tqr://config",
    "tqr://packs",
    "tqr://batteries",
    "tqr://generations",
    "tqr://palace/wings",
    "tqr://palace/tunnels",
    "tqr://vaults",
    "tqr://agents",
    "tqr://skill-chains",
    "tqr://hooks",
    "tqr://factory/lines",
    "tqr://maintenance/status",
)

_SHORTLIST_DESC_MAX_CHARS: int = 120
_SESSION_SCOPE_MAX_BYTES: int = 262_144


def _resolve_session_scope_env_path(config: TqrConfig) -> Path | None:
    """Resolve optional session scope JSON path from env vars."""
    env_candidates = (f"{config.identity.env_prefix}_SESSION_SCOPE", "TQR_SESSION_SCOPE")
    for env_key in dict.fromkeys(env_candidates):
        raw_val = os.environ.get(env_key, "").strip()
        if raw_val:
            return Path(raw_val).expanduser()
    return None


def _load_mcp_session_scope(config: TqrConfig) -> dict[str, Any] | None:
    """Fail-open loader for compact per-session MCP tool/resource scoping JSON."""
    scope_path = _resolve_session_scope_env_path(config)
    if scope_path is None or scope_path.suffix.lower() != ".json":
        return None
    try:
        if not scope_path.is_file() or scope_path.stat().st_size > _SESSION_SCOPE_MAX_BYTES:
            return None
        parsed = json.loads(scope_path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _normalize_mcp_json_schema(node: Any) -> Any:
    """Recursively ensure every JSON Schema array node declares a non-empty items mapping."""
    if isinstance(node, dict):
        out: dict[str, Any] = {str(k): _normalize_mcp_json_schema(v) for k, v in node.items()}
        raw_type = out.get("type")
        is_array = raw_type == "array" or (isinstance(raw_type, list) and "array" in raw_type)
        if is_array and (
            "items" not in out or not isinstance(out["items"], dict) or not out["items"]
        ):
            out["items"] = {"type": "string"}
        return out
    if isinstance(node, list):
        return [_normalize_mcp_json_schema(item) for item in node]
    return node


@dataclass(slots=True)
class McpTool:
    """Normalized MCP tool specification backed by a sync or async handler."""

    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], Any]
    source: str = "core"

    def __post_init__(self) -> None:
        self.input_schema = _normalize_mcp_json_schema(self.input_schema)

    def to_descriptor(self, *, compact: bool = False) -> dict[str, Any]:
        """Return MCP `tools/list` descriptor."""
        desc = self.description
        if compact and len(desc) > _SHORTLIST_DESC_MAX_CHARS:
            desc = desc[: _SHORTLIST_DESC_MAX_CHARS - 3].rstrip() + "..."
        return {
            "name": self.name,
            "description": desc,
            "inputSchema": self.input_schema,
        }


@dataclass(slots=True)
class McpResource:
    """Normalized read-only or dynamic MCP resource backed by a reader callable."""

    uri: str
    name: str
    description: str
    mime_type: str = "application/json"
    reader: Callable[[], Any] | None = None
    source: str = "core"

    def to_descriptor(self) -> dict[str, Any]:
        """Return MCP `resources/list` descriptor."""
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


def _get_public_batteries(config: TqrConfig | None = None) -> tuple[str, ...]:
    """Load starter battery catalog dynamically via discover_battery_catalog()."""
    from tqr.installer.presets import discover_battery_catalog

    return discover_battery_catalog(config=config)[0]


def _serialize_value(value: Any) -> Any:
    """Convert dataclasses, Paths, sets, and nested values to JSON-safe structures."""
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return _serialize_value(asdict(value))
    if isinstance(value, dict):
        return {str(k): _serialize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_serialize_value(item) for item in value]
    return value


def _current_generation(state_dir: Path) -> str | None:
    """Read current generation symlink name if present."""
    current_link = state_dir / "current"
    if not current_link.exists() and not current_link.is_symlink():
        return None
    try:
        target = current_link.resolve()
        return target.name
    except OSError:
        return None


def _list_generations_snapshot(state_dir: Path) -> dict[str, Any]:
    """Inspect committed generations and active pointer under state_dir without mutation."""
    gens_dir = state_dir / "generations"
    current_name = _current_generation(state_dir)
    items: list[dict[str, Any]] = []
    if gens_dir.is_dir():
        for entry in sorted(gens_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or entry.name.startswith("tmp-"):
                continue
            manifest_path = entry / "manifest.json"
            manifest_summary: dict[str, Any] = {}
            if manifest_path.is_file():
                try:
                    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        manifest_summary = {
                            "created_at": raw.get("created_at"),
                            "merkle_root": raw.get("merkle_root"),
                            "profile": raw.get("profile"),
                        }
                except (OSError, json.JSONDecodeError):
                    manifest_summary = {"unreadable": True}
            items.append(
                {
                    "id": entry.name,
                    "active": entry.name == current_name,
                    "path": str(entry),
                    "manifest": manifest_summary,
                }
            )
    return {
        "current": current_name,
        "generations": items,
        "total": len(items),
        "state_dir": str(state_dir),
    }


def _kernel_backend_name() -> str:
    """Return active dual-kernel backend name (`rust` or `python`)."""
    return get_kernel_backend_name()


_ORIGINAL_PATH_READ_BYTES = Path.read_bytes


def verify_skills_lock(
    data_dir: Path,
    *,
    lock_path: Path | None = None,
    allowed_roots: Sequence[Path] | None = None,
) -> dict[str, Any]:
    """Verify SHA-256 digests of every projected `SKILL.md` recorded in `skills-lock.json`.

    Detects malformed lockfiles, out-of-boundary target escapes, missing projected
    skill files, and byte-level tampering using constant-time digest comparison
    (`hmac.compare_digest`). When `skills-lock.json` has not yet been projected into
    `data_dir`, reports `present=False` and `ok=True` so clean-room workspaces remain
    healthy until `tqr adapt` runs.
    """
    root = Path(data_dir)
    resolved_lock_path = Path(lock_path) if lock_path is not None else (root / "skills-lock.json")
    if not resolved_lock_path.is_file():
        return {
            "present": False,
            "ok": True,
            "status": "not_projected",
            "lock_path": str(resolved_lock_path),
            "skills_count": 0,
            "verified_count": 0,
            "missing": [],
            "tampered": [],
            "errors": [],
        }

    try:
        parsed = json.loads(resolved_lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "present": True,
            "ok": False,
            "status": "invalid",
            "lock_path": str(resolved_lock_path),
            "skills_count": 0,
            "verified_count": 0,
            "missing": [],
            "tampered": [],
            "errors": [f"Failed to read skills-lock.json: {exc}"],
        }

    if not isinstance(parsed, dict) or not isinstance(parsed.get("skills"), dict):
        return {
            "present": True,
            "ok": False,
            "status": "invalid",
            "lock_path": str(resolved_lock_path),
            "skills_count": 0,
            "verified_count": 0,
            "missing": [],
            "tampered": [],
            "errors": ["skills-lock.json must contain a top-level 'skills' mapping."],
        }

    raw_skills: dict[str, Any] = parsed["skills"]
    skills_root = root / "skills"
    base_roots = list(allowed_roots) if allowed_roots is not None else [root, skills_root]
    resolved_allowed_roots = tuple(
        Path(cand_root).expanduser().resolve(strict=False) for cand_root in base_roots
    )
    missing: list[dict[str, Any]] = []
    tampered: list[dict[str, Any]] = []
    errors: list[str] = []
    verified_count = 0

    ordered_plan: list[tuple[str, Any]] = []
    rust_entries: list[tuple[str, str, str]] = []
    for rel_key in sorted(raw_skills):
        entry = raw_skills[rel_key]
        cleaned_rel = str(rel_key).strip().replace("\\", "/").lstrip("/")
        if not cleaned_rel or ".." in cleaned_rel.split("/"):
            ordered_plan.append(
                (
                    "invalid",
                    (
                        f"Invalid skill relative path in skills-lock.json: {rel_key!r}",
                        {"skill": str(rel_key), "reason": "invalid_relpath"},
                    ),
                )
            )
            continue

        expected_sha = ""
        target_path = skills_root / cleaned_rel
        if isinstance(entry, dict):
            expected_sha = str(entry.get("sha256") or "").strip().lower()
            raw_target = entry.get("target")
            if isinstance(raw_target, str) and raw_target.strip():
                cand_target = Path(raw_target.strip())
                target_path = cand_target if cand_target.is_absolute() else (root / cand_target)
        elif isinstance(entry, str):
            expected_sha = entry.strip().lower()
        else:
            ordered_plan.append(
                (
                    "invalid",
                    (
                        f"Unsupported lock entry type for skill {rel_key!r}.",
                        {"skill": cleaned_rel, "reason": "invalid_entry"},
                    ),
                )
            )
            continue

        if not expected_sha or len(expected_sha) != 64:
            ordered_plan.append(
                (
                    "invalid",
                    (
                        f"Missing or malformed SHA-256 digest for skill {cleaned_rel!r}.",
                        {
                            "skill": cleaned_rel,
                            "path": str(target_path),
                            "reason": "malformed_digest",
                        },
                    ),
                )
            )
            continue

        batch_idx = len(rust_entries)
        rust_entries.append((cleaned_rel, str(target_path), expected_sha))
        ordered_plan.append(("check", (batch_idx, cleaned_rel, target_path, expected_sha)))

    rust_batch: list[tuple[int, str, int]] | None = None
    if rust_entries and Path.read_bytes is _ORIGINAL_PATH_READ_BYTES:
        from tqr.kernel.rust_bridge import try_rust_batch_hash_and_collect

        raw_batch = try_rust_batch_hash_and_collect(
            submode=1,
            allowed_roots=[str(r) for r in resolved_allowed_roots],
            entries=rust_entries,
        )
        if isinstance(raw_batch, list) and len(raw_batch) == len(rust_entries):
            rust_batch = raw_batch

    for kind, item in ordered_plan:
        if kind == "invalid":
            err_msg, tamp_item = item
            errors.append(err_msg)
            tampered.append(tamp_item)
            continue

        batch_idx, cleaned_rel, target_path, expected_sha = item
        if rust_batch is not None:
            status, actual_sha, _size = rust_batch[batch_idx]
            if status == 0:
                verified_count += 1
                continue
            if status == 2:
                errors.append(
                    f"Projected skill target escapes allowed roots: {cleaned_rel} ({target_path})"
                )
                tampered.append(
                    {
                        "skill": cleaned_rel,
                        "path": str(target_path),
                        "reason": "outside_allowed_roots",
                    }
                )
                continue
            if status == 1:
                resolved_target = target_path.expanduser().resolve(strict=False)
                if not any(
                    resolved_target.is_relative_to(allowed_root)
                    for allowed_root in resolved_allowed_roots
                ):
                    errors.append(
                        f"Projected skill target escapes allowed roots: {cleaned_rel} ({target_path})"
                    )
                    tampered.append(
                        {
                            "skill": cleaned_rel,
                            "path": str(target_path),
                            "reason": "outside_allowed_roots",
                        }
                    )
                    continue
                missing.append(
                    {
                        "skill": cleaned_rel,
                        "path": str(target_path),
                        "reason": "missing",
                    }
                )
                errors.append(f"Projected skill missing: {cleaned_rel} ({target_path})")
                continue
            if status == 3:
                tampered.append(
                    {
                        "skill": cleaned_rel,
                        "path": str(target_path),
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "reason": "sha256_mismatch",
                    }
                )
                errors.append(
                    f"SHA-256 mismatch for projected skill {cleaned_rel}: "
                    f"expected {expected_sha[:12]}..., got {actual_sha[:12]}..."
                )
                continue
            errors.append(f"Unable to read projected skill {cleaned_rel}: I/O error")
            missing.append(
                {
                    "skill": cleaned_rel,
                    "path": str(target_path),
                    "reason": "unreadable",
                }
            )
            continue

        resolved_target = target_path.expanduser().resolve(strict=False)
        if not any(
            resolved_target.is_relative_to(allowed_root)
            for allowed_root in resolved_allowed_roots
        ):
            errors.append(
                f"Projected skill target escapes allowed roots: {cleaned_rel} ({target_path})"
            )
            tampered.append(
                {
                    "skill": cleaned_rel,
                    "path": str(target_path),
                    "reason": "outside_allowed_roots",
                }
            )
            continue

        if not target_path.is_file():
            missing.append(
                {
                    "skill": cleaned_rel,
                    "path": str(target_path),
                    "reason": "missing",
                }
            )
            errors.append(f"Projected skill missing: {cleaned_rel} ({target_path})")
            continue

        try:
            actual_sha = hashlib.sha256(target_path.read_bytes()).hexdigest()
        except OSError as exc:
            errors.append(f"Unable to read projected skill {cleaned_rel}: {exc}")
            missing.append(
                {
                    "skill": cleaned_rel,
                    "path": str(target_path),
                    "reason": "unreadable",
                }
            )
            continue

        if not hmac.compare_digest(actual_sha, expected_sha):
            tampered.append(
                {
                    "skill": cleaned_rel,
                    "path": str(target_path),
                    "expected_sha256": expected_sha,
                    "actual_sha256": actual_sha,
                    "reason": "sha256_mismatch",
                }
            )
            errors.append(
                f"SHA-256 mismatch for projected skill {cleaned_rel}: "
                f"expected {expected_sha[:12]}..., got {actual_sha[:12]}..."
            )
            continue

        verified_count += 1

    ok = len(missing) == 0 and len(tampered) == 0 and len(errors) == 0
    return {
        "present": True,
        "ok": ok,
        "status": "verified" if ok else "failed",
        "lock_path": str(resolved_lock_path),
        "skills_count": len(raw_skills),
        "verified_count": verified_count,
        "missing": missing,
        "tampered": tampered,
        "errors": errors,
    }


def _sanitize_config_snapshot(config: TqrConfig) -> dict[str, Any]:
    """Build sanitized configuration dictionary with zero secret value exposure."""
    raw_secrets = config.raw.get("secrets", {}) if isinstance(config.raw, dict) else {}
    return {
        "identity": _serialize_value(config.identity),
        "active_profile": config.active_profile,
        "preserve_legacy_ai": config.preserve_legacy_ai,
        "paths": {
            "config_dir": str(config.config_dir),
            "data_dir": str(config.data_dir),
            "state_dir": str(config.state_dir),
            "cache_dir": str(config.cache_dir),
            "umbrella_src_dir": str(config.umbrella_src_dir),
            "core_dir": str(config.core_dir),
            "genesis_dir": str(config.genesis_dir),
            "packs_search_paths": [str(p) for p in config.packs_search_paths],
            "legacy_ai_path": str(config.legacy_ai_path) if config.legacy_ai_path else None,
        },
        "batteries": {
            "enabled": list(config.enabled_batteries),
        },
        "server": {
            "bind_host": config.server_host,
            "port": config.server_port,
        },
        "secrets": {
            "backend": raw_secrets.get("backend", "env_file_0600"),
            "refs_count": len(raw_secrets.get("secrets_refs", [])),
            "redacted": True,
        },
    }


def _lookup_dotted_key(mapping: dict[str, Any], dotted_key: str) -> tuple[bool, Any]:
    """Resolve a dotted configuration key safely."""
    current: Any = mapping
    for segment in dotted_key.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            return False, None
    return True, current


def _verify_quipu_payload(arguments: dict[str, Any]) -> dict[str, Any]:
    """Verify QUIPU attestation, hash chain, or digest via `tqr.protocols.quipu`."""
    if "records" in arguments and isinstance(arguments["records"], list):
        valid, errors = quipu_mod.verify_quipu_chain(arguments["records"])
        return {
            "valid": valid,
            "mode": "chain",
            "records_count": len(arguments["records"]),
            "errors": errors,
        }

    payload = arguments.get("payload", arguments.get("content", ""))
    subject = str(arguments.get("subject", "payload"))

    if "attestation" in arguments and isinstance(arguments["attestation"], dict):
        att_raw = arguments["attestation"]
        att_obj = quipu_mod.QuipuAttestation(
            attestation_id=str(att_raw.get("attestation_id", "")),
            subject=str(att_raw.get("subject", subject)),
            sha256=str(att_raw.get("sha256", "")),
            merkle_root=str(att_raw.get("merkle_root", "")),
            created_at=str(att_raw.get("created_at", "")),
            metadata=dict(att_raw.get("metadata", {}) or {}),
        )
        verified = quipu_mod.verify_attestation(att_obj, payload)
        return {"valid": verified, "mode": "attestation", "attestation": att_obj.to_dict()}

    expected_digest = arguments.get("digest") or arguments.get("sha256")
    att = quipu_mod.attest_payload(subject, payload)
    valid = True if not expected_digest else att.sha256 == str(expected_digest)
    return {
        "valid": valid,
        "mode": "digest",
        "digest": att.sha256,
        "expected": expected_digest,
        "attestation": att.to_dict(),
    }


def _verify_qloom_payload(arguments: dict[str, Any]) -> dict[str, Any]:
    """Verify QLOOM DAG acyclicity and Bernstein write-set disjointness."""
    raw_tasks = arguments.get("tasks")
    weave_tasks: list[qloom_mod.WeaveTask] = []

    if isinstance(raw_tasks, list) and raw_tasks:
        for item in raw_tasks:
            if not isinstance(item, dict):
                continue
            weave_tasks.append(
                qloom_mod.WeaveTask(
                    task_id=str(item.get("task_id") or item.get("id") or ""),
                    depends_on=tuple(str(d) for d in item.get("depends_on", [])),
                    read_set=frozenset(str(r) for r in item.get("read_set", [])),
                    write_set=frozenset(str(w) for w in item.get("write_set", [])),
                )
            )
    else:
        nodes = [str(n) for n in arguments.get("nodes", [])]
        raw_edges = arguments.get("edges", [])
        deps_by_node: dict[str, list[str]] = {n: [] for n in nodes}
        for edge in raw_edges:
            if isinstance(edge, (list, tuple)) and len(edge) >= 2:
                src, dst = str(edge[0]), str(edge[1])
                deps_by_node.setdefault(dst, []).append(src)
                deps_by_node.setdefault(src, [])
        raw_write_sets = arguments.get("write_sets", {})
        raw_read_sets = arguments.get("read_sets", {})
        all_ids = list(dict.fromkeys([*nodes, *deps_by_node.keys(), *map(str, raw_write_sets)]))
        for tid in all_ids:
            w_entries = raw_write_sets.get(tid, []) if isinstance(raw_write_sets, dict) else []
            r_entries = raw_read_sets.get(tid, []) if isinstance(raw_read_sets, dict) else []
            weave_tasks.append(
                qloom_mod.WeaveTask(
                    task_id=tid,
                    depends_on=tuple(deps_by_node.get(tid, [])),
                    read_set=frozenset(str(r) for r in r_entries),
                    write_set=frozenset(str(w) for w in w_entries),
                )
            )

    result = qloom_mod.verify_weave(weave_tasks)
    return {
        "valid": result.valid,
        "dag_valid": len(result.errors) == 0,
        "topological_order": list(result.topo_order),
        "waves": [list(wave) for wave in result.waves],
        "dag_error": "; ".join(result.errors),
        "bernstein_disjoint": len(result.conflicts) == 0,
        "conflicts": [_serialize_value(c) for c in result.conflicts],
    }


def _is_triad_pack_tool(tool: McpTool) -> bool:
    haystack = f"{tool.name} {tool.source}".lower()
    return any(keyword in haystack for keyword in _TRIAD_PACK_KEYWORDS)


def _make_static_reader(payload: Any) -> Callable[[], Any]:
    """Build a typed zero-argument reader returning a static resource payload."""

    def _read() -> Any:
        return payload

    return _read


class McpServer:
    """Composable JSON-RPC 2.0 MCP server merging core tools, pack tools, and `tqr://` resources."""

    def __init__(
        self,
        config: TqrConfig | None = None,
        registry: PackRegistry | None = None,
        *,
        profile: str = "full",
        shortlist: bool = False,
    ) -> None:
        normalized_profile = profile.strip().lower()
        if normalized_profile not in VALID_MCP_PROFILES:
            raise ValueError(
                f"Unsupported MCP profile {profile!r}; expected one of {list(VALID_MCP_PROFILES)}."
            )
        self.config: TqrConfig = config if config is not None else load_config()
        self.registry: PackRegistry = (
            registry if registry is not None else PackRegistry.discover(self.config)
        )
        self.profile: str = normalized_profile
        self.shortlist: bool = bool(shortlist)
        self._session_scope: dict[str, Any] | None = _load_mcp_session_scope(self.config)
        self._tools: dict[str, McpTool] = {}
        self._resources: dict[str, McpResource] = {}
        self._register_core_tools()
        self._register_pack_tools()
        self._register_core_resources()
        self._register_pack_resources()

    @property
    def server_name(self) -> str:
        """Return white-labeled MCP server name."""
        return str(
            getattr(self.config.identity, "mcp_server_name", f"{self.config.identity.slug}-mcp")
        )

    def _visible_tools(self) -> list[McpTool]:
        if self.shortlist:
            base_tools: list[McpTool] = []
            for name in SHORTLIST_TOOL_NAMES:
                tool = self._tools.get(name)
                if tool is not None:
                    base_tools.append(tool)
        else:
            base_tools = list(self._tools.values())

        scope = self._session_scope
        if not isinstance(scope, dict) or scope.get("enabled", True) is False:
            return base_tools

        allowed_core = {
            str(x).strip() for x in (scope.get("allowed_core_tools") or ()) if str(x).strip()
        }
        allowed_mcp = {
            str(x).strip() for x in (scope.get("allowed_mcp_tools") or ()) if str(x).strip()
        }
        allowed_packs = {
            str(x).strip() for x in (scope.get("allowed_packs") or ()) if str(x).strip()
        }
        if not allowed_core and not allowed_mcp and not allowed_packs:
            return base_tools

        always_core = {"harness_status", "gate0_check"}
        filtered: list[McpTool] = []
        for tool in base_tools:
            if tool.source == "core":
                if not allowed_core or tool.name in allowed_core or tool.name in always_core:
                    filtered.append(tool)
            elif tool.name in allowed_mcp or tool.source in allowed_packs:
                filtered.append(tool)
        return filtered

    def list_tools(self) -> list[dict[str, Any]]:
        """Return ordered list of MCP tool descriptors filtered by profile and shortlist."""
        use_compact = self.shortlist or bool(
            isinstance(self._session_scope, dict)
            and self._session_scope.get("compact_descriptions", True)
        )
        return [tool.to_descriptor(compact=use_compact) for tool in self._visible_tools()]

    def tool_names(self) -> list[str]:
        """Return visible MCP tool names."""
        return [tool.name for tool in self._visible_tools()]

    def _visible_resources(self) -> list[McpResource]:
        scope = self._session_scope
        if not isinstance(scope, dict) or scope.get("enabled", True) is False:
            return list(self._resources.values())
        allowed_packs = {
            str(x).strip() for x in (scope.get("allowed_packs") or ()) if str(x).strip()
        }
        if not allowed_packs:
            return list(self._resources.values())
        core_uris = set(CORE_RESOURCE_URIS)
        return [
            res
            for res in self._resources.values()
            if res.source == "core" or res.uri in core_uris or res.source in allowed_packs
        ]

    def list_resources(self) -> list[dict[str, Any]]:
        """Return ordered list of MCP `resources/list` descriptors."""
        return [res.to_descriptor() for res in self._visible_resources()]

    def resource_uris(self) -> list[str]:
        """Return registered MCP resource URIs."""
        return [res.uri for res in self._visible_resources()]

    def _allowed_core_tools(self) -> set[str]:
        if self.profile == "minimal":
            return set(MINIMAL_PROFILE_CORE_TOOLS)
        if self.profile == "triad":
            return set(TRIAD_PROFILE_CORE_TOOLS)
        return set(CORE_TOOL_NAMES)

    def _register_core_tools(self) -> None:
        allowed_core = self._allowed_core_tools()
        core_specs: list[McpTool] = [
            McpTool(
                name="harness_status",
                description="Return white-label harness identity, profile, generation, kernel, and pack counts.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                handler=self._tool_harness_status,
            ),
            McpTool(
                name="harness_doctor",
                description="Run diagnostic checks across flat XDG configuration, schema, skills-lock, kernel, and packs.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                handler=self._tool_harness_doctor,
            ),
            McpTool(
                name="config_inspect",
                description="Inspect sanitized effective harness configuration or fetch a dotted key.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "key": {"type": "string", "description": "Optional dotted key path."},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_config_inspect,
            ),
            McpTool(
                name="packs_list",
                description="List all dynamically discovered harness-pack/v1 packs.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                handler=self._tool_packs_list,
            ),
            McpTool(
                name="plugin_manage",
                description="Core plugin manager: list, catalog, search, install, activate, deactivate, update, or uninstall plugins.",
                input_schema={
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "list",
                                "catalog",
                                "search",
                                "install",
                                "activate",
                                "deactivate",
                                "update",
                                "uninstall",
                            ],
                        },
                        "source": {"type": "string"},
                        "name": {"type": "string"},
                        "query": {"type": "string"},
                        "tier": {"type": "string"},
                        "version": {"type": "string"},
                        "ref": {"type": "string"},
                        "sha256": {"type": "string"},
                        "link": {"type": "boolean"},
                        "activate": {"type": "boolean"},
                        "all_plugins": {"type": "boolean"},
                        "purge_state": {"type": "boolean"},
                        "with_live_hosts": {"type": "boolean"},
                        "dry_run": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_plugin_manage,
            ),
            McpTool(
                name="batteries_list",
                description="List discovered public-safe generic starter batteries and enabled states.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                handler=self._tool_batteries_list,
            ),
            McpTool(
                name="gate0_check",
                description="Scan text against Gate-0 core and dynamic pack rules.",
                input_schema={
                    "type": "object",
                    "required": ["text"],
                    "properties": {
                        "text": {"type": "string"},
                        "allow_loopback": {"type": "boolean", "default": False},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_gate0_check,
            ),
            McpTool(
                name="quipu_verify",
                description="Verify a QUIPU SHA-256 digest or attestation object.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "payload": {"type": "string"},
                        "digest": {"type": "string"},
                        "attestation": {"type": "object"},
                    },
                    "additionalProperties": True,
                },
                handler=_verify_quipu_payload,
            ),
            McpTool(
                name="qloom_verify",
                description="Verify QLOOM DAG acyclicity and Bernstein write-set disjointness.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "nodes": {"type": "array", "items": {"type": "string"}},
                        "edges": {
                            "type": "array",
                            "items": {"type": "array", "items": {"type": "string"}},
                        },
                        "write_sets": {"type": "object"},
                    },
                    "additionalProperties": False,
                },
                handler=_verify_qloom_payload,
            ),
            McpTool(
                name="compute_route",
                description="Route compute workload across local CPU, Ollama GPU, or Colab GPU with VRAM/CU guards.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "workload": {"type": "string", "default": "general"},
                        "estimated_vram_gb": {"type": "number", "default": 0.0},
                        "cu_remaining": {"type": "number"},
                        "privacy_level": {"type": "string", "default": "public"},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_compute_route,
            ),
            McpTool(
                name="skill_list",
                description="List 100% of active pack and projected skills.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                handler=self._tool_skill_list,
            ),
            McpTool(
                name="skill_search",
                description="Search all pack and projected skills by keyword.",
                input_schema={
                    "type": "object",
                    "required": ["query"],
                    "properties": {"query": {"type": "string"}},
                    "additionalProperties": False,
                },
                handler=self._tool_skill_search,
            ),
            McpTool(
                name="skill_show",
                description="Load full SKILL.md instructions for any skill slug.",
                input_schema={
                    "type": "object",
                    "required": ["slug"],
                    "properties": {"slug": {"type": "string"}},
                    "additionalProperties": False,
                },
                handler=self._tool_skill_show,
            ),
            McpTool(
                name="gateway_codecs",
                description="Inspect opaque context codecs mounted dynamically via PackGateway.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                handler=self._tool_gateway_codecs,
            ),
            McpTool(
                name="vault_search",
                description="Bounded read-only FTS5 search across mounted data vaults.",
                input_schema={
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "index_id": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_vault_search,
            ),
            McpTool(
                name="palace_search",
                description="Federated RRF-fused search across up to 6 Knowledge Palace FTS5 corpora.",
                input_schema={
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "corpora": {"type": "array", "items": {"type": "string"}},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_palace_search,
            ),
            McpTool(
                name="rg_search",
                description="Path-jailed bounded fast text search via rg or dual-kernel scanner.",
                input_schema={
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "root": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                        "case_insensitive": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_rg_search,
            ),
            McpTool(
                name="rga_search",
                description="Path-jailed bounded document/archive search via rga or stdlib fallback.",
                input_schema={
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "root": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                        "case_insensitive": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_rga_search,
            ),
            McpTool(
                name="obs_monitor",
                description="Observability & self-healing: query/export logs, verify audit chain, check 6-state services, and repair.",
                input_schema={
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "overview",
                                "logs",
                                "record_log",
                                "log_stats",
                                "export_logs",
                                "audit",
                                "audit_verify",
                                "export_audit",
                                "services",
                                "repair",
                                "deep_doctor",
                            ],
                        },
                        "level": {"type": "string"},
                        "service": {"type": "string"},
                        "service_id": {"type": "string"},
                        "component": {"type": "string"},
                        "query": {"type": "string"},
                        "trace_id": {"type": "string"},
                        "since": {"type": "string"},
                        "message": {"type": "string"},
                        "event_code": {"type": "string"},
                        "context": {"type": "object"},
                        "actor": {"type": "string"},
                        "audit_action": {"type": "string"},
                        "category": {"type": "string"},
                        "outcome": {"type": "string"},
                        "state": {"type": "string"},
                        "format": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
                        "repair_all": {"type": "boolean"},
                        "repair": {"type": "boolean"},
                        "dry_run": {"type": "boolean"},
                        "persist": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_obs_monitor,
            ),
            McpTool(
                name="evo_governor",
                description="Bio-cybernetic evolution governor: homeostasis status, shock simulation, epistasis, Tinbergen 4Q, lineage, export.",
                input_schema={
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "status",
                                "simulate",
                                "epistasis",
                                "tinbergen",
                                "lineage",
                                "export",
                            ],
                        },
                        "target": {"type": "string"},
                        "source": {"type": "string"},
                        "component_id": {"type": "string"},
                        "max_shock_index": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                        "allow_saltation": {"type": "boolean"},
                        "persist": {"type": "boolean"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
                        "format": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                handler=self._tool_evo_governor,
            ),
        ]
        for tool in core_specs:
            if tool.name in allowed_core:
                self._tools[tool.name] = tool

    def _register_pack_tools(self) -> None:
        if self.profile == "minimal":
            return

        def _ingest_batch(raw_batch: Any, pack_source: str | None) -> None:
            if not raw_batch:
                return
            entries = raw_batch if isinstance(raw_batch, (list, tuple)) else [raw_batch]
            for item in entries:
                normalized = self._normalize_pack_tool(item)
                if normalized is None:
                    continue
                if pack_source and normalized.source in {"", "pack"}:
                    normalized.source = pack_source
                if normalized.name in CORE_TOOL_NAMES:
                    continue
                if self.profile == "triad" and not _is_triad_pack_tool(normalized):
                    continue
                self._tools[normalized.name] = normalized

        seen_plugin_ids: set[int] = set()
        for pack_info in self.registry.list_packs():
            plugin = self.registry.pm.get_plugin(pack_info.name)
            if plugin is None:
                continue
            seen_plugin_ids.add(id(plugin))
            reg_fn = getattr(plugin, "register_mcp_tools", None)
            if callable(reg_fn):
                _ingest_batch(reg_fn(), pack_info.name)

        for plugin in self.registry.pm.get_plugins():
            if id(plugin) in seen_plugin_ids:
                continue
            reg_fn = getattr(plugin, "register_mcp_tools", None)
            if callable(reg_fn):
                _ingest_batch(reg_fn(), None)

    def _normalize_pack_tool(self, item: Any) -> McpTool | None:
        if isinstance(item, McpTool):
            return item
        if isinstance(item, dict):
            name = str(item.get("name", "")).strip()
            handler = item.get("handler")
            if not name or not callable(handler):
                return None
            schema = item.get("inputSchema") or item.get("input_schema") or {
                "type": "object",
                "properties": {},
            }
            return McpTool(
                name=name,
                description=str(item.get("description", f"Pack tool {name}")),
                input_schema=dict(schema),
                handler=handler,
                source=str(item.get("source", "pack")),
            )
        name = str(getattr(item, "name", "")).strip()
        handler = getattr(item, "handler", None)
        if not callable(handler) and callable(item):
            handler = item
        if not name or not callable(handler):
            return None
        schema = (
            getattr(item, "inputSchema", None)
            or getattr(item, "input_schema", None)
            or {"type": "object", "properties": {}}
        )
        return McpTool(
            name=name,
            description=str(getattr(item, "description", f"Pack tool {name}")),
            input_schema=dict(schema),
            handler=handler,
            source=str(getattr(item, "source", "pack")),
        )

    def _register_core_resources(self) -> None:
        core_resources: list[McpResource] = [
            McpResource(
                uri="tqr://identity",
                name="Harness Identity",
                description="White-label harness identity profile and active MCP server configuration.",
                reader=self._res_identity,
            ),
            McpResource(
                uri="tqr://config",
                name="Sanitized Config",
                description="Effective Flat-XDG harness configuration with all secrets redacted.",
                reader=self._res_config,
            ),
            McpResource(
                uri="tqr://packs",
                name="Discovered Packs",
                description="Dynamically discovered harness-pack/v1 and v1.1 packs and load diagnostics.",
                reader=self._res_packs,
            ),
            McpResource(
                uri="tqr://batteries",
                name="Starter Batteries",
                description="Catalog of discovered public-safe starter batteries and enabled states.",
                reader=self._res_batteries,
            ),
            McpResource(
                uri="tqr://generations",
                name="Atomic Generations",
                description="Committed generation history and active current generation metadata.",
                reader=self._res_generations,
            ),
            McpResource(
                uri="tqr://palace/wings",
                name="Palace Wings",
                description="Knowledge Palace v2 dynamic wings assembled from active packs.",
                reader=self._res_palace_wings,
            ),
            McpResource(
                uri="tqr://palace/tunnels",
                name="Palace Tunnels",
                description="Knowledge Palace v2 cross-domain semantic tunnels and anchor resolution.",
                reader=self._res_palace_tunnels,
            ),
            McpResource(
                uri="tqr://vaults",
                name="Data Vaults & FTS5 Indexes",
                description="Read-only pack data vaults and discoverable FTS5 SQLite indexes.",
                reader=self._res_vaults,
            ),
            McpResource(
                uri="tqr://agents",
                name="Custom Subagents",
                description="Custom subagent personas registered across active packs.",
                reader=self._res_agents,
            ),
            McpResource(
                uri="tqr://skill-chains",
                name="Skill Chains",
                description="Multi-skill workflow chains and eloquence gate metadata across active packs.",
                reader=self._res_skill_chains,
            ),
            McpResource(
                uri="tqr://hooks",
                name="Lifecycle Hooks",
                description="Lifecycle hook v2 events, capabilities, middleware, verifiers, and 8000-char ceiling.",
                reader=self._res_hooks,
            ),
            McpResource(
                uri="tqr://factory/lines",
                name="Factory Lines",
                description="Open Factory Spec (ofs/v1) production lines across core and active packs.",
                reader=self._res_factory_lines,
            ),
            McpResource(
                uri="tqr://maintenance/status",
                name="Maintenance Status",
                description="Ecosystem health, config validity, skills-lock verification, and sibling engine probe.",
                reader=self._res_maintenance_status,
            ),
        ]
        for res in core_resources:
            self._resources[res.uri] = res

    def _register_pack_resources(self) -> None:
        core_set = set(CORE_RESOURCE_URIS)

        def _ingest_res_batch(raw_batch: Any, pack_source: str | None) -> None:
            if not raw_batch:
                return
            entries = raw_batch if isinstance(raw_batch, (list, tuple)) else [raw_batch]
            for item in entries:
                normalized = self._normalize_pack_resource(item)
                if normalized is None or normalized.uri in core_set:
                    continue
                if pack_source and normalized.source in {"", "pack"}:
                    normalized.source = pack_source
                self._resources[normalized.uri] = normalized

        seen_plugin_ids: set[int] = set()
        for pack_info in self.registry.list_packs():
            plugin = self.registry.pm.get_plugin(pack_info.name)
            if plugin is None:
                continue
            seen_plugin_ids.add(id(plugin))
            reg_fn = getattr(plugin, "register_mcp_resources", None)
            if callable(reg_fn):
                _ingest_res_batch(reg_fn(), pack_info.name)

        for plugin in self.registry.pm.get_plugins():
            if id(plugin) in seen_plugin_ids:
                continue
            reg_fn = getattr(plugin, "register_mcp_resources", None)
            if callable(reg_fn):
                _ingest_res_batch(reg_fn(), None)

    def _normalize_pack_resource(self, item: Any) -> McpResource | None:
        if isinstance(item, McpResource):
            return item
        if isinstance(item, dict):
            uri = str(item.get("uri") or "").strip()
            if not uri:
                return None
            name = str(item.get("name") or uri).strip()
            mime = str(item.get("mimeType") or item.get("mime_type") or "application/json").strip()
            desc = str(item.get("description") or f"Pack resource {name}")
            source = str(item.get("pack") or item.get("source") or "pack")
            raw_reader = item.get("reader") or item.get("handler")
            if callable(raw_reader):
                reader_fn: Callable[[], Any] = raw_reader
            elif "content" in item or "text" in item:
                static_payload = item.get("content", item.get("text"))
                reader_fn = _make_static_reader(static_payload)
            else:
                meta_copy = {
                    k: _serialize_value(v)
                    for k, v in item.items()
                    if not callable(v)
                }
                reader_fn = _make_static_reader(meta_copy)
            return McpResource(
                uri=uri,
                name=name,
                description=desc,
                mime_type=mime,
                reader=reader_fn,
                source=source,
            )

        uri = str(getattr(item, "uri", "")).strip()
        if not uri:
            return None
        name = str(getattr(item, "name", "") or uri).strip()
        mime = str(
            getattr(item, "mime_type", None)
            or getattr(item, "mimeType", None)
            or "application/json"
        ).strip()
        desc = str(getattr(item, "description", "") or f"Pack resource {name}")
        source = str(getattr(item, "pack", "") or getattr(item, "source", "") or "pack")
        raw_reader = getattr(item, "reader", None) or getattr(item, "handler", None)
        if callable(raw_reader):
            reader_fn = raw_reader
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            reader_fn = item.to_dict
        else:
            serialized = _serialize_value(item)
            reader_fn = _make_static_reader(serialized)
        return McpResource(
            uri=uri,
            name=name,
            description=desc,
            mime_type=mime,
            reader=reader_fn,
            source=source,
        )

    def _res_identity(self) -> dict[str, Any]:
        data = _serialize_value(self.config.identity)
        if not isinstance(data, dict):
            data = {"identity": data}
        data["server_name"] = self.server_name
        data["mcp_protocol_version"] = MCP_PROTOCOL_VERSION
        data["mcp_profile"] = self.profile
        data["shortlist"] = self.shortlist
        return data

    def _res_config(self) -> dict[str, Any]:
        return _sanitize_config_snapshot(self.config)

    def _res_packs(self) -> dict[str, Any]:
        packs = [_serialize_value(pack) for pack in self.registry.list_packs()]
        return {
            "packs": packs,
            "total": len(packs),
            "load_errors": list(self.registry.load_errors),
        }

    def _res_batteries(self) -> dict[str, Any]:
        return self._tool_batteries_list({})

    def _res_generations(self) -> dict[str, Any]:
        return _list_generations_snapshot(self.config.state_dir)

    def _res_palace_wings(self) -> dict[str, Any]:
        try:
            from tqr.palace.graph import PalaceGraph

            graph = PalaceGraph.from_registry(self.registry)
            wings = graph.list_wings()
        except ImportError:
            from tqr.sdk.bridges import PackBridgeHub

            wings = PackBridgeHub(self.registry).palace_wings()
        return {"wings": wings, "total": len(wings), "dynamic": True}

    def _res_palace_tunnels(self) -> dict[str, Any]:
        try:
            from tqr.palace.graph import PalaceGraph

            graph = PalaceGraph.from_registry(self.registry)
            tunnels = graph.list_tunnels(resolve_anchors=True)
        except ImportError:
            tunnels = []
        return {"tunnels": tunnels, "total": len(tunnels), "dynamic": True}

    def _res_vaults(self) -> dict[str, Any]:
        try:
            from tqr.vaults.service import VaultMountService

            service = VaultMountService(config=self.config, registry=self.registry)
            return service.mount_vaults(materialize=False)
        except ImportError:
            from tqr.sdk.bridges import PackBridgeHub

            vaults = [spec.to_dict() for spec in PackBridgeHub(self.registry).data_vault_specs()]
            return {
                "vaults_dir": str(self.config.vaults_dir),
                "indexes_dir": str(self.config.indexes_dir),
                "materialized": False,
                "vault_count": len(vaults),
                "index_count": 0,
                "fts5_index_count": 0,
                "vaults": vaults,
                "indexes": [],
            }

    def _res_agents(self) -> dict[str, Any]:
        from tqr.sdk.bridges import PackBridgeHub

        specs = PackBridgeHub(self.registry).agents()
        agents = [spec.to_dict() for spec in specs]
        by_pack: dict[str, int] = {}
        for item in agents:
            pack_key = str(item.get("pack") or "unknown")
            by_pack[pack_key] = by_pack.get(pack_key, 0) + 1
        return {
            "agents": agents,
            "total": len(agents),
            "read_only_count": sum(1 for item in agents if item.get("read_only")),
            "by_pack": dict(sorted(by_pack.items())),
        }

    def _res_skill_chains(self) -> dict[str, Any]:
        from tqr.sdk.schemas import normalize_skill_chain

        chains: list[dict[str, Any]] = []
        raw_batches = self.registry.pm.hook.register_skill_chains()
        for batch in raw_batches:
            if not batch:
                continue
            entries = batch if isinstance(batch, (list, tuple)) else [batch]
            for item in entries:
                try:
                    spec = normalize_skill_chain(item)
                except (TypeError, ValueError):
                    continue
                entry = spec.to_dict()
                skills = entry.get("skills", [])
                inferred_gate = (
                    isinstance(skills, list)
                    and len(skills) >= 2
                    and skills[-2] == "rostra-debate"
                    and str(skills[-1]).startswith("eloquence-")
                )
                if isinstance(item, dict) and "eloquence_gate" in item:
                    entry["eloquence_gate"] = bool(item["eloquence_gate"])
                else:
                    entry["eloquence_gate"] = inferred_gate
                chains.append(entry)
        return {
            "skill_chains": chains,
            "total": len(chains),
            "eloquence_gated_count": sum(1 for c in chains if c.get("eloquence_gate")),
        }

    def _res_hooks(self) -> dict[str, Any]:
        from tqr.sdk.bridges import PackBridgeHub

        hub = PackBridgeHub(self.registry)
        try:
            from tqr.hooks.middleware import HOOK_V2_CAPABILITIES
            from tqr.hooks.runner import LIFECYCLE_EVENTS, MAX_HOOK_OUTPUT_CHARS

            events = list(LIFECYCLE_EVENTS)
            capabilities = list(HOOK_V2_CAPABILITIES)
            max_chars = int(MAX_HOOK_OUTPUT_CHARS)
        except ImportError:
            events = []
            capabilities = []
            max_chars = 8000

        middleware = [spec.to_dict() for spec in hub.pretool_middleware()]
        verifiers = [spec.to_dict() for spec in hub.posttool_verifiers()]
        dynamic_rules = hub.gate0_rules()
        return {
            "events": events,
            "events_count": len(events),
            "capabilities": capabilities,
            "capabilities_count": len(capabilities),
            "max_chars": max_chars,
            "pretool_middleware": middleware,
            "posttool_verifiers": verifiers,
            "dynamic_gate0_rules_count": len(dynamic_rules),
        }

    def _res_factory_lines(self) -> dict[str, Any]:
        from tqr.sdk.bridges import PackBridgeHub

        lines = [spec.to_dict() for spec in PackBridgeHub(self.registry).factory_line_specs()]
        core_factory = self.config.core_dir / "factory.yaml"
        if core_factory.is_file():
            try:
                from tqr.protocols.ofs import load_yaml_document

                parsed = load_yaml_document(core_factory.read_text(encoding="utf-8"))
                raw_meta = parsed.get("metadata")
                metadata: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
                line_name = str(
                    metadata.get("name")
                    or parsed.get("pack_name")
                    or f"{self.config.identity.slug}-core"
                )
                ofs_ver = str(parsed.get("apiVersion") or parsed.get("ofs_version") or "ofs/v1")
                private_q = bool(
                    metadata.get("private_quarantined", parsed.get("private_quarantined", False))
                )
                allow_pub = bool(
                    metadata.get(
                        "allow_public_release",
                        parsed.get("allow_public_release", not private_q),
                    )
                )
                lines.insert(
                    0,
                    {
                        "line_id": line_name,
                        "name": line_name,
                        "pack": "core",
                        "factory_spec": "factory.yaml",
                        "ofs_version": ofs_ver,
                        "private_quarantined": private_q,
                        "allow_public_release": allow_pub,
                    },
                )
            except (ImportError, OSError, ValueError):
                pass
        return {"lines": lines, "total": len(lines), "dynamic": True}

    def _allowed_skills_lock_roots(self) -> list[Path]:
        return [
            self.config.data_dir,
            self.config.skills_dir,
            self.config.config_dir,
            self.config.umbrella_src_dir,
            self.config.core_dir,
            self.config.packs_dir,
            *self.config.packs_search_paths,
        ]

    def _res_maintenance_status(self) -> dict[str, Any]:
        validation_errors: list[str] = []
        if (self.config.config_dir / "config.toml").is_file():
            validation_errors = validate_config_dir(self.config.config_dir)
        skills_lock = verify_skills_lock(
            self.config.data_dir,
            allowed_roots=self._allowed_skills_lock_roots(),
        )
        maint_engine_spec = importlib.util.find_spec("tqr_maintenance")
        maint_repo = self.config.maintenance_dir
        packs = self.registry.list_packs()
        ok = (
            len(validation_errors) == 0
            and bool(skills_lock["ok"])
            and len(self.registry.load_errors) == 0
        )
        return {
            "ok": ok,
            "slug": self.config.identity.slug,
            "display_name": self.config.identity.display_name,
            "active_profile": self.config.active_profile,
            "mcp_profile": self.profile,
            "shortlist": self.shortlist,
            "current_generation": _current_generation(self.config.state_dir),
            "kernel_backend": _kernel_backend_name(),
            "config_valid": len(validation_errors) == 0,
            "config_errors": validation_errors,
            "packs_count": len(packs),
            "load_errors_count": len(self.registry.load_errors),
            "enabled_batteries_count": len(self.config.enabled_batteries),
            "skills_lock": skills_lock,
            "maintenance_engine_available": maint_engine_spec is not None,
            "maintenance_repo_present": maint_repo.is_dir(),
        }

    def _tool_harness_status(self, _arguments: dict[str, Any]) -> dict[str, Any]:
        packs = self.registry.list_packs()
        return {
            "slug": self.config.identity.slug,
            "display_name": self.config.identity.display_name,
            "cli_binary": self.config.identity.cli_binary,
            "pack_protocol": self.config.identity.pack_protocol,
            "accepted_protocols": list(self.config.identity.accepted_protocols),
            "active_profile": self.config.active_profile,
            "mcp_profile": self.profile,
            "shortlist": self.shortlist,
            "current_generation": _current_generation(self.config.state_dir),
            "kernel_backend": _kernel_backend_name(),
            "enabled_batteries_count": len(self.config.enabled_batteries),
            "packs_count": len(packs),
            "resources_count": len(self._resources),
            "server_port": self.config.server_port,
            "preserve_legacy_ai": self.config.preserve_legacy_ai,
        }

    def _tool_harness_doctor(self, _arguments: dict[str, Any]) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        config_exists = self.config.config_dir.exists()
        checks.append(
            {
                "name": "config_dir",
                "ok": True,
                "status": "present" if config_exists else "clean-room-defaults",
                "path": str(self.config.config_dir),
            }
        )
        validation_errors: list[str] = []
        if config_exists and (self.config.config_dir / "config.toml").exists():
            validation_errors = validate_config_dir(self.config.config_dir)
        checks.append(
            {
                "name": "config_schema",
                "ok": len(validation_errors) == 0,
                "errors": validation_errors,
            }
        )
        checks.append(
            {
                "name": "dual_kernel",
                "ok": True,
                "backend": _kernel_backend_name(),
            }
        )
        checks.append(
            {
                "name": "pack_protocol",
                "ok": self.config.identity.pack_protocol == "harness-pack/v1",
                "protocol": self.config.identity.pack_protocol,
                "accepted": list(self.config.identity.accepted_protocols),
            }
        )
        packs = self.registry.list_packs()
        checks.append(
            {
                "name": "packs_discovered",
                "ok": len(self.registry.load_errors) == 0,
                "count": len(packs),
                "load_errors": list(self.registry.load_errors),
            }
        )
        skills_lock_report = verify_skills_lock(
            self.config.data_dir,
            allowed_roots=self._allowed_skills_lock_roots(),
        )
        checks.append(
            {
                "name": "skills_lock",
                "ok": bool(skills_lock_report["ok"]),
                "present": bool(skills_lock_report["present"]),
                "status": skills_lock_report["status"],
                "skills_count": skills_lock_report["skills_count"],
                "verified_count": skills_lock_report["verified_count"],
                "missing_count": len(skills_lock_report["missing"]),
                "tampered_count": len(skills_lock_report["tampered"]),
                "errors": list(skills_lock_report["errors"]),
            }
        )
        overall_ok = all(item["ok"] for item in checks)
        return {
            "ok": overall_ok,
            "slug": self.config.identity.slug,
            "display_name": self.config.identity.display_name,
            "checks": checks,
        }

    def _tool_config_inspect(self, arguments: dict[str, Any]) -> dict[str, Any]:
        snapshot = _sanitize_config_snapshot(self.config)
        key = arguments.get("key")
        if isinstance(key, str) and key.strip():
            found, value = _lookup_dotted_key(snapshot, key.strip())
            return {"key": key.strip(), "found": found, "value": value}
        return snapshot

    def _tool_packs_list(self, _arguments: dict[str, Any]) -> dict[str, Any]:
        packs = [_serialize_value(pack) for pack in self.registry.list_packs()]
        return {"packs": packs, "total": len(packs)}

    def _tool_plugin_manage(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from tqr.plugins.manager import (
            activate_plugin,
            deactivate_plugin,
            discover_catalog,
            install_plugin,
            list_plugins,
            search_catalog,
            uninstall_plugin,
            update_plugin,
        )

        cfg = (
            load_config(config_dir=self.config.config_dir, profile=self.config.active_profile)
            if (self.config.config_dir / "config.toml").is_file()
            else self.config
        )
        action = str(arguments.get("action") or "").strip().lower()
        dry_run = bool(arguments.get("dry_run", False))
        with_live_hosts = bool(arguments.get("with_live_hosts", False))

        if action == "list":
            return list_plugins(cfg, registry=self.registry)
        if action == "catalog":
            tier = arguments.get("tier")
            if tier:
                return search_catalog(cfg, query="", tier=str(tier))
            return discover_catalog(cfg)
        if action == "search":
            tier_val = arguments.get("tier")
            return search_catalog(
                cfg,
                query=str(arguments.get("query") or ""),
                tier=str(tier_val) if tier_val else None,
            )
        if action == "install":
            source = str(arguments.get("source") or "").strip()
            if not source:
                return {"ok": False, "action": "install", "error": "Missing required 'source'."}
            return install_plugin(
                cfg,
                source,
                version=str(arguments["version"]) if arguments.get("version") else None,
                ref=str(arguments["ref"]) if arguments.get("ref") else None,
                expected_sha256=str(arguments["sha256"]) if arguments.get("sha256") else None,
                link=bool(arguments.get("link", False)),
                activate=bool(arguments.get("activate", True)),
                with_live_hosts=with_live_hosts,
                dry_run=dry_run,
            )
        if action == "activate":
            name = str(arguments.get("name") or "").strip()
            if not name:
                return {"ok": False, "action": "activate", "error": "Missing required 'name'."}
            return activate_plugin(cfg, name, with_live_hosts=with_live_hosts, dry_run=dry_run)
        if action == "deactivate":
            name = str(arguments.get("name") or "").strip()
            if not name:
                return {"ok": False, "action": "deactivate", "error": "Missing required 'name'."}
            return deactivate_plugin(cfg, name, with_live_hosts=with_live_hosts, dry_run=dry_run)
        if action == "update":
            name_raw = arguments.get("name")
            return update_plugin(
                cfg,
                name=str(name_raw).strip() if name_raw else None,
                all_plugins=bool(arguments.get("all_plugins", False)),
                with_live_hosts=with_live_hosts,
                dry_run=dry_run,
            )
        if action == "uninstall":
            name = str(arguments.get("name") or "").strip()
            if not name:
                return {"ok": False, "action": "uninstall", "error": "Missing required 'name'."}
            return uninstall_plugin(
                cfg,
                name,
                purge_state=bool(arguments.get("purge_state", False)),
                with_live_hosts=with_live_hosts,
                dry_run=dry_run,
            )
        return {"ok": False, "error": f"Unsupported plugin_manage action: {action!r}"}

    def _tool_batteries_list(self, _arguments: dict[str, Any]) -> dict[str, Any]:
        enabled_set = set(self.config.enabled_batteries)
        catalog = _get_public_batteries(self.config)
        items = [
            {"id": battery_id, "enabled": battery_id in enabled_set}
            for battery_id in catalog
        ]
        return {
            "batteries": items,
            "total": len(items),
            "enabled_count": sum(1 for item in items if item["enabled"]),
        }

    def _tool_gate0_check(self, arguments: dict[str, Any]) -> dict[str, Any]:
        text = str(arguments.get("text", ""))
        allow_loopback = bool(arguments.get("allow_loopback", False))
        extra_rules: list[Any] = []
        for batch in self.registry.pm.hook.register_gate0_rules():
            if not batch:
                continue
            items = batch if isinstance(batch, (list, tuple)) else [batch]
            extra_rules.extend(rule for rule in items if rule is not None and not callable(rule))
        violations = scan_text(
            text,
            allow_loopback=allow_loopback,
            extra_rules=extra_rules or None,
        )
        serialized = [_serialize_value(v) for v in violations]
        return {
            "passed": len(serialized) == 0,
            "violation_count": len(serialized),
            "violations": serialized,
        }

    def _tool_compute_route(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return route_compute(
            str(arguments.get("workload", "general")),
            estimated_vram_gb=float(arguments.get("estimated_vram_gb", 0.0) or 0.0),
            cu_remaining=(
                float(arguments["cu_remaining"])
                if isinstance(arguments.get("cu_remaining"), (int, float))
                else None
            ),
            privacy_level=str(arguments.get("privacy_level", "public")),
            skip_network=True,
        )

    def _collect_skills(self) -> list[dict[str, Any]]:
        from tqr.cli.commands_extended import collect_all_skills_catalog

        return collect_all_skills_catalog(self.config, self.registry)

    def _tool_skill_list(self, _arguments: dict[str, Any]) -> dict[str, Any]:
        skills = self._collect_skills()
        return {"total": len(skills), "skills": skills}

    def _tool_skill_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        query = str(arguments.get("query", "")).strip().lower()
        skills = self._collect_skills()
        matches: list[dict[str, Any]] = []
        for item in skills:
            hay = f"{item['slug']} {item['pack']} {item['description']}".lower()
            hit = (not query) or (query in hay)
            if not hit and query:
                try:
                    raw = Path(str(item["path"])).read_text(encoding="utf-8", errors="replace")
                    hit = query in raw.lower()
                except OSError:
                    hit = False
            if hit:
                matches.append(item)
        return {"query": query, "total": len(matches), "skills": matches}

    def _tool_skill_show(self, arguments: dict[str, Any]) -> dict[str, Any]:
        slug = str(arguments.get("slug") or arguments.get("name") or "").strip().lower()
        for item in self._collect_skills():
            if str(item["slug"]).lower() == slug or str(item["relpath"]).lower().endswith(slug):
                content = Path(str(item["path"])).read_text(encoding="utf-8", errors="replace")
                return {"found": True, **item, "content": content}
        return {"found": False, "slug": slug, "error": f"Skill not found: {slug}"}

    def _tool_gateway_codecs(self, _arguments: dict[str, Any]) -> dict[str, Any]:
        return PackGateway(self.registry).snapshot()

    def _allowed_search_roots(self) -> list[Path]:
        src = getattr(self.config, "paths", self.config)
        roots: list[Any] = [
            getattr(src, "umbrella_src_dir", None),
            getattr(src, "core_dir", None),
            getattr(src, "packs_dir", None),
            getattr(src, "data_dir", None),
        ]
        return [Path(r) for r in roots if r is not None]

    def _resolve_search_root(self, raw_root: Any) -> Path:
        if isinstance(raw_root, str) and raw_root.strip():
            return Path(raw_root.strip())
        src = getattr(self.config, "paths", self.config)
        return Path(src.core_dir)

    def _tool_vault_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        query = str(arguments.get("query") or "").strip()
        index_id = arguments.get("index_id")
        limit = int(arguments.get("limit") or 20)
        svc = VaultMountService(config=self.config, registry=self.registry)
        if isinstance(index_id, str) and index_id.strip():
            return svc.search_index(index_id.strip(), query, limit=limit)
        return svc.search_all(query, limit=limit)

    def _tool_palace_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        query = str(arguments.get("query") or "").strip()
        corpora_raw = arguments.get("corpora")
        corpora = (
            [str(c).strip() for c in corpora_raw if str(c).strip()]
            if isinstance(corpora_raw, list)
            else None
        )
        limit = int(arguments.get("limit") or 20)
        svc = VaultMountService(config=self.config, registry=self.registry)
        graph = PalaceGraph.from_registry(self.registry, vault_service=svc)
        return graph.federated_search(query, corpora=corpora, limit=limit)

    def _tool_rg_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        query = str(arguments.get("query") or "").strip()
        target = self._resolve_search_root(arguments.get("root"))
        limit = int(arguments.get("limit") or 25)
        ci = bool(arguments.get("case_insensitive", True))
        return bounded_fast_search(
            query,
            target,
            allowed_roots=self._allowed_search_roots(),
            limit=limit,
            case_insensitive=ci,
        )

    def _tool_rga_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        query = str(arguments.get("query") or "").strip()
        target = self._resolve_search_root(arguments.get("root"))
        limit = int(arguments.get("limit") or 25)
        ci = bool(arguments.get("case_insensitive", True))
        return bounded_rga_search(
            query,
            target,
            allowed_roots=self._allowed_search_roots(),
            limit=limit,
            case_insensitive=ci,
        )

    def _tool_obs_monitor(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from tqr.observability.exporter import export_records
        from tqr.observability.services import check_all_services, repair_services, run_deep_doctor
        from tqr.observability.store import ObservabilityStore

        action = str(arguments.get("action") or "overview").strip().lower()
        store = ObservabilityStore(self.config.state_dir)

        if action == "overview":
            return store.overview()
        if action == "logs":
            rows = store.query_logs(
                level=arguments.get("level"),
                service=arguments.get("service"),
                component=arguments.get("component"),
                query=arguments.get("query"),
                trace_id=arguments.get("trace_id"),
                since=arguments.get("since"),
                limit=int(arguments.get("limit") or 50),
            )
            return {"total": len(rows), "logs": rows}
        if action == "record_log":
            msg = str(arguments.get("message") or "").strip()
            if not msg:
                return {"ok": False, "error": "Missing required 'message' for record_log."}
            rec = store.log_event(
                msg,
                level=str(arguments.get("level") or "INFO"),
                service=str(arguments.get("service") or "mcp-server"),
                component=str(arguments.get("component") or "obs_monitor"),
                trace_id=str(arguments.get("trace_id") or ""),
                event_code=str(arguments.get("event_code") or ""),
                context=arguments.get("context") if isinstance(arguments.get("context"), dict) else None,
            )
            return {"ok": True, "record": rec}
        if action == "log_stats":
            return store.log_stats()
        if action == "export_logs":
            rows = store.query_logs(
                level=arguments.get("level"),
                service=arguments.get("service"),
                query=arguments.get("query"),
                trace_id=arguments.get("trace_id"),
                since=arguments.get("since"),
                limit=int(arguments.get("limit") or 200),
            )
            return export_records(rows, fmt=str(arguments.get("format") or "json"), kind="logs")
        if action == "audit":
            rows = store.query_audit(
                actor=arguments.get("actor"),
                action=arguments.get("audit_action"),
                category=arguments.get("category"),
                outcome=arguments.get("outcome"),
                limit=int(arguments.get("limit") or 50),
            )
            return {"total": len(rows), "records": rows}
        if action == "audit_verify":
            return store.verify_audit_chain()
        if action == "export_audit":
            rows = store.query_audit(
                actor=arguments.get("actor"),
                action=arguments.get("audit_action"),
                category=arguments.get("category"),
                limit=int(arguments.get("limit") or 200),
                ascending=True,
            )
            return export_records(rows, fmt=str(arguments.get("format") or "json"), kind="audit")
        if action == "services":
            return check_all_services(
                self.config,
                self.registry,
                state_filter=arguments.get("state"),
                persist=bool(arguments.get("persist", True)),
            )
        if action == "repair":
            return repair_services(
                self.config,
                self.registry,
                service_id=arguments.get("service_id") or arguments.get("service"),
                repair_all=bool(arguments.get("repair_all", False)),
                dry_run=bool(arguments.get("dry_run", True)),
            )
        if action == "deep_doctor":
            return run_deep_doctor(
                self.config,
                self.registry,
                include_services=True,
                repair=bool(arguments.get("repair", False)),
                dry_run=bool(arguments.get("dry_run", True)),
            )
        return {"ok": False, "error": f"Unsupported obs_monitor action: {action!r}"}

    def _tool_evo_governor(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from tqr.evolution.homeostasis import (
            EvolutionStore,
            evaluate_homeostasis,
            export_evolution_report,
            inspect_tinbergen,
            simulate_candidate_evolution,
        )

        action = str(arguments.get("action") or "status").strip().lower()
        if action == "status":
            return evaluate_homeostasis(
                self.config,
                self.registry,
                persist=bool(arguments.get("persist", True)),
            )
        if action == "simulate":
            target = str(arguments.get("target") or arguments.get("source") or "").strip()
            if not target:
                return {"allowed": False, "error": "Missing required 'target' or 'source' for simulate."}
            return simulate_candidate_evolution(
                target,
                self.config,
                registry=self.registry,
                max_shock_index=float(arguments.get("max_shock_index", 0.25)),
                allow_saltation=bool(arguments.get("allow_saltation", False)),
            )
        if action == "epistasis":
            return dict(evaluate_homeostasis(self.config, self.registry, persist=False)["epistasis"])
        if action == "tinbergen":
            target = str(arguments.get("target") or arguments.get("component_id") or "core").strip()
            return inspect_tinbergen(target, self.config, self.registry)
        if action == "lineage":
            store = EvolutionStore(self.config.state_dir)
            comp = arguments.get("component_id") or arguments.get("target")
            limit = int(arguments.get("limit") or 50)
            rows = store.list_lineage(component_id=str(comp) if comp else None, limit=limit)
            events = store.list_epistasis_events(limit=limit, candidate_id=str(comp) if comp else None)
            return {
                "component_id": comp,
                "lineage": rows,
                "epistasis_events": events,
                "total": len(rows),
                "stats": store.stats(),
            }
        if action == "export":
            fmt = str(arguments.get("format") or "json")
            content, content_type, ext = export_evolution_report(
                self.config, fmt=fmt, registry=self.registry
            )
            return {
                "ok": True,
                "format": fmt,
                "content_type": content_type,
                "extension": ext,
                "content": content,
            }
        return {"ok": False, "error": f"Unsupported evo_governor action: {action!r}"}

    async def handle_jsonrpc(
        self,
        payload: Any,
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Process a single or batch JSON-RPC 2.0 request."""
        if isinstance(payload, list):
            if not payload:
                return _jsonrpc_error(None, -32600, "Invalid Request: empty batch.")
            responses: list[dict[str, Any]] = []
            for item in payload:
                if not isinstance(item, dict):
                    responses.append(_jsonrpc_error(None, -32600, "Invalid Request item."))
                    continue
                res = await self._handle_single(item)
                if res is not None:
                    responses.append(res)
            return responses if responses else None
        if not isinstance(payload, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")
        return await self._handle_single(payload)

    async def _handle_initialize(
        self, req_id: Any, is_notification: bool, params: dict[str, Any]
    ) -> dict[str, Any] | None:
        client_version = params.get("protocolVersion")
        negotiated = (
            str(client_version)
            if isinstance(client_version, str) and client_version
            else MCP_PROTOCOL_VERSION
        )
        result = {
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"listChanged": False},
            },
            "serverInfo": {"name": self.server_name, "version": __version__},
        }
        return None if is_notification else _jsonrpc_result(req_id, result)

    async def _handle_tools_call(
        self, req_id: Any, is_notification: bool, params: dict[str, Any]
    ) -> dict[str, Any] | None:
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return None if is_notification else _jsonrpc_error(
                req_id, -32602, "Missing required parameter: name."
            )
        tool = self._tools.get(tool_name)
        if tool is None:
            return None if is_notification else _jsonrpc_error(
                req_id, -32602, f"Unknown tool: {tool_name}"
            )
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return None if is_notification else _jsonrpc_error(
                req_id, -32602, "Tool arguments must be an object."
            )
        t0 = time.perf_counter()
        is_err = False
        try:
            raw_out = tool.handler(arguments)
            if inspect.isawaitable(raw_out):
                raw_out = await raw_out
            normalized = _serialize_value(raw_out)
            result: dict[str, Any] = {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(normalized, ensure_ascii=True, indent=2),
                    }
                ],
                "structuredContent": normalized,
                "isError": False,
            }
        except Exception as exc:
            is_err = True
            result = {
                "content": [{"type": "text", "text": f"Tool execution error: {exc}"}],
                "isError": True,
            }
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        with contextlib.suppress(Exception):
            from tqr.observability.store import emit_runtime_log

            emit_runtime_log(
                self.config,
                f"MCP tool call {tool_name} ({'error' if is_err else 'ok'})",
                level="ERROR" if is_err else "INFO",
                service="mcp-server",
                component=tool_name,
                event_code="MCP_TOOL_CALL",
                duration_ms=elapsed_ms,
                context={"tool": tool_name, "is_error": is_err},
            )
        return None if is_notification else _jsonrpc_result(req_id, result)

    async def _handle_resources_read(
        self, req_id: Any, is_notification: bool, params: dict[str, Any]
    ) -> dict[str, Any] | None:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            return None if is_notification else _jsonrpc_error(
                req_id, -32602, "Missing required parameter: uri."
            )
        resource = self._resources.get(uri.strip())
        if resource is None:
            return None if is_notification else _jsonrpc_error(
                req_id, -32002, f"Resource not found: {uri}"
            )
        try:
            raw_data: Any = resource.reader() if callable(resource.reader) else {}
            if inspect.isawaitable(raw_data):
                raw_data = await raw_data
            if isinstance(raw_data, str) and resource.mime_type != "application/json":
                text_payload = raw_data
            else:
                normalized_data = _serialize_value(raw_data)
                text_payload = json.dumps(normalized_data, ensure_ascii=True, indent=2)
            result = {
                "contents": [
                    {
                        "uri": resource.uri,
                        "mimeType": resource.mime_type,
                        "text": text_payload,
                    }
                ]
            }
        except Exception as exc:
            return None if is_notification else _jsonrpc_error(
                req_id, -32603, f"Resource read error ({uri}): {exc}"
            )
        return None if is_notification else _jsonrpc_result(req_id, result)

    async def _handle_single(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        is_notification = "id" not in request
        if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            return _jsonrpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request envelope.")

        method = request["method"]
        params = request.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return None if is_notification else _jsonrpc_error(
                req_id, -32602, "Invalid params: expected JSON object."
            )

        if method in {"notifications/initialized", "ping"}:
            return None if is_notification else _jsonrpc_result(req_id, {})
        if method == "tools/list":
            return None if is_notification else _jsonrpc_result(req_id, {"tools": self.list_tools()})
        if method == "resources/list":
            return None if is_notification else _jsonrpc_result(
                req_id, {"resources": self.list_resources()}
            )
        async_handlers = {
            "initialize": self._handle_initialize,
            "tools/call": self._handle_tools_call,
            "resources/read": self._handle_resources_read,
        }
        handler = async_handlers.get(method)
        if handler is not None:
            return await handler(req_id, is_notification, params)

        return None if is_notification else _jsonrpc_error(
            req_id, -32601, f"Method not found: {method}"
        )


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def create_mcp_server(
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
    *,
    profile: str = "full",
    shortlist: bool = False,
) -> McpServer:
    """Factory creating a configured Composable MCP Server."""
    return McpServer(
        config=config,
        registry=registry,
        profile=profile,
        shortlist=shortlist,
    )


async def _serve_stdio_async(
    server: McpServer,
    stdin: TextIO,
    stdout: TextIO,
) -> int:
    """Process newline-delimited JSON-RPC 2.0 requests from stdin to stdout."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            stdout.write(json.dumps(err, ensure_ascii=True) + "\n")
            stdout.flush()
            continue
        response = await server.handle_jsonrpc(payload)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=True) + "\n")
            stdout.flush()
    return 0


def serve_stdio(
    server: McpServer,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the MCP JSON-RPC 2.0 server synchronously over stdio streams."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    return asyncio.run(_serve_stdio_async(server, in_stream, out_stream))


def build_mcp_parser() -> argparse.ArgumentParser:
    """Build argument parser for `tqr-mcp`."""
    parser = argparse.ArgumentParser(
        prog="tqr-mcp",
        description="Run the composable white-label JSON-RPC 2.0 MCP server.",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="Optional flat XDG configuration directory override.",
    )
    parser.add_argument(
        "--profile",
        choices=list(VALID_MCP_PROFILES),
        default="full",
        help="MCP tool surface profile (full, triad, or minimal).",
    )
    parser.add_argument(
        "--shortlist",
        action="store_true",
        help="Expose compact high-signal tool shortlist in tools/list.",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print discovered core and pack MCP tools as JSON and exit.",
    )
    parser.add_argument(
        "--list-resources",
        action="store_true",
        help="Print discovered core and pack MCP resources as JSON and exit.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
) -> int:
    """CLI entrypoint for `tqr-mcp` and `tqr mcp`."""
    parser = build_mcp_parser()
    args = parser.parse_args(argv)
    resolved_config = (
        config if config is not None else load_config(config_dir=args.config_dir)
    )
    server = create_mcp_server(
        config=resolved_config,
        registry=registry,
        profile=str(args.profile),
        shortlist=bool(args.shortlist),
    )
    out_stream = stdout if stdout is not None else sys.stdout

    if args.list_tools:
        out_stream.write(
            json.dumps(
                {
                    "server": server.server_name,
                    "profile": server.profile,
                    "shortlist": server.shortlist,
                    "tools": server.list_tools(),
                },
                ensure_ascii=True,
                indent=2,
            )
            + "\n"
        )
        return 0

    if args.list_resources:
        out_stream.write(
            json.dumps(
                {
                    "server": server.server_name,
                    "resources": server.list_resources(),
                },
                ensure_ascii=True,
                indent=2,
            )
            + "\n"
        )
        return 0

    return serve_stdio(server, stdin=stdin, stdout=out_stream)


if __name__ == "__main__":
    raise SystemExit(main())
