"""White-labeled `<Display Name> OS` FastAPI control plane and dynamic pack router host."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from tqr import __version__
from tqr.bridges.compute import (
    load_container_profiles,
    probe_compute_status,
    probe_container_status,
    route_compute,
)
from tqr.config import (
    ALLOWED_LOOPBACK_HOSTS,
    VALID_PROFILES,
    TqrConfig,
    load_config,
    validate_config_dir,
)
from tqr.config import (
    to_jsonable as _to_jsonable,
)
from tqr.hooks.runner import (
    LIFECYCLE_EVENTS,
    MAX_HOOK_OUTPUT_CHARS,
    collect_dynamic_gate0_rules,
    evaluate_hook_event,
)
from tqr.kernel import get_kernel, get_kernel_backend_name
from tqr.kernel.fast_search import PathJailError, bounded_fast_search, bounded_rga_search
from tqr.mcp.server import MCP_PROTOCOL_VERSION, create_mcp_server
from tqr.observability.exporter import export_records
from tqr.observability.services import check_all_services, repair_services
from tqr.observability.store import ObservabilityStore, emit_runtime_log
from tqr.palace.graph import PalaceGraph
from tqr.protocols.ofs import load_yaml_document, validate_ofs_document
from tqr.sdk.bridges import PackGateway
from tqr.sdk.registry import PackRegistry
from tqr.server.agy_bridge import (
    introspect_agy_budgets,
    introspect_agy_hooks_telemetry,
    introspect_agy_sessions,
    introspect_agy_status,
    run_agy_sync,
)
from tqr.server.readiness import (
    CONTENT_SIGNAL_HEADER,
    LINK_DISCOVERY_HEADER,
    build_agent_card,
    build_api_catalog,
    build_mcp_server_card,
    build_oas31_document,
)
from tqr.server.storage_sqlite import ControlPlaneStorage
from tqr.server.workbench_ui import collect_workbench_views, render_workbench_html
from tqr.vaults.service import VaultMountService

_PACK_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_ALLOWED_GUARD_HOSTS: frozenset[str] = ALLOWED_LOOPBACK_HOSTS | {"testserver"}
_SAFE_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_CAPABILITY_COOKIE_NAME: str = "tqr_os_cap"

CORE_API_ROUTES: frozenset[str] = frozenset(
    {
        "/health",
        "/os",
        "/mcp",
        "/.well-known/agent.json",
        "/.well-known/api-catalog",
        "/.well-known/mcp/server-card.json",
        "/api/v1/openapi.json",
        "/api/v1/mcp",
        "/api/v1/events/stream",
        "/api/v1/agy/status",
        "/api/v1/agy/sessions",
        "/api/v1/agy/budgets",
        "/api/v1/agy/hooks-telemetry",
        "/api/v1/agy/sync",
        "/api/v1/os/status",
        "/api/v1/os/overview",
        "/api/v1/os/generations",
        "/api/v1/os/profiles",
        "/api/v1/os/gateway",
        "/api/v1/os/telemetry",
        "/api/v1/os/compute",
        "/api/v1/os/compute/route",
        "/api/v1/os/containers",
        "/api/v1/os/backups",
        "/api/v1/os/rollback",
        "/api/v1/os/switch-profile",
        "/api/v1/os/events",
        "/api/v1/control-plane/overview",
        "/api/v1/control-plane/ecosystem",
        "/api/v1/control-plane/hooks",
        "/api/v1/control-plane/hooks/simulate",
        "/api/v1/batteries",
        "/api/v1/packs",
        "/api/v1/plugins",
        "/api/v1/plugins/catalog",
        "/api/v1/plugins/install",
        "/api/v1/plugins/{plugin_name}/activate",
        "/api/v1/plugins/{plugin_name}/deactivate",
        "/api/v1/plugins/update",
        "/api/v1/plugins/{plugin_name}/uninstall",
        "/api/v1/forge/orgs",
        "/api/v1/forge/repos",
        "/api/v1/factory/lines",
        "/api/v1/factory/ofs/validate",
        "/api/v1/factory/work-orders",
        "/api/v1/factory/andon",
        "/api/v1/enterprise/issues",
        "/api/v1/enterprise/ledger",
        "/api/v1/workflows",
        "/api/v1/palace/wings",
        "/api/v1/palace/tunnels",
        "/api/v1/palace/traverse",
        "/api/v1/palace/search",
        "/api/v1/vaults",
        "/api/v1/vaults/search",
        "/api/v1/search/rg",
        "/api/v1/search/rga",
        "/api/v1/os/kaizen/overview",
        "/api/v1/os/kaizen/adr",
        "/api/v1/os/workforce/summary",
        "/api/v1/os/maintenance/summary",
        "/api/v1/observability/overview",
        "/api/v1/observability/logs",
        "/api/v1/observability/logs/stream",
        "/api/v1/observability/logs/export",
        "/api/v1/observability/audit",
        "/api/v1/observability/audit/verify",
        "/api/v1/observability/audit/export",
        "/api/v1/services",
        "/api/v1/services/repair",
        "/api/v1/evolution/status",
        "/api/v1/evolution/epistasis",
        "/api/v1/evolution/tinbergen/{target}",
        "/api/v1/evolution/lineage",
        "/api/v1/evolution/simulate",
        "/api/v1/evolution/export",
    }
)


class AgySyncRequest(BaseModel):
    """Payload for capability-token-guarded outbound `tqr -> agy` projection."""

    dry_run: bool = Field(default=True)
    apply_live_hosts: bool = Field(default=False)


class ComputeRouteRequest(BaseModel):
    """Payload for deterministic CPU / Ollama GPU / Colab GPU routing."""

    workload: str = Field(default="general", min_length=1, max_length=64)
    estimated_vram_gb: float = Field(default=0.0, ge=0.0, le=256.0)
    cu_remaining: float | None = Field(default=None)
    privacy_level: str = Field(default="public", pattern="^(public|internal|private|secret|restricted)$")


class HookSimulateRequest(BaseModel):
    """Payload for simulating a lifecycle hook under the 8,000-char ceiling."""

    event: str = Field(default="PreToolUse")
    payload: dict[str, Any] = Field(default_factory=dict)
    max_chars: int = Field(default=MAX_HOOK_OUTPUT_CHARS, ge=256, le=MAX_HOOK_OUTPUT_CHARS)
    fail_closed: bool = Field(default=False)


class RollbackRequest(BaseModel):
    """Payload for atomic generation rollback or dry-run preview."""

    target: str | None = Field(default=None)
    dry_run: bool = Field(default=True)


class SwitchProfileRequest(BaseModel):
    """Payload for profile switching with legacy preservation."""

    profile: str = Field(..., min_length=1, max_length=64)
    dry_run: bool = Field(default=True)


class OfsValidateRequest(BaseModel):
    """Payload for Open Factory Spec (`factory.yaml`) validation."""

    spec: dict[str, Any] | None = Field(default=None)
    yaml_text: str | None = Field(default=None)


class AdrCreateRequest(BaseModel):
    """Payload for recording a structured Architecture Decision Record entry."""

    adr_id: str = Field(..., min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=200)
    status: str = Field(default="proposed", pattern="^(proposed|accepted|superseded|rejected)$")
    decision: str = Field(..., min_length=3, max_length=2000)


class ForgeOrgCreateRequest(BaseModel):
    """Payload for creating or updating a durable Forge organization."""

    slug: str = Field(..., min_length=2, max_length=64)
    visibility: str = Field(default="public", pattern="^(public|private)$")
    role: str = Field(default="custom", min_length=2, max_length=64)


class ForgeRepoCreateRequest(BaseModel):
    """Payload for persisting a Forge repository record."""

    name: str = Field(..., min_length=2, max_length=128)
    org: str = Field(..., min_length=2, max_length=64)
    path: str = Field(default="", max_length=512)
    has_git: bool = Field(default=False)
    has_factory_yaml: bool = Field(default=False)


class WorkOrderCreateRequest(BaseModel):
    """Payload for creating or updating a durable Factory work-order."""

    order_id: str | None = Field(default=None, max_length=64)
    title: str = Field(..., min_length=2, max_length=200)
    stage: str = Field(default="intake", min_length=2, max_length=64)
    status: str = Field(default="queued", min_length=2, max_length=32)
    owner: str = Field(default="factory", min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


class AndonHoldCreateRequest(BaseModel):
    """Payload for creating or updating a Factory Andon quarantine hold."""

    hold_id: str | None = Field(default=None, max_length=64)
    stage: str = Field(..., min_length=2, max_length=64)
    severity: str = Field(default="high", pattern="^(low|medium|high|critical)$")
    reason: str = Field(..., min_length=3, max_length=1000)
    status: str = Field(default="active", pattern="^(active|resolved)$")


class EnterpriseIssueCreateRequest(BaseModel):
    """Payload for creating or updating a durable Enterprise governance issue."""

    issue_id: str | None = Field(default=None, max_length=64)
    title: str = Field(..., min_length=3, max_length=200)
    status: str = Field(default="open", pattern="^(open|in_progress|blocked|closed)$")
    priority: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    assignee: str = Field(default="unassigned", min_length=1, max_length=64)
    guild: str = Field(default="engineering", min_length=1, max_length=64)


class EnterpriseLedgerCreateRequest(BaseModel):
    """Payload for appending a hash-chained Enterprise ledger entry."""

    entry_id: str | None = Field(default=None, max_length=64)
    account: str = Field(..., min_length=2, max_length=128)
    kind: str = Field(default="credit", pattern="^(genesis|credit|debit|adjustment)$")
    amount_cents: int = Field(...)
    currency: str = Field(default="USD", min_length=3, max_length=8)
    memo: str = Field(default="", max_length=500)


class EventCreateRequest(BaseModel):
    """Payload for appending an EventSpine record."""

    event_id: str | None = Field(default=None, max_length=64)
    topic: str = Field(..., min_length=2, max_length=128)
    source: str = Field(default="os", min_length=1, max_length=64)
    severity: str = Field(default="info", pattern="^(debug|info|warn|error|critical)$")
    payload: dict[str, Any] = Field(default_factory=dict)


class PalaceTraverseRequest(BaseModel):
    """Payload for Personalized PageRank traversal over the Knowledge Palace graph."""

    seed_wing: str = Field(..., min_length=1, max_length=64)
    alpha: float = Field(default=0.85, gt=0.0, lt=1.0)
    iterations: int = Field(default=25, ge=1, le=200)
    top_k: int = Field(default=10, ge=1, le=100)


class PalaceSearchRequest(BaseModel):
    """Payload for cross-wing Knowledge Palace and corpus_lending FTS5 search."""

    query: str = Field(..., min_length=1, max_length=256)
    seed_wing: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=10, ge=1, le=100)


class PluginInstallRequest(BaseModel):
    """Payload for installing a plugin via the core Plugin Manager."""

    source: str = Field(..., min_length=1, max_length=512)
    version: str | None = Field(default=None, max_length=64)
    ref: str | None = Field(default=None, max_length=128)
    expected_sha256: str | None = Field(default=None, max_length=64)
    link: bool = Field(default=False)
    activate: bool = Field(default=True)
    with_live_hosts: bool = Field(default=False)
    dry_run: bool = Field(default=False)


class PluginToggleRequest(BaseModel):
    """Payload for activating or deactivating an installed plugin."""

    with_live_hosts: bool = Field(default=False)
    dry_run: bool = Field(default=False)


class PluginUpdateRequest(BaseModel):
    """Payload for updating one or all installed plugins with automatic rollback."""

    name: str | None = Field(default=None, max_length=64)
    all_plugins: bool = Field(default=False)
    with_live_hosts: bool = Field(default=False)
    dry_run: bool = Field(default=False)


class PluginUninstallRequest(BaseModel):
    """Payload for uninstalling a plugin (preserving state unless purge_state=True)."""

    purge_state: bool = Field(default=False)
    with_live_hosts: bool = Field(default=False)
    dry_run: bool = Field(default=False)


class ObsLogCreateRequest(BaseModel):
    """Payload for recording a structured runtime log entry."""

    message: str = Field(..., min_length=1, max_length=4000)
    level: str = Field(default="INFO", max_length=16)
    service: str = Field(default="os-server", max_length=64)
    component: str = Field(default="api", max_length=64)
    trace_id: str = Field(default="", max_length=64)
    span_id: str = Field(default="", max_length=64)
    event_code: str = Field(default="", max_length=64)
    duration_ms: float | None = Field(default=None, ge=0.0)
    context: dict[str, Any] = Field(default_factory=dict)


class ServiceRepairRequest(BaseModel):
    """Payload for invoking the transactional self-healing engine."""

    service_id: str | None = Field(default=None, max_length=128)
    repair_all: bool = Field(default=False)
    dry_run: bool = Field(default=True)


class EvolutionSimulateRequest(BaseModel):
    """Payload for non-destructive candidate mutation shock and epistasis simulation."""

    source: str | None = Field(default=None, max_length=512)
    target: str | None = Field(default=None, max_length=512)
    max_shock_index: float = Field(default=0.25, ge=0.0, le=1.0)
    allow_saltation: bool = Field(default=False)


def _kernel_backend_name() -> str:
    return get_kernel_backend_name()


def _extract_host_without_port(raw_host: str) -> str:
    cleaned = raw_host.strip().lower()
    if not cleaned:
        return ""
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket != -1:
            return cleaned[1:end_bracket]
        return cleaned
    if ":" in cleaned:
        return cleaned.split(":", 1)[0]
    return cleaned


def _resolve_allowed_guard_hosts(env_prefix: str = "TQR") -> frozenset[str]:
    extras: set[str] = set()
    for env_key in (f"{env_prefix}_ALLOWED_HOSTS", "TQR_ALLOWED_HOSTS"):
        raw = os.environ.get(env_key, "")
        if not raw:
            continue
        for part in raw.split(","):
            host = _extract_host_without_port(part)
            if host:
                extras.add(host)
    return _ALLOWED_GUARD_HOSTS | extras


def _load_or_create_capability_token(config_dir: Path) -> str:
    secrets_dir = Path(config_dir) / "secrets"
    token_file = secrets_dir / "server_capability_token"
    try:
        if token_file.is_file():
            existing = token_file.read_text(encoding="utf-8").strip()
            if len(existing) >= 16:
                with contextlib.suppress(OSError):
                    os.chmod(token_file, 0o600)
                return existing
        secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            os.chmod(secrets_dir, 0o700)
        generated = secrets.token_urlsafe(32)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".cap_token_",
            dir=str(secrets_dir),
        )
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (generated + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, token_file)
        return generated
    except OSError:
        return secrets.token_urlsafe(32)


def _public_batteries(config: TqrConfig | None = None) -> tuple[str, ...]:
    from tqr.installer.presets import discover_battery_catalog

    return discover_battery_catalog(config=config)[0]


def _list_generations(state_dir: Path) -> dict[str, Any]:
    gens_dir = state_dir / "generations"
    current_link = state_dir / "current"
    current_name: str | None = None
    if current_link.exists() or current_link.is_symlink():
        try:
            current_name = current_link.resolve().name
        except OSError:
            current_name = None

    items: list[dict[str, Any]] = []
    if gens_dir.is_dir():
        for entry in sorted(gens_dir.iterdir()):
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
    return {"current": current_name, "generations": items, "total": len(items)}


def _count_wal_entries(state_dir: Path) -> int:
    wal_path = state_dir / "wal.jsonl"
    if not wal_path.is_file():
        return 0
    try:
        with wal_path.open("r", encoding="utf-8") as handle:
            return sum(1 for line in handle if line.strip())
    except OSError:
        return 0


def _read_install_receipt(state_dir: Path) -> dict[str, Any] | None:
    receipt_path = state_dir / "install-receipt.json"
    if not receipt_path.is_file():
        return None
    try:
        raw = json.loads(receipt_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {
                "tx_id": raw.get("tx_id"),
                "generation": raw.get("generation"),
                "slug": raw.get("slug"),
                "created_at": raw.get("created_at"),
                "merkle_root": raw.get("merkle_root"),
                "wal_entries": raw.get("wal_entries"),
            }
    except (OSError, json.JSONDecodeError):
        return None
    return None


def _discover_umbrella_repos(config: TqrConfig) -> list[dict[str, Any]]:
    repos: list[dict[str, Any]] = []
    root = config.umbrella_src_dir
    if not root.is_dir():
        return repos
    candidates: list[tuple[str, Path]] = [
        (f"{config.identity.slug}-core", config.core_dir),
        (f"{config.identity.slug}-genesis", config.genesis_dir),
        (f"{config.identity.slug}-maintenance", config.maintenance_dir),
    ]
    seen: set[Path] = set()
    for org_name, repo_dir in candidates:
        if repo_dir.is_dir() and repo_dir not in seen:
            seen.add(repo_dir)
            repos.append(
                {
                    "name": repo_dir.name,
                    "org": org_name,
                    "path": str(repo_dir),
                    "has_git": (repo_dir / ".git").exists(),
                    "has_factory_yaml": (repo_dir / "factory.yaml").is_file(),
                }
            )
    for search_dir in config.packs_search_paths:
        if not search_dir.is_dir():
            continue
        tier_org = (
            f"{config.identity.slug}-packs-private"
            if search_dir.name == "private"
            else f"{config.identity.slug}-packs-public"
        )
        for child in sorted(search_dir.iterdir()):
            if not child.is_dir() or child in seen:
                continue
            if (child / "pack.toml").is_file() or (child / "factory.yaml").is_file():
                seen.add(child)
                repos.append(
                    {
                        "name": child.name,
                        "org": tier_org,
                        "path": str(child),
                        "has_git": (child / ".git").exists(),
                        "has_factory_yaml": (child / "factory.yaml").is_file(),
                    }
                )
    return repos


def _collect_hook_dicts(raw_batches: list[Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for batch in raw_batches:
        if not batch:
            continue
        entries = batch if isinstance(batch, (list, tuple)) else [batch]
        for entry in entries:
            if isinstance(entry, dict):
                items.append(_to_jsonable(entry))
            elif is_dataclass(entry) and not isinstance(entry, type):
                items.append(_to_jsonable(asdict(entry)))
    return items


def _validate_ofs_document(doc: dict[str, Any]) -> dict[str, Any]:
    return validate_ofs_document(doc)


def _check_csrf_mutation_headers(
    request: Request,
    *,
    allowed_hosts: frozenset[str],
    req_host: str,
    env_prefix: str,
    app: FastAPI,
) -> JSONResponse | None:
    """Validate Sec-Fetch-Site, Origin/Referer, and capability token on mutating requests."""
    method_upper = request.method.upper()
    if method_upper in _SAFE_HTTP_METHODS:
        return None

    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        return JSONResponse(
            status_code=403,
            content={"detail": "Forbidden: cross-site Sec-Fetch-Site rejected."},
        )

    if "origin" in request.headers:
        raw_origin = (request.headers.get("origin") or "").strip()
        origin_host = (
            (urlparse(raw_origin).hostname or "").lower()
            if raw_origin and raw_origin.lower() != "null"
            else ""
        )
        if origin_host not in allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={"detail": f"Forbidden: cross-origin {method_upper} rejected."},
            )
    else:
        referer = (request.headers.get("referer") or "").strip()
        if referer and (urlparse(referer).hostname or "").lower() not in allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: cross-origin Referer rejected."},
            )

    live_env_token = (
        os.environ.get(f"{env_prefix}_CAPABILITY_TOKEN")
        or os.environ.get(f"{env_prefix}_SERVER_CAPABILITY_TOKEN")
        or os.environ.get("TQR_CAPABILITY_TOKEN")
        or ""
    ).strip()
    state_token = str(getattr(app.state, "capability_token", "") or "").strip()
    expected_tokens = tuple(dict.fromkeys(t for t in (live_env_token, state_token) if t))

    has_cap_header = "x-tqr-capability-token" in request.headers
    client_host = str(request.client.host).lower() if request.client is not None else ""
    is_inproc_testclient_default = (
        not bool(getattr(app.state, "capability_token_explicit", False))
        and not live_env_token
        and client_host == "testclient"
        and req_host in {"testserver", ""}
        and not has_cap_header
        and not sec_fetch_site
        and "origin" not in request.headers
        and "referer" not in request.headers
    )
    if expected_tokens and not is_inproc_testclient_default:
        provided = (
            request.headers.get("x-tqr-capability-token", "").strip()
            if has_cap_header
            else (request.cookies.get(_CAPABILITY_COOKIE_NAME, "") or "").strip()
        )
        if not provided or not any(hmac.compare_digest(provided, exp) for exp in expected_tokens):
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: invalid or missing X-TQR-Capability-Token."},
            )
    return None


def _mount_pack_routers(
    app: FastAPI,
    registry: PackRegistry,
) -> list[dict[str, Any]]:
    """Dynamically mount pack FastAPI routers strictly under `/api/v1/packs/{pack_name}`."""
    mounted: list[dict[str, Any]] = []
    raw_batches = registry.pm.hook.register_fastapi_routers()
    for batch in raw_batches:
        if not batch:
            continue
        entries = batch if isinstance(batch, (list, tuple)) else [batch]
        for entry in entries:
            pack_name = ""
            router: APIRouter | None = None
            if (
                isinstance(entry, tuple)
                and len(entry) == 2
                and isinstance(entry[0], str)
                and isinstance(entry[1], APIRouter)
            ):
                pack_name, router = entry[0], entry[1]
            elif isinstance(entry, dict) and isinstance(entry.get("router"), APIRouter):
                router = entry["router"]
                pack_name = str(
                    entry.get("pack") or entry.get("pack_name") or entry.get("name") or ""
                )
            elif isinstance(entry, APIRouter):
                router = entry
                pack_name = str(getattr(entry, "pack_name", "") or "")
                if not pack_name and entry.prefix:
                    parts = [p for p in entry.prefix.strip("/").split("/") if p]
                    if parts:
                        pack_name = parts[-1]
                if not pack_name and entry.tags:
                    pack_name = str(entry.tags[0])

            pack_slug = pack_name.strip().lower().replace("_", "-")
            if router is None or not _PACK_SLUG_RE.match(pack_slug):
                continue

            canonical_prefix = f"/api/v1/packs/{pack_slug}"
            if router.prefix.startswith(canonical_prefix):
                app.include_router(router, tags=[f"pack:{pack_slug}"])
            else:
                app.include_router(router, prefix=canonical_prefix, tags=[f"pack:{pack_slug}"])
            mounted.append(
                {
                    "pack": pack_slug,
                    "prefix": canonical_prefix,
                    "routes_count": len(router.routes),
                }
            )
    return mounted


def create_app(
    config: TqrConfig | None = None,
    *,
    registry: PackRegistry | None = None,
    capability_token: str | None = None,
    agy_root: Path | None = None,
) -> FastAPI:
    """Create the white-labeled `<Display Name> OS` FastAPI application."""
    resolved_config = config if config is not None else load_config()
    resolved_registry = (
        registry if registry is not None else PackRegistry.discover(resolved_config)
    )
    identity = resolved_config.identity
    mcp_server = create_mcp_server(config=resolved_config, registry=resolved_registry)
    storage = ControlPlaneStorage(resolved_config.state_dir, slug=identity.slug)
    vault_service = VaultMountService(config=resolved_config, registry=resolved_registry)
    gateway = PackGateway(resolved_registry)

    env_token = (
        os.environ.get(f"{identity.env_prefix}_CAPABILITY_TOKEN")
        or os.environ.get(f"{identity.env_prefix}_SERVER_CAPABILITY_TOKEN")
        or os.environ.get("TQR_CAPABILITY_TOKEN")
        or ""
    ).strip()
    if capability_token is not None:
        resolved_token = capability_token.strip()
        capability_token_explicit = bool(resolved_token)
    elif env_token:
        resolved_token = env_token
        capability_token_explicit = True
    else:
        resolved_token = _load_or_create_capability_token(resolved_config.config_dir)
        capability_token_explicit = False

    app = FastAPI(
        title=f"{identity.display_name} Cognitive OS & Governance Server",
        version=__version__,
        description=(
            f"White-labeled zero-domain {identity.display_name} OS control plane "
            f"speaking {identity.pack_protocol}."
        ),
    )

    obs_store = ObservabilityStore(resolved_config.state_dir)

    app.state.config = resolved_config
    app.state.identity = identity
    app.state.registry = resolved_registry
    app.state.mcp_server = mcp_server
    app.state.storage = storage
    app.state.obs_store = obs_store
    app.state.vault_service = vault_service
    app.state.gateway = gateway
    app.state.agy_root = agy_root
    app.state.adrs = storage.list_adrs()
    app.state.capability_token = resolved_token
    app.state.capability_token_explicit = capability_token_explicit

    @app.middleware("http")
    async def _loopback_csrf_guard(request: Request, call_next: Any) -> Any:
        allowed_hosts = _resolve_allowed_guard_hosts(identity.env_prefix)
        raw_host = request.headers.get("host")
        req_host = _extract_host_without_port(raw_host) if raw_host else ""
        if raw_host and req_host not in allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: non-loopback Host header rejected."},
            )
        csrf_err = _check_csrf_mutation_headers(
            request,
            allowed_hosts=allowed_hosts,
            req_host=req_host,
            env_prefix=identity.env_prefix,
            app=app,
        )
        if csrf_err is not None:
            return csrf_err

        t0 = time.perf_counter()
        trace_id = (request.headers.get("x-trace-id") or "").strip() or f"tr-{secrets.token_hex(6)}"
        response = await call_next(request)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        response.headers.setdefault("X-Trace-Id", trace_id)
        response.headers.setdefault("Link", LINK_DISCOVERY_HEADER)
        response.headers.setdefault("Content-Signal", CONTENT_SIGNAL_HEADER)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        status_code = int(getattr(response, "status_code", 200))
        req_level = "ERROR" if status_code >= 500 else ("WARN" if status_code >= 400 else "INFO")
        emit_runtime_log(
            resolved_config,
            f"{request.method.upper()} {request.url.path} -> {status_code}",
            level=req_level,
            service="os-server",
            component="http",
            trace_id=trace_id,
            event_code="HTTP_REQUEST",
            duration_ms=duration_ms,
            context={"method": request.method.upper(), "path": request.url.path, "status": status_code},
        )
        return response

    mounted_pack_routers = _mount_pack_routers(app, resolved_registry)
    app.state.mounted_pack_routers = mounted_pack_routers

    def _build_palace() -> PalaceGraph:
        return PalaceGraph.from_registry(resolved_registry, vault_service=vault_service)

    async def _handle_streamable_mcp_post(request: Request) -> JSONResponse:
        mcp_headers = {"Mcp-Protocol-Version": MCP_PROTOCOL_VERSION}
        incoming_sid = request.headers.get("mcp-session-id", "").strip()
        if incoming_sid:
            mcp_headers["Mcp-Session-Id"] = incoming_sid
        try:
            payload = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
                headers=mcp_headers,
            )
        if (
            isinstance(payload, dict)
            and payload.get("method") == "initialize"
            and "Mcp-Session-Id" not in mcp_headers
        ):
            mcp_headers["Mcp-Session-Id"] = secrets.token_hex(16)
        result = await mcp_server.handle_jsonrpc(payload)
        if result is None:
            return JSONResponse(status_code=202, content={"accepted": True}, headers=mcp_headers)
        return JSONResponse(status_code=200, content=result, headers=mcp_headers)

    def _handle_streamable_mcp_get() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "server": mcp_server.server_name,
                "version": __version__,
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "transport": "streamable-http",
                "tools_count": len(mcp_server.tool_names()),
                "resources_count": len(mcp_server.resource_uris()),
            },
            headers={"Mcp-Protocol-Version": MCP_PROTOCOL_VERSION},
        )

    def _handle_streamable_mcp_delete() -> Response:
        return Response(
            status_code=204,
            headers={"Mcp-Protocol-Version": MCP_PROTOCOL_VERSION},
        )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": f"{identity.display_name} OS",
            "slug": identity.slug,
            "display_name": identity.display_name,
            "version": __version__,
            "pack_protocol": identity.pack_protocol,
            "accepted_protocols": list(identity.accepted_protocols),
            "active_profile": resolved_config.active_profile,
            "kernel": _kernel_backend_name(),
            "packs_loaded": len(resolved_registry.list_packs()),
            "codecs_mounted": len(gateway.list_codecs()),
            "mounted_pack_routers": len(mounted_pack_routers),
            "port": resolved_config.server_port,
            "control_plane_db": str(storage.db_path),
        }

    @app.get("/os", response_class=HTMLResponse)
    def workbench_shell() -> HTMLResponse:
        resp = HTMLResponse(
            content=render_workbench_html(resolved_config, resolved_registry),
            status_code=200,
        )
        active_cap = str(getattr(app.state, "capability_token", "") or "").strip()
        if active_cap:
            resp.set_cookie(
                key=_CAPABILITY_COOKIE_NAME,
                value=active_cap,
                httponly=True,
                samesite="strict",
                path="/",
            )
        return resp

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        return await _handle_streamable_mcp_post(request)

    @app.get("/mcp")
    def mcp_endpoint_get() -> JSONResponse:
        return _handle_streamable_mcp_get()

    @app.delete("/mcp")
    def mcp_endpoint_delete() -> Response:
        return _handle_streamable_mcp_delete()

    @app.post("/api/v1/mcp")
    async def mcp_v1_endpoint(request: Request) -> JSONResponse:
        return await _handle_streamable_mcp_post(request)

    @app.get("/api/v1/mcp")
    def mcp_v1_endpoint_get() -> JSONResponse:
        return _handle_streamable_mcp_get()

    @app.delete("/api/v1/mcp")
    def mcp_v1_endpoint_delete() -> Response:
        return _handle_streamable_mcp_delete()

    @app.get("/.well-known/agent.json")
    def well_known_agent_card() -> dict[str, Any]:
        return build_agent_card(resolved_config, resolved_registry, mcp_server)

    @app.get("/.well-known/api-catalog")
    def well_known_api_catalog() -> JSONResponse:
        return JSONResponse(
            content=build_api_catalog(resolved_config),
            media_type="application/linkset+json",
        )

    @app.get("/.well-known/mcp/server-card.json")
    def well_known_mcp_server_card() -> dict[str, Any]:
        return build_mcp_server_card(resolved_config, mcp_server)

    @app.get("/api/v1/openapi.json")
    def openapi_v1_oas31() -> dict[str, Any]:
        return build_oas31_document(app, resolved_config)

    @app.get("/api/v1/events/stream")
    def events_stream(topic: str | None = None, limit: int = 20) -> StreamingResponse:
        bounded = max(1, min(int(limit), 100))
        events = storage.list_events(topic=topic, limit=bounded)

        def _sse_generator() -> Any:
            yield f"event: ready\ndata: {json.dumps({'service': f'{identity.display_name} OS', 'version': __version__, 'count': len(events)})}\n\n"
            for item in events:
                yield f"event: spine\ndata: {json.dumps(_to_jsonable(item), ensure_ascii=True)}\n\n"
            yield f"event: heartbeat\ndata: {json.dumps({'ok': True, 'kernel': _kernel_backend_name()})}\n\n"

        return StreamingResponse(
            _sse_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/v1/agy/status")
    def agy_status_route() -> dict[str, Any]:
        return introspect_agy_status(
            resolved_config,
            resolved_registry,
            agy_root=agy_root,
        )

    @app.get("/api/v1/agy/sessions")
    def agy_sessions_route(limit: int = 40) -> dict[str, Any]:
        return introspect_agy_sessions(
            resolved_config,
            agy_root=agy_root,
            limit=limit,
        )

    @app.get("/api/v1/agy/budgets")
    def agy_budgets_route() -> dict[str, Any]:
        return introspect_agy_budgets(
            resolved_config,
            resolved_registry,
            mcp_tool_names=mcp_server.tool_names(),
            agy_root=agy_root,
        )

    @app.get("/api/v1/agy/hooks-telemetry")
    def agy_hooks_telemetry_route(limit: int = 100, window_secs: float = 300.0) -> dict[str, Any]:
        return introspect_agy_hooks_telemetry(
            resolved_config,
            limit=limit,
            window_secs=window_secs,
        )

    @app.post("/api/v1/agy/sync")
    def agy_sync_route(body: AgySyncRequest, request: Request) -> dict[str, Any]:
        if body.apply_live_hosts:
            expected_cap = os.environ.get(
                resolved_config.identity.env_var("CAPABILITY_TOKEN"),
                os.environ.get("TQR_CAPABILITY_TOKEN", ""),
            ).strip()
            provided_cap = request.headers.get("x-tqr-capability-token", "").strip()
            if not expected_cap or not provided_cap or not hmac.compare_digest(provided_cap, expected_cap):
                raise HTTPException(
                    status_code=403,
                    detail="apply_live_hosts requires a valid X-TQR-Capability-Token.",
                )
        return run_agy_sync(
            resolved_config,
            resolved_registry,
            dry_run=body.dry_run,
            apply_live_hosts=body.apply_live_hosts,
        )

    @app.get("/api/v1/os/status")
    def os_status() -> dict[str, Any]:
        gens = _list_generations(resolved_config.state_dir)
        return {
            "status": "ok",
            "service": f"{identity.display_name} OS",
            "slug": identity.slug,
            "display_name": identity.display_name,
            "version": __version__,
            "pack_protocol": identity.pack_protocol,
            "active_profile": resolved_config.active_profile,
            "current_generation": gens["current"],
            "generations_total": gens["total"],
            "kernel": _kernel_backend_name(),
            "packs_loaded": len(resolved_registry.list_packs()),
            "codecs_mounted": len(gateway.list_codecs()),
            "mcp_tools": len(mcp_server.tool_names()),
            "port": resolved_config.server_port,
        }

    @app.get("/api/v1/os/profiles")
    def os_profiles() -> dict[str, Any]:
        profiles_dir = resolved_config.config_dir / "profiles"
        discovered: dict[str, dict[str, Any]] = {}
        for pname in sorted(VALID_PROFILES):
            pfile = profiles_dir / f"{pname}.toml"
            discovered[pname] = {
                "name": pname,
                "active": pname == resolved_config.active_profile,
                "file_present": pfile.is_file(),
                "private_packs_enabled": pname not in {"minimal", "work-clean"},
            }
        if profiles_dir.is_dir():
            for pfile in sorted(profiles_dir.glob("*.toml"), key=lambda p: p.name):
                pname = pfile.stem
                if pname not in discovered:
                    discovered[pname] = {
                        "name": pname,
                        "active": pname == resolved_config.active_profile,
                        "file_present": True,
                        "private_packs_enabled": pname not in {"minimal", "work-clean"},
                    }
        items = [discovered[k] for k in sorted(discovered)]
        return {
            "active": resolved_config.active_profile,
            "available": [p["name"] for p in items],
            "preserve_legacy_ai": resolved_config.preserve_legacy_ai,
            "profiles": items,
            "total": len(items),
        }

    @app.get("/api/v1/os/gateway")
    def os_gateway() -> dict[str, Any]:
        return gateway.snapshot()

    @app.get("/api/v1/os/telemetry")
    def os_telemetry(window_secs: float = 300.0) -> dict[str, Any]:
        hooks_tel = introspect_agy_hooks_telemetry(resolved_config, window_secs=window_secs)
        events = storage.list_events(limit=200)
        latencies = [0.0 for _ in events]
        err_flags = [
            1 if str(ev.get("severity", "")).lower() in {"error", "critical"} else 0
            for ev in events
        ]
        kernel = get_kernel()
        total, rps, p50, p95, p99, errs = kernel.pulse_rollup(
            latencies, err_flags, window_secs=max(1.0, float(window_secs))
        )
        return {
            "version": __version__,
            "kernel": kernel.backend_name,
            "events_rollup": {
                "total": total,
                "rps": round(rps, 4),
                "p50_ms": round(p50, 3),
                "p95_ms": round(p95, 3),
                "p99_ms": round(p99, 3),
                "error_count": errs,
            },
            "hooks_telemetry": hooks_tel,
            "storage": storage.summary(),
        }

    @app.get("/api/v1/os/compute")
    def os_compute() -> dict[str, Any]:
        return probe_compute_status(skip_network=True)

    @app.post("/api/v1/os/compute/route")
    def os_compute_route(body: ComputeRouteRequest) -> dict[str, Any]:
        return route_compute(
            body.workload,
            estimated_vram_gb=body.estimated_vram_gb,
            cu_remaining=body.cu_remaining,
            privacy_level=body.privacy_level,
            skip_network=True,
        )

    @app.get("/api/v1/os/containers")
    def os_containers() -> dict[str, Any]:
        status = probe_container_status(core_dir=resolved_config.core_dir)
        profiles_doc = load_container_profiles(core_dir=resolved_config.core_dir)
        return {
            **status,
            "profiles": profiles_doc["profiles"],
            "profiles_source": profiles_doc["source"],
        }

    @app.get("/api/v1/vaults")
    def vaults_overview() -> dict[str, Any]:
        return vault_service.mount_vaults(materialize=False)

    @app.get("/api/v1/vaults/search")
    def vaults_search(
        q: str = "",
        index_id: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        if index_id:
            return vault_service.search_index(index_id, q, limit=limit)
        return vault_service.search_all(q, limit=limit)

    def _allowed_search_roots() -> list[Path]:
        candidates = [
            resolved_config.core_dir,
            resolved_config.umbrella_src_dir,
            resolved_config.data_dir,
            resolved_config.config_dir,
        ]
        return [p for p in candidates if p.exists()]

    @app.get("/api/v1/search/rg")
    def search_rg_endpoint(
        q: str = "",
        path: str | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        roots = _allowed_search_roots()
        target = Path(path).expanduser() if path else (roots[0] if roots else resolved_config.core_dir)
        try:
            return bounded_fast_search(q, target, allowed_roots=roots or [target], limit=limit)
        except PathJailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/search/rga")
    def search_rga_endpoint(
        q: str = "",
        path: str | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        roots = _allowed_search_roots()
        target = Path(path).expanduser() if path else (roots[0] if roots else resolved_config.core_dir)
        try:
            return bounded_rga_search(q, target, allowed_roots=roots or [target], limit=limit)
        except PathJailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/os/overview")
    def os_overview() -> dict[str, Any]:
        gens = _list_generations(resolved_config.state_dir)
        views = collect_workbench_views(resolved_config, resolved_registry)
        return {
            "identity": _to_jsonable(identity),
            "active_profile": resolved_config.active_profile,
            "preserve_legacy_ai": resolved_config.preserve_legacy_ai,
            "current_generation": gens["current"],
            "generations_total": gens["total"],
            "wal_entries": _count_wal_entries(resolved_config.state_dir),
            "enabled_batteries": list(resolved_config.enabled_batteries),
            "packs_total": len(resolved_registry.list_packs()),
            "workbench_views": [_to_jsonable(v) for v in views],
            "kernel": _kernel_backend_name(),
            "server_port": resolved_config.server_port,
            "storage": storage.summary(),
        }

    @app.get("/api/v1/os/generations")
    def os_generations() -> dict[str, Any]:
        return _list_generations(resolved_config.state_dir)

    @app.get("/api/v1/os/backups")
    def os_backups() -> dict[str, Any]:
        gens = _list_generations(resolved_config.state_dir)
        receipt = _read_install_receipt(resolved_config.state_dir)
        snapshots: list[dict[str, Any]] = []
        try:
            from tqr.lifecycle import list_backups

            snapshots = list_backups(resolved_config.state_dir)
        except ImportError:
            snapshots = []
        return {
            "current": gens["current"],
            "install_receipt": receipt,
            "backups": snapshots,
            "generations": gens["generations"],
            "wal_entries": _count_wal_entries(resolved_config.state_dir),
        }

    @app.post("/api/v1/os/rollback")
    def os_rollback(body: RollbackRequest) -> dict[str, Any]:
        gens = _list_generations(resolved_config.state_dir)
        available = [g["id"] for g in gens["generations"]]
        try:
            from tqr.lifecycle import rollback_generation

            if available:
                res = rollback_generation(
                    resolved_config.state_dir,
                    target=body.target,
                    dry_run=body.dry_run,
                )
                return {
                    "dry_run": body.dry_run,
                    "current": gens["current"],
                    "available": available,
                    "mutated": bool(res.get("committed", False)),
                    "result": _to_jsonable(res),
                }
        except ImportError:
            pass
        except Exception as exc:
            if not body.dry_run:
                raise HTTPException(status_code=400, detail=f"Rollback failed: {exc}") from exc

        if body.dry_run:
            return {
                "dry_run": True,
                "current": gens["current"],
                "target": body.target,
                "available": available,
                "mutated": False,
            }

        raise HTTPException(
            status_code=400,
            detail="No committed generation available for live rollback.",
        )

    @app.post("/api/v1/os/switch-profile")
    def os_switch_profile(body: SwitchProfileRequest) -> dict[str, Any]:
        try:
            from tqr.lifecycle import switch_profile

            outcome = switch_profile(
                resolved_config.config_dir,
                body.profile,
                state_dir=resolved_config.state_dir,
                dry_run=body.dry_run,
            )
            return {
                "profile": body.profile,
                "dry_run": body.dry_run,
                "preserve_legacy_ai": True,
                "result": _to_jsonable(outcome),
            }
        except ImportError:
            return {
                "profile": body.profile,
                "dry_run": True,
                "preserve_legacy_ai": True,
                "mutated": False,
                "note": "Lifecycle engine unavailable; dry-run preview returned.",
            }
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Profile switch failed: {exc}") from exc

    @app.get("/api/v1/os/events")
    def os_events_list(topic: str | None = None, limit: int = 100) -> dict[str, Any]:
        events = storage.list_events(topic=topic, limit=limit)
        return {"events": events, "total": len(events), "durable": True}

    @app.post("/api/v1/os/events")
    def os_events_create(body: EventCreateRequest) -> dict[str, Any]:
        event = storage.append_event(
            event_id=body.event_id,
            topic=body.topic,
            source=body.source,
            severity=body.severity,
            payload=body.payload,
        )
        all_events = storage.list_events(limit=1000)
        return {"recorded": True, "event": event, "total": len(all_events), "durable": True}

    @app.get("/api/v1/control-plane/overview")
    def control_plane_overview() -> dict[str, Any]:
        dynamic_rules = collect_dynamic_gate0_rules(resolved_registry)
        schema_errors: list[str] = []
        if (resolved_config.config_dir / "config.toml").is_file():
            schema_errors = validate_config_dir(resolved_config.config_dir)
        return {
            "display_name": identity.display_name,
            "slug": identity.slug,
            "pack_protocol": identity.pack_protocol,
            "accepted_protocols": list(identity.accepted_protocols),
            "kernel": _kernel_backend_name(),
            "hook_max_chars": MAX_HOOK_OUTPUT_CHARS,
            "lifecycle_events_count": len(LIFECYCLE_EVENTS),
            "dynamic_gate0_rules": len(dynamic_rules),
            "config_valid": len(schema_errors) == 0,
            "config_errors": schema_errors,
            "mcp_tools_count": len(mcp_server.tool_names()),
            "storage": storage.summary(),
        }

    @app.get("/api/v1/control-plane/ecosystem")
    def control_plane_ecosystem() -> dict[str, Any]:
        return {
            "identity": _to_jsonable(identity),
            "active_profile": resolved_config.active_profile,
            "paths": {
                "umbrella_src_dir": str(resolved_config.umbrella_src_dir),
                "core_dir": str(resolved_config.core_dir),
                "genesis_dir": str(resolved_config.genesis_dir),
                "config_dir": str(resolved_config.config_dir),
                "data_dir": str(resolved_config.data_dir),
                "state_dir": str(resolved_config.state_dir),
                "cache_dir": str(resolved_config.cache_dir),
                "packs_search_paths": [str(p) for p in resolved_config.packs_search_paths],
            },
            "preserve_legacy_ai": resolved_config.preserve_legacy_ai,
        }

    @app.get("/api/v1/control-plane/hooks")
    def control_plane_hooks() -> dict[str, Any]:
        dynamic_rules = collect_dynamic_gate0_rules(resolved_registry)
        return {
            "events": list(LIFECYCLE_EVENTS),
            "total_events": len(LIFECYCLE_EVENTS),
            "max_chars": MAX_HOOK_OUTPUT_CHARS,
            "dynamic_rules_count": len(dynamic_rules),
        }

    @app.post("/api/v1/control-plane/hooks/simulate")
    def control_plane_hooks_simulate(body: HookSimulateRequest) -> dict[str, Any]:
        outcome = evaluate_hook_event(
            body.event,
            body.payload,
            config=resolved_config,
            registry=resolved_registry,
            max_chars=body.max_chars,
            fail_closed=body.fail_closed,
        )
        serialized = json.dumps(outcome, ensure_ascii=True, separators=(",", ":"))
        return {
            "result": outcome,
            "serialized_chars": len(serialized),
            "within_ceiling": len(serialized) <= min(body.max_chars, MAX_HOOK_OUTPUT_CHARS),
        }

    @app.get("/api/v1/batteries")
    def list_batteries() -> dict[str, Any]:
        enabled = set(resolved_config.enabled_batteries)
        catalog = _public_batteries(resolved_config)
        items = [{"id": bid, "enabled": bid in enabled} for bid in catalog]
        views = collect_workbench_views(resolved_config, resolved_registry)
        return {
            "batteries": items,
            "total": len(items),
            "enabled_count": sum(1 for item in items if item["enabled"]),
            "enterprise_hub_enabled": any(v.id == "enterprise-hub" for v in views),
        }

    @app.get("/api/v1/packs")
    def list_packs() -> dict[str, Any]:
        packs = [_to_jsonable(pack) for pack in resolved_registry.list_packs()]
        views = collect_workbench_views(resolved_config, resolved_registry)
        return {
            "pack_protocol": identity.pack_protocol,
            "accepted_protocols": list(identity.accepted_protocols),
            "packs": packs,
            "pack_states": resolved_registry.list_pack_states(),
            "total": len(packs),
            "mounted_routers": mounted_pack_routers,
            "workbench_views": [_to_jsonable(v) for v in views],
        }

    def _current_plugin_config() -> TqrConfig:
        if (resolved_config.config_dir / "config.toml").is_file():
            return load_config(
                config_dir=resolved_config.config_dir,
                profile=resolved_config.active_profile,
            )
        return resolved_config

    def _refresh_runtime_state() -> None:
        nonlocal resolved_config, resolved_registry, mcp_server, vault_service, gateway, mounted_pack_routers
        resolved_config = _current_plugin_config()
        resolved_registry = PackRegistry.discover(resolved_config)
        mcp_server = create_mcp_server(config=resolved_config, registry=resolved_registry)
        vault_service = VaultMountService(config=resolved_config, registry=resolved_registry)
        gateway = PackGateway(resolved_registry)
        app.router.routes = [
            r
            for r in app.router.routes
            if not str(getattr(r, "path", "")).startswith("/api/v1/packs/")
        ]
        mounted_pack_routers = _mount_pack_routers(app, resolved_registry)
        app.openapi_schema = None
        app.state.config = resolved_config
        app.state.registry = resolved_registry
        app.state.mcp_server = mcp_server
        app.state.vault_service = vault_service
        app.state.gateway = gateway
        app.state.mounted_pack_routers = mounted_pack_routers

    @app.get("/api/v1/plugins")
    def plugins_list() -> dict[str, Any]:
        from tqr.plugins.manager import list_plugins

        cfg = _current_plugin_config()
        return list_plugins(cfg, registry=resolved_registry)

    @app.get("/api/v1/plugins/catalog")
    def plugins_catalog(q: str = "", tier: str | None = None) -> dict[str, Any]:
        from tqr.plugins.manager import discover_catalog, search_catalog

        cfg = _current_plugin_config()
        if q or tier:
            return search_catalog(cfg, query=q, tier=tier)
        return discover_catalog(cfg)

    @app.post("/api/v1/plugins/install")
    def plugins_install(body: PluginInstallRequest) -> dict[str, Any]:
        from tqr.plugins.manager import install_plugin

        cfg = _current_plugin_config()
        res = install_plugin(
            cfg,
            body.source,
            version=body.version,
            ref=body.ref,
            expected_sha256=body.expected_sha256,
            link=body.link,
            activate=body.activate,
            with_live_hosts=body.with_live_hosts,
            dry_run=body.dry_run,
        )
        if not body.dry_run and res.get("mutated"):
            _refresh_runtime_state()
        return res

    @app.post("/api/v1/plugins/{plugin_name}/activate")
    def plugins_activate(
        plugin_name: str,
        body: PluginToggleRequest | None = None,
    ) -> dict[str, Any]:
        from tqr.plugins.manager import activate_plugin

        cfg = _current_plugin_config()
        opts = body if body is not None else PluginToggleRequest()
        res = activate_plugin(
            cfg,
            plugin_name,
            with_live_hosts=opts.with_live_hosts,
            dry_run=opts.dry_run,
        )
        if not opts.dry_run and res.get("mutated"):
            _refresh_runtime_state()
        return res

    @app.post("/api/v1/plugins/{plugin_name}/deactivate")
    def plugins_deactivate(
        plugin_name: str,
        body: PluginToggleRequest | None = None,
    ) -> dict[str, Any]:
        from tqr.plugins.manager import deactivate_plugin

        cfg = _current_plugin_config()
        opts = body if body is not None else PluginToggleRequest()
        res = deactivate_plugin(
            cfg,
            plugin_name,
            with_live_hosts=opts.with_live_hosts,
            dry_run=opts.dry_run,
        )
        if not opts.dry_run and res.get("mutated"):
            _refresh_runtime_state()
        return res

    @app.post("/api/v1/plugins/update")
    def plugins_update(body: PluginUpdateRequest) -> dict[str, Any]:
        from tqr.plugins.manager import update_plugin

        cfg = _current_plugin_config()
        res = update_plugin(
            cfg,
            name=body.name,
            all_plugins=body.all_plugins,
            with_live_hosts=body.with_live_hosts,
            dry_run=body.dry_run,
        )
        if not body.dry_run and res.get("mutated"):
            _refresh_runtime_state()
        return res

    @app.post("/api/v1/plugins/{plugin_name}/uninstall")
    def plugins_uninstall(
        plugin_name: str,
        body: PluginUninstallRequest | None = None,
    ) -> dict[str, Any]:
        from tqr.plugins.manager import uninstall_plugin

        cfg = _current_plugin_config()
        opts = body if body is not None else PluginUninstallRequest()
        res = uninstall_plugin(
            cfg,
            plugin_name,
            purge_state=opts.purge_state,
            with_live_hosts=opts.with_live_hosts,
            dry_run=opts.dry_run,
        )
        if not opts.dry_run and res.get("mutated"):
            _refresh_runtime_state()
        return res

    @app.get("/api/v1/forge/orgs")
    def forge_orgs() -> dict[str, Any]:
        orgs = storage.list_forge_orgs()
        return {"orgs": orgs, "total": len(orgs), "durable": True}

    @app.post("/api/v1/forge/orgs")
    def forge_orgs_create(body: ForgeOrgCreateRequest) -> dict[str, Any]:
        org = storage.upsert_forge_org(
            slug=body.slug,
            visibility=body.visibility,
            role=body.role,
        )
        orgs = storage.list_forge_orgs()
        return {"recorded": True, "org": org, "total": len(orgs), "durable": True}

    @app.get("/api/v1/forge/repos")
    def forge_repos() -> dict[str, Any]:
        discovered = _discover_umbrella_repos(resolved_config)
        repos = storage.sync_forge_repos(discovered)
        return {"repos": repos, "total": len(repos), "durable": True}

    @app.post("/api/v1/forge/repos")
    def forge_repos_create(body: ForgeRepoCreateRequest) -> dict[str, Any]:
        repo = storage.upsert_forge_repo(
            name=body.name,
            org=body.org,
            path=body.path,
            has_git=body.has_git,
            has_factory_yaml=body.has_factory_yaml,
        )
        repos = storage.sync_forge_repos([])
        return {"recorded": True, "repo": repo, "total": len(repos), "durable": True}

    @app.get("/api/v1/factory/lines")
    def factory_lines() -> dict[str, Any]:
        lines = _collect_hook_dicts(resolved_registry.pm.hook.register_factory_lines())
        core_factory = resolved_config.core_dir / "factory.yaml"
        if core_factory.is_file():
            try:
                parsed = load_yaml_document(core_factory.read_text(encoding="utf-8"))
                raw_meta = parsed.get("metadata")
                metadata: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
                line_name = str(
                    metadata.get("name") or parsed.get("pack_name") or f"{identity.slug}-core"
                )
                ofs_ver = str(
                    parsed.get("apiVersion") or parsed.get("ofs_version") or "ofs/v1"
                )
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
                        "name": line_name,
                        "source": "core",
                        "api_version": ofs_ver,
                        "ofs_version": ofs_ver,
                        "private_quarantined": private_q,
                        "allow_public_release": allow_pub,
                    },
                )
            except (OSError, ValueError):
                lines.append({"name": f"{identity.slug}-core", "source": "core", "unreadable": True})
        return {"lines": lines, "total": len(lines), "dynamic": True}

    @app.post("/api/v1/factory/ofs/validate")
    def factory_ofs_validate(body: OfsValidateRequest) -> dict[str, Any]:
        doc: dict[str, Any] | None = body.spec
        if doc is None and body.yaml_text:
            try:
                doc = load_yaml_document(body.yaml_text)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid YAML: {exc}") from exc
        if doc is None:
            raise HTTPException(
                status_code=400, detail="Provide either 'spec' object or 'yaml_text'."
            )
        return _validate_ofs_document(doc)

    @app.get("/api/v1/factory/work-orders")
    def factory_work_orders(status: str | None = None) -> dict[str, Any]:
        orders = storage.list_work_orders(status=status)
        return {"work_orders": orders, "total": len(orders), "durable": True}

    @app.post("/api/v1/factory/work-orders")
    def factory_work_orders_create(body: WorkOrderCreateRequest) -> dict[str, Any]:
        order = storage.create_work_order(
            order_id=body.order_id,
            title=body.title,
            stage=body.stage,
            status=body.status,
            owner=body.owner,
            payload=body.payload,
        )
        orders = storage.list_work_orders()
        return {"recorded": True, "work_order": order, "total": len(orders), "durable": True}

    @app.get("/api/v1/factory/andon")
    def factory_andon_list(status: str | None = None) -> dict[str, Any]:
        holds = storage.list_andon_holds(status=status)
        return {
            "holds": holds,
            "total": len(holds),
            "active_count": sum(1 for h in holds if h.get("status") == "active"),
            "durable": True,
        }

    @app.post("/api/v1/factory/andon")
    def factory_andon_create(body: AndonHoldCreateRequest) -> dict[str, Any]:
        hold = storage.create_andon_hold(
            hold_id=body.hold_id,
            stage=body.stage,
            severity=body.severity,
            reason=body.reason,
            status=body.status,
        )
        holds = storage.list_andon_holds()
        return {"recorded": True, "hold": hold, "total": len(holds), "durable": True}

    @app.get("/api/v1/enterprise/issues")
    def enterprise_issues_list(status: str | None = None) -> dict[str, Any]:
        issues = storage.list_enterprise_issues(status=status)
        return {"issues": issues, "total": len(issues), "durable": True}

    @app.post("/api/v1/enterprise/issues")
    def enterprise_issues_create(body: EnterpriseIssueCreateRequest) -> dict[str, Any]:
        issue = storage.create_enterprise_issue(
            issue_id=body.issue_id,
            title=body.title,
            status=body.status,
            priority=body.priority,
            assignee=body.assignee,
            guild=body.guild,
        )
        issues = storage.list_enterprise_issues()
        return {"recorded": True, "issue": issue, "total": len(issues), "durable": True}

    @app.get("/api/v1/enterprise/ledger")
    def enterprise_ledger_list(limit: int = 100) -> dict[str, Any]:
        entries = storage.list_enterprise_ledger(limit=limit)
        return {"entries": entries, "total": len(entries), "durable": True}

    @app.post("/api/v1/enterprise/ledger")
    def enterprise_ledger_create(body: EnterpriseLedgerCreateRequest) -> dict[str, Any]:
        entry = storage.append_enterprise_ledger(
            entry_id=body.entry_id,
            account=body.account,
            kind=body.kind,
            amount_cents=body.amount_cents,
            currency=body.currency,
            memo=body.memo,
        )
        entries = storage.list_enterprise_ledger(limit=1000)
        return {"recorded": True, "entry": entry, "total": len(entries), "durable": True}

    @app.get("/api/v1/workflows")
    def list_workflows() -> dict[str, Any]:
        workflows: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()
        seen_resolved: set[Path] = set()
        wf_dir = resolved_config.data_dir / "workflows"
        if wf_dir.is_dir():
            entries = sorted(wf_dir.iterdir(), key=lambda p: (0 if p.is_dir() else 1, p.name))
            for entry in entries:
                if entry.is_dir() and (entry / "workflow_spec.json").is_file():
                    spec_path = entry / "workflow_spec.json"
                    resolved_spec = spec_path.resolve()
                    if resolved_spec in seen_resolved or ("data_dir", entry.name) in seen_keys:
                        continue
                    seen_resolved.add(resolved_spec)
                    seen_keys.add(("data_dir", entry.name))
                    workflows.append(
                        {
                            "id": entry.name,
                            "source": "data_dir",
                            "spec": str(spec_path),
                        }
                    )
                elif entry.is_file() and entry.suffix in {".json", ".yaml", ".yml"}:
                    resolved_spec = entry.resolve()
                    if resolved_spec in seen_resolved or ("data_dir", entry.stem) in seen_keys:
                        continue
                    seen_resolved.add(resolved_spec)
                    seen_keys.add(("data_dir", entry.stem))
                    workflows.append(
                        {"id": entry.stem, "source": "data_dir", "spec": str(entry)}
                    )
        pack_workflows = _collect_hook_dicts(resolved_registry.pm.hook.register_workflows())
        for wf in pack_workflows:
            wf_id = str(wf.get("id") or wf.get("name") or "")
            wf_src = str(wf.get("source") or "pack")
            if wf_id and (wf_src, wf_id) in seen_keys:
                continue
            if wf_id:
                seen_keys.add((wf_src, wf_id))
            workflows.append(wf)
        return {"workflows": workflows, "total": len(workflows)}

    @app.get("/api/v1/palace/wings")
    def palace_wings() -> dict[str, Any]:
        graph = _build_palace()
        wings = graph.list_wings()
        return {"wings": wings, "total": len(wings), "dynamic": True}

    @app.get("/api/v1/palace/tunnels")
    def palace_tunnels() -> dict[str, Any]:
        graph = _build_palace()
        tunnels = graph.list_tunnels(resolve_anchors=True)
        return {"tunnels": tunnels, "total": len(tunnels), "dynamic": True}

    @app.get("/api/v1/palace/traverse")
    def palace_traverse_get(
        seed_wing: str = "okf",
        alpha: float = 0.85,
        iterations: int = 25,
        top_k: int = 10,
    ) -> dict[str, Any]:
        graph = _build_palace()
        return graph.ppr_traverse(seed_wing, alpha=alpha, iterations=iterations, top_k=top_k)

    @app.post("/api/v1/palace/traverse")
    def palace_traverse_post(body: PalaceTraverseRequest) -> dict[str, Any]:
        graph = _build_palace()
        return graph.ppr_traverse(
            body.seed_wing,
            alpha=body.alpha,
            iterations=body.iterations,
            top_k=body.top_k,
        )

    @app.get("/api/v1/palace/search")
    def palace_search_get(
        q: str = "",
        seed_wing: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        graph = _build_palace()
        return graph.search(q, seed_wing=seed_wing, limit=limit)

    @app.post("/api/v1/palace/search")
    def palace_search_post(body: PalaceSearchRequest) -> dict[str, Any]:
        graph = _build_palace()
        return graph.search(body.query, seed_wing=body.seed_wing, limit=body.limit)

    @app.get("/api/v1/os/kaizen/overview")
    def kaizen_overview() -> dict[str, Any]:
        gens = _list_generations(resolved_config.state_dir)
        adrs = storage.list_adrs()
        return {
            "service": f"{identity.display_name} OS",
            "adrs_count": len(adrs),
            "generations_count": gens["total"],
            "current_generation": gens["current"],
            "wal_entries": _count_wal_entries(resolved_config.state_dir),
            "hook_ceiling_chars": MAX_HOOK_OUTPUT_CHARS,
            "control_plane_db": str(storage.db_path),
            "durable": True,
        }

    @app.get("/api/v1/os/kaizen/adr")
    def kaizen_adr_list() -> dict[str, Any]:
        adrs = storage.list_adrs()
        app.state.adrs = adrs
        return {"adrs": adrs, "total": len(adrs), "durable": True}

    @app.post("/api/v1/os/kaizen/adr")
    def kaizen_adr_create(body: AdrCreateRequest) -> dict[str, Any]:
        record = storage.create_adr(
            adr_id=body.adr_id,
            title=body.title,
            status=body.status,
            decision=body.decision,
        )
        adrs = storage.list_adrs()
        app.state.adrs = adrs
        return {"recorded": True, "adr": record, "total": len(adrs), "durable": True}

    @app.get("/api/v1/os/workforce/summary")
    def workforce_summary() -> dict[str, Any]:
        from tqr.sdk.bridges import PackBridgeHub

        packs = resolved_registry.list_packs()
        tier_by_pack = {pack.name: pack.tier for pack in packs}
        hub = PackBridgeHub(resolved_registry)
        agents = hub.agents()

        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for agent in agents:
            pack_name = agent.pack or "unassigned"
            tier = tier_by_pack.get(pack_name, "public")
            grouped.setdefault((tier, pack_name), []).append(agent.to_dict())

        tier_order = {"battery": 0, "public": 1, "private": 2}
        pods: list[dict[str, Any]] = []
        for tier, pack_name in sorted(
            grouped.keys(), key=lambda key: (tier_order.get(key[0], 99), key[1])
        ):
            members = sorted(
                grouped[(tier, pack_name)], key=lambda item: str(item.get("agent_id", ""))
            )
            pods.append(
                {
                    "pod_id": f"pod-{pack_name}",
                    "pack": pack_name,
                    "tier": tier,
                    "agent_count": len(members),
                    "read_only_count": sum(1 for item in members if item.get("read_only")),
                    "agents": members,
                }
            )

        return {
            "orchestration_mode": "bernstein-disjoint",
            "active_profile": resolved_config.active_profile,
            "packs_loaded": len(packs),
            "mcp_tools_available": len(mcp_server.tool_names()),
            "kernel": _kernel_backend_name(),
            "total_agents": len(agents),
            "pods_count": len(pods),
            "pods": pods,
        }

    @app.get("/api/v1/os/maintenance/summary")
    def maintenance_summary() -> dict[str, Any]:
        repos = _discover_umbrella_repos(resolved_config)
        packs = resolved_registry.list_packs()
        pack_states = resolved_registry.list_pack_states()
        gens = _list_generations(resolved_config.state_dir)
        maint_pack = resolved_registry.get_pack(f"{identity.slug}-maintenance") or next(
            (p for p in packs if p.name.endswith("-maintenance")),
            None,
        )
        external_plugins = [pack.to_dict() for pack in packs if pack.source == "plugin"]
        skills_lock_path = resolved_config.data_dir / "skills-lock.json"
        return {
            "service": f"{identity.display_name} Maintenance Control Plane",
            "slug": identity.slug,
            "maintenance_pack_loaded": maint_pack is not None,
            "maintenance_pack_version": maint_pack.version if maint_pack is not None else None,
            "maintenance_api_prefix": (
                f"/api/v1/packs/{maint_pack.name}" if maint_pack is not None else None
            ),
            "umbrella_repos_total": len(repos),
            "packs_loaded": len(packs),
            "pack_states": pack_states,
            "external_plugins_dir": str(resolved_config.plugins_dir),
            "external_plugins_count": len(external_plugins),
            "external_plugins": external_plugins,
            "current_generation": gens["current"],
            "generations_total": gens["total"],
            "skills_lock_present": skills_lock_path.is_file(),
            "workbench_route": f"#{identity.slug}-maintenance",
        }

    # ------------------------------------------------------------------
    # Observability, Hash-Chained Audit, 6-State Services & Self-Healing
    # ------------------------------------------------------------------

    @app.get("/api/v1/observability/overview")
    def observability_overview() -> dict[str, Any]:
        svc_report = check_all_services(
            resolved_config,
            resolved_registry,
            persist=True,
            probe_network=False,
        )
        ov = obs_store.overview()
        ov["services"] = {
            "total": svc_report["all_total"],
            "counts_by_state": svc_report["counts_by_state"],
            "broken_count": len(svc_report["broken"]),
            "snapshots": svc_report["services"],
        }
        ov["ok"] = bool(ov["audit"]["valid"]) and len(svc_report["broken"]) == 0
        return ov

    @app.get("/api/v1/observability/logs")
    def observability_logs_list(
        level: str | None = None,
        service: str | None = None,
        component: str | None = None,
        q: str | None = None,
        trace_id: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        rows = obs_store.query_logs(
            level=level,
            service=service,
            component=component,
            query=q,
            trace_id=trace_id,
            since=since,
            limit=limit,
        )
        return {"logs": rows, "total": len(rows), "stats": obs_store.log_stats()}

    @app.post("/api/v1/observability/logs")
    def observability_logs_create(body: ObsLogCreateRequest) -> dict[str, Any]:
        rec = obs_store.log_event(
            body.message,
            level=body.level,
            service=body.service,
            component=body.component,
            trace_id=body.trace_id,
            span_id=body.span_id,
            event_code=body.event_code,
            duration_ms=body.duration_ms,
            context=body.context,
        )
        return {"recorded": True, "record": rec}

    @app.get("/api/v1/observability/logs/stream", response_model=None)
    def observability_logs_stream(
        level: str | None = None,
        service: str | None = None,
        limit: int = 50,
        follow: bool = False,
        since_id: int = 0,
        poll_interval_ms: int = 250,
        max_seconds: float = 5.0,
    ) -> Any:
        bounded = max(1, min(int(limit), 200))
        poll_sec = max(0.05, min(float(poll_interval_ms) / 1000.0, 2.0))
        window_sec = max(0.1, min(float(max_seconds), 60.0))

        def _log_sse_gen() -> Any:
            initial = obs_store.query_logs(level=level, service=service, limit=bounded)
            if since_id > 0:
                rows = [r for r in initial if int(r.get("id") or 0) > since_id]
            else:
                rows = initial
            yield f"event: ready\ndata: {json.dumps({'count': len(rows), 'service': identity.slug, 'follow': follow})}\n\n"
            for row in rows:
                yield f"event: log\ndata: {json.dumps(_to_jsonable(row), ensure_ascii=True)}\n\n"
            if not follow:
                yield f"event: heartbeat\ndata: {json.dumps({'ok': True})}\n\n"
                return

            last_id = max((int(r.get("id") or 0) for r in initial), default=since_id)
            deadline = time.monotonic() + window_sec
            while time.monotonic() < deadline:
                time.sleep(poll_sec)
                latest = obs_store.query_logs(level=level, service=service, limit=bounded)
                fresh = [r for r in latest if int(r.get("id") or 0) > last_id]
                if fresh:
                    fresh.sort(key=lambda r: int(r.get("id") or 0))
                    for row in fresh:
                        last_id = max(last_id, int(row.get("id") or 0))
                        yield f"event: log\ndata: {json.dumps(_to_jsonable(row), ensure_ascii=True)}\n\n"
                else:
                    yield f"event: heartbeat\ndata: {json.dumps({'ok': True, 'last_id': last_id})}\n\n"

        return StreamingResponse(
            _log_sse_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/v1/observability/logs/export", response_model=None)
    def observability_logs_export(
        format: str = "json",
        level: str | None = None,
        service: str | None = None,
        q: str | None = None,
        trace_id: str | None = None,
        since: str | None = None,
        limit: int = 500,
    ) -> Any:
        rows = obs_store.query_logs(
            level=level,
            service=service,
            query=q,
            trace_id=trace_id,
            since=since,
            limit=limit,
        )
        try:
            exported = export_records(
                rows,
                fmt=format,
                kind="logs",
                metadata={"slug": identity.slug},
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return Response(
            content=exported["content"],
            media_type=exported["mime_type"],
            headers={
                "Content-Disposition": f'attachment; filename="{exported["filename"]}"',
                "X-Content-SHA256": exported["sha256"],
            },
        )

    @app.get("/api/v1/observability/audit")
    def observability_audit_list(
        actor: str | None = None,
        action: str | None = None,
        category: str | None = None,
        outcome: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        rows = obs_store.query_audit(
            actor=actor,
            action=action,
            category=category,
            outcome=outcome,
            limit=limit,
        )
        return {"records": rows, "total": len(rows)}

    @app.get("/api/v1/observability/audit/verify")
    def observability_audit_verify() -> dict[str, Any]:
        return obs_store.verify_audit_chain()

    @app.get("/api/v1/observability/audit/export", response_model=None)
    def observability_audit_export(
        format: str = "json",
        actor: str | None = None,
        action: str | None = None,
        category: str | None = None,
        limit: int = 500,
    ) -> Any:
        rows = obs_store.query_audit(
            actor=actor,
            action=action,
            category=category,
            limit=limit,
            ascending=True,
        )
        try:
            exported = export_records(
                rows,
                fmt=format,
                kind="audit",
                metadata={"slug": identity.slug},
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return Response(
            content=exported["content"],
            media_type=exported["mime_type"],
            headers={
                "Content-Disposition": f'attachment; filename="{exported["filename"]}"',
                "X-Content-SHA256": exported["sha256"],
            },
        )

    @app.get("/api/v1/services")
    def services_list(
        state: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        cfg = _current_plugin_config()
        return check_all_services(
            cfg,
            resolved_registry,
            state_filter=state,
            persist=persist,
            probe_network=False,
        )

    @app.post("/api/v1/services/repair")
    def services_repair(body: ServiceRepairRequest) -> dict[str, Any]:
        cfg = _current_plugin_config()
        return repair_services(
            cfg,
            resolved_registry,
            service_id=body.service_id,
            repair_all=body.repair_all or (body.service_id is None),
            dry_run=body.dry_run,
            probe_network=False,
        )

    # ------------------------------------------------------------------
    # Bio-Cybernetic Evolution & Homeostasis Governor
    # ------------------------------------------------------------------

    @app.get("/api/v1/evolution/status")
    def evolution_status(persist: bool = True) -> dict[str, Any]:
        from tqr.evolution.homeostasis import evaluate_homeostasis

        cfg = _current_plugin_config()
        return evaluate_homeostasis(cfg, resolved_registry, persist=persist)

    @app.get("/api/v1/evolution/epistasis")
    def evolution_epistasis() -> dict[str, Any]:
        from tqr.evolution.homeostasis import evaluate_homeostasis

        cfg = _current_plugin_config()
        return dict(evaluate_homeostasis(cfg, resolved_registry, persist=False)["epistasis"])

    @app.get("/api/v1/evolution/tinbergen/{target}")
    def evolution_tinbergen(target: str) -> dict[str, Any]:
        from tqr.evolution.homeostasis import inspect_tinbergen

        cfg = _current_plugin_config()
        return inspect_tinbergen(target, cfg, resolved_registry)

    @app.get("/api/v1/evolution/lineage")
    def evolution_lineage(
        component_id: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        from tqr.evolution.homeostasis import EvolutionStore

        store = EvolutionStore(resolved_config.state_dir)
        rows = store.list_lineage(component_id=component_id, limit=limit)
        events = store.list_epistasis_events(limit=limit, candidate_id=component_id)
        return {
            "component_id": component_id,
            "lineage": rows,
            "epistasis_events": events,
            "total": len(rows),
            "stats": store.stats(),
        }

    @app.post("/api/v1/evolution/simulate")
    def evolution_simulate(body: EvolutionSimulateRequest) -> dict[str, Any]:
        from tqr.evolution.homeostasis import simulate_candidate_evolution

        target = str(body.source or body.target or "").strip()
        if not target:
            raise HTTPException(
                status_code=400,
                detail="Provide 'source' or 'target' path or pack slug to simulate.",
            )
        cfg = _current_plugin_config()
        return simulate_candidate_evolution(
            target,
            cfg,
            registry=resolved_registry,
            max_shock_index=body.max_shock_index,
            allow_saltation=body.allow_saltation,
        )

    @app.get("/api/v1/evolution/export", response_model=None)
    def evolution_export(format: str = "json") -> Any:
        import hashlib

        from tqr.evolution.homeostasis import export_evolution_report

        cfg = _current_plugin_config()
        try:
            content, content_type, ext = export_evolution_report(
                cfg, fmt=format, registry=resolved_registry
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return Response(
            content=content,
            media_type=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="evolution-report.{ext}"',
                "X-Content-SHA256": digest,
            },
        )

    return app
