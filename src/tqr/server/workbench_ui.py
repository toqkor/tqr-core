"""White-labeled Zero-CDN WCAG 2.2 AA multi-pane Web OS shell with strict DOM XSS sanitization."""

from __future__ import annotations

import html
import json
import re
from dataclasses import asdict, dataclass
from typing import Any

from tqr import __version__
from tqr.config import TqrConfig
from tqr.sdk.bridges import collect_workbench_assets
from tqr.sdk.registry import PackRegistry

_SAFE_VIEW_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_SAFE_PACK_ASSET_PATH_RE = re.compile(r"^/api/v1/packs/[a-z0-9][a-z0-9_-]{0,63}/[A-Za-z0-9._/@-]+$")
_ALLOWED_URL_SCHEMES: tuple[str, ...] = ("#", "/", "https://", "http://")

_RING_ORDER: tuple[tuple[str, str], ...] = (
    ("cognitive-os", "Cognitive OS"),
    ("delivery-factory", "Delivery Factory"),
    ("enterprise-ops", "Enterprise & Ops"),
    ("starter-batteries", "Starter Batteries"),
    ("domain-studios", "Domain Studios"),
    ("private-studios", "Private Studios"),
)
_COGNITIVE_OS_IDS: frozenset[str] = frozenset(
    {
        "forge-repos",
        "agy-bridge",
        "studio-palace",
        "studio-vaults",
        "studio-kaizen",
        "event-spine",
    }
)
_DELIVERY_FACTORY_IDS: frozenset[str] = frozenset({"factory", "os-compute", "os-gateway"})
_ENTERPRISE_OPS_IDS: frozenset[str] = frozenset(
    {"enterprise-hub", "workforce", "framework", "plugins", "observability", "evolution"}
)
_VIEW_ICON_MAP: dict[str, tuple[str, str]] = {
    "forge-repos": ("F", "blue"),
    "agy-bridge": ("A", "purple"),
    "factory": ("C", "cyan"),
    "enterprise-hub": ("E", "gold"),
    "workforce": ("W", "green"),
    "framework": ("K", "blue"),
    "plugins": ("+", "green"),
    "observability": ("O", "cyan"),
    "evolution": ("H", "green"),
    "os-gateway": ("G", "purple"),
    "os-compute": ("X", "cyan"),
    "studio-palace": ("P", "purple"),
    "studio-vaults": ("V", "green"),
    "studio-kaizen": ("Z", "amber"),
    "event-spine": ("S", "cyan"),
}


@dataclass(frozen=True, slots=True)
class WorkbenchView:
    """Descriptor for a Workbench navigation tab and backing API route."""

    id: str
    label: str
    route: str
    endpoint: str
    source: str = "core"
    description: str = ""
    private_quarantined: bool = False
    order: int = 100


def sanitize_url(raw_url: str) -> str:
    """Sanitize a URL or hash route, rejecting dangerous schemes and protocol-relative URLs."""
    cleaned = str(raw_url or "").strip()
    if not cleaned or cleaned.startswith("//"):
        return "#forge/repos"
    lowered = cleaned.lower()
    if any(lowered.startswith(bad) for bad in ("javascript:", "data:", "vbscript:", "file:")):
        return "#forge/repos"
    if any(cleaned.startswith(prefix) for prefix in _ALLOWED_URL_SCHEMES):
        return cleaned
    return "#forge/repos"


def _parse_int_order(raw_value: Any, default: int = 100) -> int:
    try:
        if isinstance(raw_value, bool):
            return default
        return int(raw_value)
    except (TypeError, ValueError):
        return default


def _normalize_pack_view(
    item: Any,
    private_sources: frozenset[str] = frozenset(),
) -> WorkbenchView | None:
    """Normalize a pack-provided workbench view descriptor."""
    if isinstance(item, WorkbenchView):
        source = item.source or "pack"
        label = item.label or item.id
        is_private = (
            bool(item.private_quarantined)
            or (source in private_sources)
            or ("(Private)" in label)
        )
        return WorkbenchView(
            id=item.id if _SAFE_VIEW_ID_RE.match(item.id) else "pack-view",
            label=label,
            route=sanitize_url(item.route),
            endpoint=sanitize_url(item.endpoint),
            source=source,
            description=item.description,
            private_quarantined=is_private,
            order=_parse_int_order(item.order, 100),
        )
    if not isinstance(item, dict):
        return None
    raw_id = str(item.get("id", "")).strip().lower()
    if not raw_id or not _SAFE_VIEW_ID_RE.match(raw_id):
        return None
    label = str(item.get("label", raw_id)).strip()[:64]
    route = sanitize_url(str(item.get("route") or item.get("hash") or f"#view=pack-{raw_id}"))
    endpoint = sanitize_url(str(item.get("endpoint") or "/api/v1/packs"))
    source = str(item.get("pack") or item.get("source") or "pack").strip()[:48]
    description = str(item.get("description", "")).strip()[:200]
    is_private = (
        bool(item.get("private_quarantined", False))
        or (source in private_sources)
        or ("(Private)" in label)
    )
    order = _parse_int_order(item.get("order", 100), 100)
    return WorkbenchView(
        id=raw_id,
        label=label,
        route=route,
        endpoint=endpoint,
        source=source,
        description=description,
        private_quarantined=is_private,
        order=order,
    )


def collect_workbench_views(
    config: TqrConfig,
    registry: PackRegistry,
) -> list[WorkbenchView]:
    """Assemble core multi-pane OS views and dynamically registered pack views."""
    _ = config
    views: list[WorkbenchView] = [
        WorkbenchView(
            id="forge-repos",
            label="Forge Repos",
            route="#forge/repos",
            endpoint="/api/v1/forge/repos",
            source="core",
            description="Umbrella repositories and local Forge organizations.",
            order=10,
        ),
        WorkbenchView(
            id="agy-bridge",
            label="AGY Bridge",
            route="#view=agy-bridge",
            endpoint="/api/v1/agy/status",
            source="core",
            description="Bidirectional agy <-> OS bridge: sessions, 20k budgets, hooks telemetry, and dry-run sync.",
            order=20,
        ),
        WorkbenchView(
            id="factory",
            label="Factory",
            route="#view=factory",
            endpoint="/api/v1/factory/lines",
            source="core",
            description="Open Factory Spec lines, OFS validator, and work orders.",
            order=40,
        ),
        WorkbenchView(
            id="workforce",
            label="Workforce",
            route="#view=workforce",
            endpoint="/api/v1/os/workforce/summary",
            source="core",
            description="Bernstein-disjoint pod coordination and telemetry.",
            order=45,
        ),
        WorkbenchView(
            id="framework",
            label="Framework",
            route="#view=framework",
            endpoint="/api/v1/control-plane/overview",
            source="core",
            description="Control plane, 8,000-char hook simulator, batteries, and packs.",
            order=50,
        ),
        WorkbenchView(
            id="plugins",
            label="Plugins",
            route="#view=plugins",
            endpoint="/api/v1/plugins",
            source="core",
            description="Modular plugin catalog: install, activate, deactivate, and update packs & batteries.",
            order=52,
        ),
        WorkbenchView(
            id="observability",
            label="Observability",
            route="#view=observability",
            endpoint="/api/v1/observability/overview",
            source="core",
            description="Structured logs, hash-chained audit ledger, 6-state service monitor, self-healing, and multi-format exports.",
            order=54,
        ),
        WorkbenchView(
            id="os-gateway",
            label="Gateway & Profiles",
            route="#view=gateway",
            endpoint="/api/v1/os/gateway",
            source="core",
            description="Opaque PackGateway codecs/tools, generations, and multi-machine profiles.",
            order=55,
        ),
        WorkbenchView(
            id="evolution",
            label="Evolution & Homeostasis",
            route="#view=evolution",
            endpoint="/api/v1/evolution/status",
            source="core",
            description="Bio-cybernetic homeostasis, epistasis matrix, Tinbergen 4Q & mutation shock governor.",
            order=56,
        ),
        WorkbenchView(
            id="os-compute",
            label="Compute & Containers",
            route="#view=compute",
            endpoint="/api/v1/os/compute",
            source="core",
            description="CPU-first / local GPU / Colab CU router and Docker/WSL2 container profiles.",
            order=60,
        ),
        WorkbenchView(
            id="studio-palace",
            label="Palace",
            route="#view=studio?tab=palace",
            endpoint="/api/v1/palace/wings",
            source="core",
            description="Dynamic pack-contributed knowledge wings and cross-wing tunnels.",
            order=65,
        ),
        WorkbenchView(
            id="studio-vaults",
            label="Vaults",
            route="#view=vaults",
            endpoint="/api/v1/vaults",
            source="core",
            description="Read-only FTS5 SQLite vaults (mode=ro&immutable=1) and bounded search.",
            order=70,
        ),
        WorkbenchView(
            id="studio-kaizen",
            label="Kaizen",
            route="#view=studio?tab=kaizen",
            endpoint="/api/v1/os/kaizen/overview",
            source="core",
            description="ADR ledger, generation history, backups, and rollback controls.",
            order=75,
        ),
        WorkbenchView(
            id="event-spine",
            label="Event Spine",
            route="#view=events",
            endpoint="/api/v1/os/telemetry",
            source="core",
            description="Pulse telemetry rollups and live SSE Event Spine stream.",
            order=80,
        ),
    ]

    private_sources = frozenset(
        p.name
        for p in registry.list_packs()
        if getattr(p, "private_quarantined", False) or getattr(p, "tier", "") == "private"
    )

    seen_ids = {view.id for view in views}
    raw_batches = registry.pm.hook.register_workbench_views()
    for batch in raw_batches:
        if not batch:
            continue
        entries = batch if isinstance(batch, (list, tuple)) else [batch]
        for entry in entries:
            normalized = _normalize_pack_view(entry, private_sources=private_sources)
            if normalized is None or normalized.id in seen_ids:
                continue
            seen_ids.add(normalized.id)
            views.append(normalized)

    indexed = list(enumerate(views))
    indexed.sort(key=lambda pair: (pair[1].order, pair[0]))
    return [pair[1] for pair in indexed]


def _classify_sidebar_ring(view: WorkbenchView) -> str:
    """Assign a view to one of the generic OS sidebar rings."""
    if view.id in _COGNITIVE_OS_IDS:
        return "cognitive-os"
    if view.id in _DELIVERY_FACTORY_IDS:
        return "delivery-factory"
    if view.id in _ENTERPRISE_OPS_IDS or view.id.endswith("-maintenance"):
        return "enterprise-ops"
    if view.private_quarantined or "(Private)" in view.label:
        return "private-studios"
    if view.source.startswith("battery-"):
        return "starter-batteries"
    return "domain-studios"


def _icon_for_view(view: WorkbenchView) -> tuple[str, str]:
    """Return a compact (glyph, color) icon badge tuple for a navigation item."""
    if view.id in _VIEW_ICON_MAP:
        return _VIEW_ICON_MAP[view.id]
    if view.id.endswith("-maintenance"):
        return ("M", "amber")
    if view.private_quarantined:
        return ("L", "amber")
    if view.source.startswith("battery-"):
        return ("B", "cyan")
    alnum = "".join(ch for ch in view.label if ch.isalnum())
    return ((alnum[:1] or "D").upper(), "blue")


def _validate_pack_asset_url(
    raw_url: Any,
    pack_name: str,
    active_packs: set[str],
) -> str | None:
    """Strictly validate a pack-owned static asset URL (zero CDN, zero XSS, zero traversal)."""
    if not isinstance(raw_url, str) or not pack_name or pack_name not in active_packs:
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    lowered = cleaned.lower()
    if any(
        lowered.startswith(bad)
        for bad in ("javascript:", "http://", "https://", "data:", "vbscript:", "file:", "//")
    ):
        return None
    if ".." in cleaned or "\\" in cleaned or any(ch in cleaned for ch in ("\n", "\r", "\x00", '"', "'", "<", ">")):
        return None
    expected_prefix = f"/api/v1/packs/{pack_name}/"
    if not cleaned.startswith(expected_prefix):
        return None
    if len(cleaned) <= len(expected_prefix):
        return None
    if not _SAFE_PACK_ASSET_PATH_RE.fullmatch(cleaned):
        return None
    if ".." in cleaned.split("/"):
        return None
    return cleaned


def _resolve_enqueued_workbench_assets(
    registry: PackRegistry,
    active_packs: set[str],
) -> tuple[list[tuple[int, str, str]], list[tuple[int, str, str]], list[str]]:
    """Collect, validate, deduplicate, and priority-sort plugin CSS & ES6 module scripts."""
    css_by_url: dict[str, tuple[int, str, str]] = {}
    js_by_url: dict[str, tuple[int, str, str]] = {}
    enqueued_sources: set[str] = set()

    for entry_obj in collect_workbench_assets(registry):
        entry: Any = entry_obj
        if not isinstance(entry, dict):
            continue
        pack_name = str(entry.get("pack") or entry.get("source") or "").strip()
        if not pack_name or pack_name not in active_packs:
            continue

        raw_sheets = entry.get("stylesheets")
        if isinstance(raw_sheets, (list, tuple)):
            for item in raw_sheets:
                if isinstance(item, dict):
                    href = item.get("href") or item.get("url")
                    prio = _parse_int_order(item.get("priority", 10), 10)
                else:
                    href = item
                    prio = 10
                valid_href = _validate_pack_asset_url(href, pack_name, active_packs)
                if valid_href is None:
                    continue
                prev = css_by_url.get(valid_href)
                if prev is None or prio < prev[0]:
                    css_by_url[valid_href] = (prio, pack_name, valid_href)

        raw_scripts = entry.get("module_scripts")
        if isinstance(raw_scripts, (list, tuple)):
            for item in raw_scripts:
                if isinstance(item, dict):
                    src = item.get("src") or item.get("url")
                    prio = _parse_int_order(item.get("priority", 10), 10)
                else:
                    src = item
                    prio = 10
                valid_src = _validate_pack_asset_url(src, pack_name, active_packs)
                if valid_src is None:
                    continue
                enqueued_sources.add(pack_name)
                prev = js_by_url.get(valid_src)
                if prev is None or prio < prev[0]:
                    js_by_url[valid_src] = (prio, pack_name, valid_src)

    sorted_css = sorted(css_by_url.values(), key=lambda t: (t[0], t[1], t[2]))
    sorted_js = sorted(js_by_url.values(), key=lambda t: (t[0], t[1], t[2]))
    return sorted_css, sorted_js, sorted(enqueued_sources)


def _brand_monogram(display_name: str, slug: str) -> str:
    """Compute a safe 1-character uppercase brand mark for the sidebar header."""
    cleaned = "".join(ch for ch in str(slug or "") if ch.isalnum())
    if not cleaned:
        cleaned = "".join(ch for ch in str(display_name or "") if ch.isalnum())
    return html.escape((cleaned[:1] or "O").upper(), quote=True)


def _safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for inline script tags without breaking out of </script>."""
    return (
        json.dumps(data, ensure_ascii=True)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


def render_workbench_html(
    config: TqrConfig,
    registry: PackRegistry,
) -> str:
    """Render Zero-CDN WCAG 2.2 AA `<Display Name> OS` multi-pane Workbench HTML."""
    display_name = html.escape(config.identity.display_name, quote=True)
    slug = html.escape(config.identity.slug, quote=True)
    protocol = html.escape(config.identity.pack_protocol, quote=True)
    active_profile = html.escape(config.active_profile, quote=True)
    version_safe = html.escape(__version__, quote=True)
    brand_mark = _brand_monogram(config.identity.display_name, config.identity.slug)

    views = collect_workbench_views(config, registry)
    discovered_packs = registry.list_packs()
    pack_summaries = [
        {
            "name": str(getattr(pack, "name", "")),
            "version": str(getattr(pack, "version", "0.0.0")),
            "tier": str(getattr(pack, "tier", "public")),
            "private_quarantined": bool(
                getattr(pack, "private_quarantined", False)
                or getattr(pack, "tier", "") == "private"
            ),
        }
        for pack in discovered_packs
    ]

    ring_buckets: dict[str, list[str]] = {key: [] for key, _ in _RING_ORDER}
    for idx, view in enumerate(views):
        safe_route = html.escape(sanitize_url(view.route), quote=True)
        safe_id = html.escape(view.id, quote=True)
        safe_label = html.escape(view.label, quote=True)
        glyph, color = _icon_for_view(view)
        safe_glyph = html.escape(glyph, quote=True)
        safe_color = html.escape(color, quote=True)
        active_cls = " active" if idx == 0 else ""
        aria_sel = "true" if idx == 0 else "false"
        aria_cur = ' aria-current="page"' if idx == 0 else ""
        priv_badge = '<span class="os-priv-badge">PRIVATE</span>' if view.private_quarantined else ""
        link_html = (
            f'<a class="os-nav-btn nav-tab{active_cls}" role="tab" aria-selected="{aria_sel}"'
            f'{aria_cur} data-view-id="{safe_id}" '
            f'data-private="{"true" if view.private_quarantined else "false"}" '
            f'href="{safe_route}" title="{safe_label}">'
            f'<span class="os-icon-badge" aria-hidden="true" data-color="{safe_color}">{safe_glyph}</span>'
            f'<span class="os-label">{safe_label}</span>'
            f"{priv_badge}</a>"
        )
        ring_buckets[_classify_sidebar_ring(view)].append(link_html)

    sidebar_rings_html: list[str] = []
    for ring_key, ring_title in _RING_ORDER:
        items = ring_buckets.get(ring_key, [])
        if not items:
            continue
        sidebar_rings_html.append(
            f'<div class="os-rail-group" data-ring="{html.escape(ring_key, quote=True)}">'
            f'<div class="os-rail-group-label">{html.escape(ring_title, quote=True)}</div>'
            f'{"".join(items)}'
            f"</div>"
        )

    private_view_count = sum(1 for view in views if view.private_quarantined)
    if private_view_count > 0:
        quarantine_pill_cls = "os-priv-badge os-quarantine-priv"
        quarantine_pill_text = f"PRIVATE LOCAL ({private_view_count})"
        quarantine_flag = "true"
    else:
        quarantine_pill_cls = "os-pub-badge os-quarantine-pub"
        quarantine_pill_text = "PUBLIC CLEAN-ROOM"
        quarantine_flag = "false"

    active_pack_names = {
        str(getattr(pack, "name", "")).strip()
        for pack in discovered_packs
        if getattr(pack, "name", "")
    }
    enqueued_stylesheets, enqueued_scripts, enqueued_pack_sources = (
        _resolve_enqueued_workbench_assets(registry, active_pack_names)
    )
    os_tokens_link_tag = "".join(
        f'\n  <link rel="stylesheet" href="{html.escape(href, quote=True)}" />'
        for _prio, _pack, href in enqueued_stylesheets
    )
    eager_studio_tag = "".join(
        f'\n  <script type="module" src="{html.escape(src, quote=True)}"></script>'
        for _prio, _pack, src in enqueued_scripts
    )

    maintenance_id = f"{config.identity.slug}-maintenance"
    maintenance_route = f"#{maintenance_id}"
    views_json = _safe_json_for_script([asdict(v) for v in views])
    meta_json = _safe_json_for_script(
        {
            "display_name": config.identity.display_name,
            "slug": config.identity.slug,
            "version": __version__,
            "pack_protocol": config.identity.pack_protocol,
            "active_profile": config.active_profile,
            "port": config.server_port,
            "private_view_count": private_view_count,
            "packs": pack_summaries,
            "enqueued_pack_sources": enqueued_pack_sources,
            "maintenance_id": maintenance_id,
            "maintenance_route": maintenance_route,
        }
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark" data-surface="os-2027">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{display_name} OS Workbench</title>
  <style>
    :root,
    [data-theme="dark"] {{
      --os-bg: #0b0f14;
      --os-surface: #121821;
      --os-surface-elev: #1a2230;
      --os-surface-overlay: #212b3b;
      --os-border: #2a3444;
      --os-border-control: #52627a;
      --os-border-subtle: #1e2633;
      --os-text: #e6edf3;
      --os-text-muted: #93a0b2;
      --os-heading: #f3f7fb;
      --gh-green: #238636;
      --gh-green-bright: #3fb950;
      --gh-green-bg: rgba(35, 134, 54, 0.18);
      --gh-blue: #58a6ff;
      --gh-blue-bg: rgba(88, 166, 255, 0.15);
      --gh-purple: #d2a8ff;
      --gh-purple-bg: rgba(210, 168, 255, 0.16);
      --gh-amber: #f0b429;
      --gh-amber-bg: rgba(240, 180, 41, 0.16);
      --gh-red: #ff7b72;
      --gh-red-bg: rgba(255, 123, 114, 0.16);
      --gh-cyan: #39d0d8;
      --gh-cyan-bg: rgba(57, 208, 216, 0.15);
      --gh-gold: #f0b429;
      --gh-gold-bg: rgba(240, 180, 41, 0.16);
      --os-accent: var(--gh-blue);
      --os-accent-solid: #1f6feb;
      --os-ok: var(--gh-green-bright);
      --os-ok-bg: rgba(63, 185, 80, 0.14);
      --os-warn: var(--gh-amber);
      --os-warn-bg: var(--gh-amber-bg);
      --os-err: var(--gh-red);
      --os-err-bg: var(--gh-red-bg);
      --os-font-sans: "Inter", "IBM Plex Sans", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
      --os-font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
      --os-text-xs: 0.75rem;
      --os-text-sm: 0.8125rem;
      --os-text-base: 0.875rem;
      --os-text-md: 1rem;
      --os-text-lg: 1.25rem;
      --os-text-xl: 1.5rem;
      --os-sp-1: 4px;
      --os-sp-2: 8px;
      --os-sp-3: 12px;
      --os-sp-4: 16px;
      --os-sp-5: 20px;
      --os-radius-sm: 6px;
      --os-radius-md: 8px;
      --os-radius-lg: 12px;
      --os-radius-pill: 999px;
      --os-rail-w: 232px;
      --os-rail-collapsed-w: 60px;
      --os-topbar-h: 48px;
      --os-drawer-w: min(560px, 94vw);
      --os-shadow-drawer: -12px 0 32px rgba(0, 0, 0, 0.48);
      --os-z-sticky: 20;
      --os-z-drawer: 1050;
      --os-z-palette: 1100;
      --os-z-toast: 1150;
    }}
    [data-theme="light"] {{
      --os-bg: #f6f8fa;
      --os-surface: #ffffff;
      --os-surface-elev: #eef2f7;
      --os-surface-overlay: #e4eaf2;
      --os-border: #d0d7de;
      --os-border-control: #6e7781;
      --os-border-subtle: #e5e9ef;
      --os-text: #1f2328;
      --os-text-muted: #57606a;
      --os-heading: #0f172a;
      --gh-green: #116329;
      --gh-green-bright: #116329;
      --gh-green-bg: rgba(17, 99, 41, 0.12);
      --gh-blue: #0550ae;
      --gh-blue-bg: rgba(5, 80, 174, 0.11);
      --gh-purple: #6b21a8;
      --gh-purple-bg: rgba(107, 33, 168, 0.11);
      --gh-amber: #7c4a03;
      --gh-amber-bg: rgba(124, 74, 3, 0.12);
      --gh-red: #b91c1c;
      --gh-red-bg: rgba(185, 28, 28, 0.11);
      --gh-cyan: #075985;
      --gh-cyan-bg: rgba(7, 89, 133, 0.11);
      --gh-gold: #7c4a03;
      --gh-gold-bg: rgba(124, 74, 3, 0.13);
      --os-accent: #0550ae;
      --os-accent-solid: #0550ae;
      --os-ok: #116329;
      --os-ok-bg: rgba(17, 99, 41, 0.12);
      --os-warn: #7c4a03;
      --os-warn-bg: rgba(124, 74, 3, 0.12);
      --os-err: #b91c1c;
      --os-err-bg: rgba(185, 28, 28, 0.12);
      --os-shadow-drawer: -12px 0 32px rgba(15, 23, 42, 0.18);
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    [hidden] {{ display: none !important; }}
    html, body {{
      margin: 0;
      padding: 0;
      background: var(--os-bg);
      color: var(--os-text);
      font-family: var(--os-font-sans);
      font-size: var(--os-text-base);
      line-height: 1.5;
      min-height: 100vh;
    }}
    :focus-visible {{
      outline: 2px solid var(--os-accent);
      outline-offset: 2px;
    }}
    .os-skip-link {{
      position: fixed;
      top: -100px;
      left: var(--os-sp-3);
      z-index: 1200;
      padding: var(--os-sp-2) var(--os-sp-4);
      background: var(--os-accent-solid);
      color: #ffffff;
      border-radius: var(--os-radius-sm);
      text-decoration: none;
      font-weight: 600;
    }}
    .os-skip-link:focus-visible {{ top: var(--os-sp-2); }}
    .os-app {{
      display: grid;
      grid-template-columns: var(--os-rail-w) minmax(0, 1fr);
      grid-template-rows: var(--os-topbar-h) minmax(0, 1fr);
      grid-template-areas:
        "rail topbar"
        "rail main";
      min-height: 100vh;
      max-width: 100vw;
    }}
    .os-app.os-rail-collapsed {{
      grid-template-columns: var(--os-rail-collapsed-w) minmax(0, 1fr);
    }}
    .os-rail {{
      grid-area: rail;
      position: sticky;
      top: 0;
      height: 100vh;
      display: flex;
      flex-direction: column;
      background: var(--os-surface);
      border-right: 1px solid var(--os-border);
      padding: var(--os-sp-3) var(--os-sp-2);
      gap: var(--os-sp-2);
      z-index: var(--os-z-sticky);
      overflow-y: auto;
    }}
    .os-brand {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--os-sp-2);
      padding: var(--os-sp-1) var(--os-sp-2) var(--os-sp-3);
      border-bottom: 1px solid var(--os-border-subtle);
      color: var(--os-heading);
      font-weight: 700;
      font-size: var(--os-text-md);
      white-space: nowrap;
    }}
    .os-brand-wrap {{
      display: inline-flex;
      align-items: center;
      gap: var(--os-sp-2);
      min-width: 0;
      overflow: hidden;
    }}
    .os-brand-mark {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 26px;
      height: 26px;
      border-radius: var(--os-radius-sm);
      background-color: var(--os-accent-solid);
      background-image: linear-gradient(135deg, var(--gh-blue), var(--gh-purple));
      color: #ffffff;
      font-size: var(--os-text-sm);
      font-weight: 800;
      flex-shrink: 0;
    }}
    .os-brand-text {{
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .os-nav {{
      display: flex;
      flex-direction: column;
      gap: 4px;
      flex: 1;
    }}
    .os-rail-group {{
      display: flex;
      flex-direction: column;
      gap: 2px;
    }}
    .os-rail-group + .os-rail-group {{
      margin-top: 6px;
      padding-top: 6px;
      border-top: 1px solid var(--os-border-subtle);
    }}
    .os-rail-group-label {{
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--os-text-muted);
      padding: 2px var(--os-sp-2) 4px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      user-select: none;
    }}
    .os-rail-group[data-ring="private-studios"] {{
      background: rgba(240, 180, 41, 0.06);
      border: 1px dashed rgba(240, 180, 41, 0.38);
      border-radius: var(--os-radius-md);
      padding: 6px 4px;
    }}
    a.os-nav-btn {{
      text-decoration: none;
    }}
    .os-nav-btn {{
      display: flex;
      align-items: center;
      gap: var(--os-sp-2);
      width: 100%;
      min-height: 36px;
      padding: 5px var(--os-sp-2);
      border: 0;
      border-radius: var(--os-radius-sm);
      background: transparent;
      color: var(--os-text-muted);
      font: inherit;
      font-size: var(--os-text-sm);
      font-weight: 500;
      cursor: pointer;
      text-align: left;
      white-space: nowrap;
      transition: background 0.12s ease, color 0.12s ease;
    }}
    .os-nav-btn:hover {{
      background: var(--os-surface-elev);
      color: var(--os-text);
    }}
    .os-nav-btn.active,
    .os-nav-btn[aria-current="page"] {{
      background: var(--os-surface-elev);
      color: var(--os-heading);
      box-shadow: inset 3px 0 0 var(--os-accent);
      font-weight: 600;
    }}
    .os-nav-btn[data-private="true"].active {{
      box-shadow: inset 3px 0 0 var(--gh-amber);
    }}
    .os-label {{
      flex: 1;
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .os-icon-badge {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 24px;
      height: 24px;
      border-radius: var(--os-radius-sm);
      font-size: 12px;
      font-weight: 700;
      font-family: var(--os-font-mono);
      line-height: 1;
      flex-shrink: 0;
      border: 1px solid var(--os-border);
      background: var(--os-surface-overlay);
      color: var(--os-text);
    }}
    .os-icon-badge[data-color="blue"] {{ background: var(--gh-blue-bg); color: var(--gh-blue); border-color: rgba(88, 166, 255, 0.4); }}
    .os-icon-badge[data-color="green"] {{ background: var(--gh-green-bg); color: var(--gh-green-bright); border-color: rgba(63, 185, 80, 0.42); }}
    .os-icon-badge[data-color="purple"] {{ background: var(--gh-purple-bg); color: var(--gh-purple); border-color: rgba(163, 113, 247, 0.42); }}
    .os-icon-badge[data-color="cyan"] {{ background: var(--gh-cyan-bg); color: var(--gh-cyan); border-color: rgba(57, 197, 207, 0.42); }}
    .os-icon-badge[data-color="amber"] {{ background: var(--gh-amber-bg); color: var(--gh-amber); border-color: rgba(210, 153, 34, 0.42); }}
    .os-icon-badge[data-color="gold"] {{ background: var(--gh-gold-bg); color: var(--gh-gold); border-color: rgba(227, 179, 65, 0.45); }}
    .os-rail-foot {{
      border-top: 1px solid var(--os-border-subtle);
      padding-top: var(--os-sp-2);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}
    .os-rail-foot-links {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 6px;
    }}
    .os-app.os-rail-collapsed .os-label,
    .os-app.os-rail-collapsed .os-brand-text,
    .os-app.os-rail-collapsed .os-brand-wrap,
    .os-app.os-rail-collapsed .os-priv-badge,
    .os-app.os-rail-collapsed .os-rail-foot-links {{
      display: none;
    }}
    .os-app.os-rail-collapsed .os-brand {{
      justify-content: center;
      padding-inline: 2px;
    }}
    .os-app.os-rail-collapsed .os-nav-btn {{
      justify-content: center;
      padding-inline: 0;
    }}
    .os-app.os-rail-collapsed .os-rail-group-label {{
      font-size: 0;
      line-height: 0;
      padding: 0;
      margin: 2px 6px 4px;
      height: 1px;
      background: var(--os-border-subtle);
    }}
    .os-topbar {{
      grid-area: topbar;
      position: sticky;
      top: 0;
      height: var(--os-topbar-h);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--os-sp-2);
      padding: 0 var(--os-sp-4);
      background: var(--os-surface);
      border-bottom: 1px solid var(--os-border);
      z-index: var(--os-z-sticky);
      min-width: 0;
    }}
    .os-topbar-left,
    .os-topbar-right,
    .os-status-strip {{
      display: flex;
      align-items: center;
      gap: var(--os-sp-2);
      min-width: 0;
    }}
    .os-topbar-left {{
      flex: 1 1 auto;
      overflow: hidden;
    }}
    .os-topbar-right {{
      flex: 0 0 auto;
      white-space: nowrap;
    }}
    .os-status-strip {{
      flex-wrap: nowrap;
      overflow-x: auto;
      scrollbar-width: none;
    }}
    .os-crumb {{
      font-size: var(--os-text-sm);
      font-weight: 600;
      color: var(--os-heading);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .os-main {{
      grid-area: main;
      padding: var(--os-sp-4) var(--os-sp-5);
      min-width: 0;
      container-type: inline-size;
    }}
    .os-view-mount {{
      min-width: 0;
      max-width: 1920px;
      margin-inline: auto;
      display: flex;
      flex-direction: column;
      gap: var(--os-sp-3);
    }}
    .os-view-header {{
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: var(--os-sp-2);
      padding-bottom: var(--os-sp-3);
      border-bottom: 1px solid var(--os-border-subtle);
      margin-bottom: var(--os-sp-3);
    }}
    .os-view-header-main {{
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-width: 0;
    }}
    .os-view-title {{
      margin: 0;
      font-size: var(--os-text-lg);
      font-weight: 700;
      color: var(--os-heading);
      line-height: 1.25;
    }}
    .os-view-desc {{
      margin: 0;
      font-size: var(--os-text-sm);
      color: var(--os-text-muted);
    }}
    .os-priv-badge {{
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 7px;
      border-radius: 999px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      background: rgba(240, 180, 41, 0.16);
      color: var(--gh-amber, #f0b429);
      border: 1px solid rgba(240, 180, 41, 0.48);
      white-space: nowrap;
    }}
    .os-pub-badge {{
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 7px;
      border-radius: 999px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      background: rgba(63, 185, 80, 0.14);
      color: var(--os-ok, #3fb950);
      border: 1px solid rgba(63, 185, 80, 0.42);
      white-space: nowrap;
    }}
    .os-priv-ribbon {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 14px;
      border-radius: var(--os-radius-md);
      background: linear-gradient(90deg, rgba(127, 29, 29, 0.34), rgba(180, 83, 9, 0.24));
      border: 1px solid rgba(255, 123, 114, 0.55);
      color: var(--os-heading);
      font-size: 12px;
      font-weight: 600;
    }}
    [data-theme="light"] .os-priv-ribbon {{
      background: linear-gradient(90deg, rgba(185, 28, 28, 0.12), rgba(180, 83, 9, 0.12));
      border-color: rgba(185, 28, 28, 0.45);
      color: #7f1d1d;
    }}
    .os-quarantine-card {{
      border: 1px solid rgba(240, 180, 41, 0.48);
      box-shadow: inset 3px 0 0 var(--gh-amber, #f0b429);
    }}
    .os-quarantine-priv {{
      cursor: pointer;
      background: rgba(180, 83, 9, 0.22);
      border-color: rgba(255, 123, 114, 0.55);
      color: var(--gh-amber);
    }}
    .os-quarantine-pub {{
      cursor: pointer;
    }}
    .os-row {{ display: flex; align-items: center; gap: var(--os-sp-2); flex-wrap: wrap; }}
    .os-row-between {{ display: flex; align-items: center; justify-content: space-between; gap: var(--os-sp-2); flex-wrap: wrap; }}
    .os-stack {{ display: flex; flex-direction: column; gap: var(--os-sp-3); }}
    .os-card {{
      background: var(--os-surface);
      border: 1px solid var(--os-border);
      border-radius: var(--os-radius-md);
      padding: var(--os-sp-4);
      min-width: 0;
    }}
    .os-muted {{ color: var(--os-text-muted); font-size: var(--os-text-sm); }}
    .os-pill {{
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px var(--os-sp-2);
      border-radius: var(--os-radius-pill);
      border: 1px solid var(--os-border);
      background: var(--os-surface-elev);
      color: var(--os-text-muted);
      font-size: var(--os-text-xs);
      font-weight: 600;
      text-decoration: none;
      white-space: nowrap;
    }}
    .os-pill-btn {{
      cursor: pointer;
      font-family: inherit;
    }}
    .os-pill-btn:hover {{
      border-color: var(--os-accent);
      color: var(--os-heading);
    }}
    .os-btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      min-height: 30px;
      padding: 4px 10px;
      border-radius: var(--os-radius-sm);
      border: 1px solid var(--os-border-control);
      background: var(--os-surface-elev);
      color: var(--os-text);
      font: inherit;
      font-size: var(--os-text-xs);
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      white-space: nowrap;
    }}
    .os-btn:hover {{ border-color: var(--os-accent); color: var(--os-heading); }}
    .os-btn-sm {{ min-height: 26px; padding: 2px 8px; font-size: var(--os-text-xs); }}
    .os-btn-ghost {{ background: transparent; border-color: transparent; }}
    .os-btn-warn {{ background: var(--os-warn-bg); border-color: var(--os-warn); color: var(--os-warn); }}
    .os-cmdk-trigger kbd {{
      border: 1px solid var(--os-border);
      border-radius: 4px;
      padding: 0 4px;
      font-size: 11px;
      font-family: var(--os-font-mono);
      background: var(--os-bg);
      color: var(--os-text-muted);
    }}
    .os-input {{
      min-height: 32px;
      padding: 4px 10px;
      border: 1px solid var(--os-border-control);
      border-radius: var(--os-radius-sm);
      background: var(--os-bg);
      color: var(--os-text);
      font: inherit;
      font-size: var(--os-text-sm);
    }}
    .os-kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: var(--os-sp-3);
      margin-bottom: var(--os-sp-3);
    }}
    .os-kpi-card {{
      background: var(--os-surface);
      border: 1px solid var(--os-border);
      border-radius: var(--os-radius-md);
      padding: var(--os-sp-3);
    }}
    .os-kpi-label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--os-text-muted);
    }}
    .os-kpi-value {{
      font-size: var(--os-text-lg);
      font-weight: 700;
      color: var(--os-accent);
      margin-top: 2px;
      word-break: break-word;
    }}
    .os-table-wrap {{
      overflow-x: auto;
      border: 1px solid var(--os-border);
      border-radius: var(--os-radius-md);
      background: var(--os-surface);
    }}
    .os-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: var(--os-text-sm);
    }}
    .os-table th, .os-table td {{
      padding: 8px 12px;
      border-bottom: 1px solid var(--os-border-subtle);
      text-align: left;
    }}
    .os-table th {{
      background: var(--os-surface-elev);
      color: var(--os-text-muted);
      font-weight: 600;
    }}
    .os-list-btn {{
      width: 100%;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 10px;
      border: 1px solid var(--os-border-subtle);
      border-radius: var(--os-radius-sm);
      background: var(--os-bg);
      color: var(--os-text);
      font: inherit;
      font-size: var(--os-text-sm);
      text-align: left;
      cursor: pointer;
    }}
    .os-list-btn:hover {{
      border-color: var(--os-accent);
      background: var(--os-surface-elev);
    }}
    .os-code-view {{
      margin: 0;
      padding: var(--os-sp-3);
      background: var(--os-bg);
      border: 1px solid var(--os-border);
      border-radius: var(--os-radius-sm);
      font-family: var(--os-font-mono);
      font-size: var(--os-text-xs);
      color: var(--os-text);
      overflow: auto;
      max-height: 70vh;
      white-space: pre;
    }}
    aside#os-drawer.os-drawer {{
      position: fixed;
      top: 0;
      right: 0;
      bottom: 0;
      width: var(--os-drawer-w, min(560px, 94vw));
      max-width: 100vw;
      height: 100vh;
      background: var(--os-surface);
      border-left: 1px solid var(--os-border);
      z-index: var(--os-z-drawer, 1050);
      display: flex;
      flex-direction: column;
      box-shadow: var(--os-shadow-drawer);
      overflow: hidden;
    }}
    .os-drawer-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--os-sp-3);
      padding: var(--os-sp-3) var(--os-sp-4);
      border-bottom: 1px solid var(--os-border);
    }}
    .os-drawer-header h2 {{
      margin: 0;
      font-size: var(--os-text-md);
      color: var(--os-heading);
    }}
    .os-drawer-body {{
      flex: 1;
      overflow-y: auto;
      padding: var(--os-sp-4);
      display: flex;
      flex-direction: column;
      gap: var(--os-sp-3);
    }}
    .os-cmdk-backdrop {{
      position: fixed;
      inset: 0;
      background: rgba(4, 7, 11, 0.72);
      z-index: var(--os-z-palette, 1100);
      display: flex;
      align-items: flex-start;
      justify-content: center;
      padding-top: 10vh;
    }}
    .os-cmdk-dialog {{
      width: min(600px, 92vw);
      background: var(--os-surface);
      border: 1px solid var(--os-accent);
      border-radius: var(--os-radius-lg);
      overflow: hidden;
      box-shadow: 0 20px 48px rgba(0, 0, 0, 0.55);
    }}
    .os-cmdk-dialog input {{
      width: 100%;
      border: 0;
      border-bottom: 1px solid var(--os-border);
      border-radius: 0;
      padding: 12px 16px;
      font-size: var(--os-text-md);
      background: var(--os-bg);
      color: var(--os-text);
    }}
    .os-cmdk-list {{
      max-height: 360px;
      overflow-y: auto;
      padding: 8px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }}
    .os-cmdk-item {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      width: 100%;
      text-align: left;
      padding: 8px 12px;
      border: 1px solid transparent;
      border-radius: var(--os-radius-sm);
      background: transparent;
      color: var(--os-text);
      cursor: pointer;
      font: inherit;
      font-size: var(--os-text-sm);
    }}
    .os-cmdk-item.active, .os-cmdk-item:hover {{
      border-color: var(--os-accent);
      background: var(--gh-blue-bg);
      color: var(--os-heading);
    }}
    .os-toasts {{
      position: fixed;
      bottom: var(--os-sp-4);
      right: var(--os-sp-4);
      z-index: var(--os-z-toast, 1150);
      display: flex;
      flex-direction: column;
      gap: var(--os-sp-2);
      max-width: min(380px, 92vw);
    }}
    .os-toast {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--os-sp-3);
      padding: 8px 12px;
      border-radius: var(--os-radius-sm);
      border: 1px solid var(--os-border);
      border-left: 3px solid var(--os-accent);
      background: var(--os-surface-overlay);
      color: var(--os-heading);
      font-size: var(--os-text-sm);
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
    }}
    .os-toast-ok, .os-toast[data-kind="success"] {{ border-left-color: var(--os-ok); }}
    .os-toast-warn, .os-toast[data-kind="warn"] {{ border-left-color: var(--os-warn); }}
    .os-toast-error, .os-toast[data-kind="error"] {{ border-left-color: var(--os-err); }}
    @media (max-width: 960px) {{
      .os-app {{
        grid-template-columns: var(--os-rail-collapsed-w) minmax(0, 1fr);
      }}
      .os-rail .os-label,
      .os-rail .os-brand-text,
      .os-rail .os-priv-badge,
      .os-rail .os-rail-foot-links {{
        display: none;
      }}
      .os-status-strip {{
        display: none;
      }}
    }}
  </style>{os_tokens_link_tag}
</head>
<body>
  <a class="os-skip-link" href="#main-content">Skip to main workspace</a>
  <div id="os-app" class="os-app">
    <aside id="os-sidebar" class="os-rail" aria-label="{display_name} OS Workbench Navigation">
      <div class="os-brand">
        <div class="os-brand-wrap">
          <span class="os-brand-mark" aria-hidden="true">{brand_mark}</span>
          <span class="os-brand-text">{display_name} OS</span>
        </div>
        <button id="os-sidebar-toggle" class="os-btn os-btn-sm os-btn-ghost" type="button" aria-expanded="true" aria-controls="os-sidebar" aria-label="Toggle navigation sidebar" title="Collapse sidebar">&laquo;</button>
      </div>
      <nav class="os-nav" role="tablist" aria-label="{display_name} OS Workbench Views">
        {"".join(sidebar_rings_html)}
      </nav>
      <div class="os-rail-foot">
        <div class="os-rail-foot-links">
          <a class="os-btn os-btn-sm" href="/api/v1/openapi.json" target="_blank" rel="noopener">OAS 3.1</a>
          <a class="os-btn os-btn-sm" href="/.well-known/agent.json" target="_blank" rel="noopener">Agent Card</a>
        </div>
        <button id="os-rail-theme-btn" class="os-btn os-btn-sm" type="button" aria-label="Toggle dark or light theme">
          <span aria-hidden="true">&#9680;</span>
          <span class="os-label">Theme: Dark</span>
        </button>
      </div>
    </aside>

    <header class="os-topbar" role="banner">
      <div class="os-topbar-left">
        <span id="os-crumb" class="os-crumb">{display_name} OS</span>
        <div class="os-status-strip" aria-label="Runtime status">
          <span class="os-pill">{slug}</span>
          <span class="os-pill">{active_profile}</span>
          <span class="os-pill">{protocol}</span>
          <span class="os-pill">v{version_safe}</span>
        </div>
      </div>
      <div class="os-topbar-right">
        <button id="os-quarantine-pill" class="os-pill os-pill-btn {quarantine_pill_cls}" type="button" data-quarantined="{quarantine_flag}" title="Open Quarantine and Egress Boundary Inspector">{quarantine_pill_text}</button>
        <div id="os-topbar-ext-strip" class="os-status-strip" aria-label="Pack status pills"></div>
        <button id="os-raw-btn" class="os-btn os-btn-sm" type="button" aria-label="Inspect raw API JSON payload">{{ }} Payload</button>
        <button id="os-theme-btn" class="os-btn os-btn-sm" type="button" aria-label="Toggle color theme">Theme</button>
        <button id="os-cmdk-trigger" class="os-btn os-btn-sm os-cmdk-trigger" type="button" aria-label="Open command palette">
          <span>Search</span>
          <kbd>Ctrl+K</kbd>
        </button>
      </div>
    </header>

    <main id="main-content" class="os-main" role="main">
      <div class="os-view-mount">
        <div id="os-priv-ribbon" class="os-priv-ribbon" role="status" aria-live="polite" hidden>
          <div class="os-row">
            <span class="os-priv-badge">PRIVATE · LOCAL-ONLY</span>
            <span id="os-priv-ribbon-reason">Quarantined local surface — zero public egress.</span>
          </div>
          <button id="os-priv-ribbon-inspect" class="os-btn os-btn-sm os-btn-warn" type="button">Inspect Boundary</button>
        </div>

        <section class="os-workspace-pane" role="tabpanel" aria-live="polite">
          <header class="os-view-header">
            <div class="os-view-header-main">
              <div class="os-row">
                <h1 id="view-title" class="os-view-title">{display_name} OS</h1>
                <span id="view-source-badge" class="os-pill">core</span>
                <span id="view-priv-tag" class="os-pub-badge">PUBLIC</span>
              </div>
              <p id="view-desc" class="os-view-desc"></p>
            </div>
            <div id="view-links" class="os-row"></div>
          </header>
          <div id="view-studio" class="studio-panel"></div>
          <div id="view-interactive" class="interactive-panel"></div>
          <pre id="view-output" class="os-code-view" hidden></pre>
        </section>
      </div>
    </main>
  </div>

  <aside id="os-drawer" class="os-drawer" role="dialog" aria-modal="false" aria-labelledby="os-drawer-title" hidden>
    <div class="os-drawer-header">
      <h2 id="os-drawer-title">360° Inspector</h2>
      <button id="os-drawer-close" class="os-btn os-btn-sm" type="button" aria-label="Close inspector drawer">Close</button>
    </div>
    <div id="os-drawer-body" class="os-drawer-body"></div>
  </aside>

  <div id="os-cmdk" class="os-cmdk-backdrop" role="dialog" aria-modal="true" aria-label="Command Palette" hidden>
    <div class="os-cmdk-dialog">
      <input id="os-cmdk-input" type="search" placeholder="Jump to view or run command..." aria-label="Command palette search" />
      <div id="os-cmdk-list" class="os-cmdk-list" role="listbox"></div>
    </div>
  </div>

  <div id="os-toasts" class="os-toasts" aria-live="polite" aria-atomic="false"></div>

  <script>
    (function () {{
      "use strict";

      function escapeHtml(value) {{
        return String(value == null ? "" : value)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }}

      function sanitizeUrl(rawUrl) {{
        const trimmed = String(rawUrl == null ? "" : rawUrl).trim();
        if (!trimmed || trimmed.startsWith("//")) {{
          return "#forge/repos";
        }}
        const lower = trimmed.toLowerCase();
        if (
          lower.startsWith("javascript:") ||
          lower.startsWith("data:") ||
          lower.startsWith("vbscript:") ||
          lower.startsWith("file:")
        ) {{
          return "#forge/repos";
        }}
        if (
          trimmed.startsWith("#") ||
          trimmed.startsWith("/") ||
          trimmed.startsWith("https://") ||
          trimmed.startsWith("http://")
        ) {{
          return trimmed;
        }}
        return "#forge/repos";
      }}

      const VIEWS = {views_json};
      const META = {meta_json};
      const THEME_STORAGE_KEY = "tqr_os_theme";

      const appEl = document.getElementById("os-app");
      const sidebarToggleBtn = document.getElementById("os-sidebar-toggle");
      const crumbEl = document.getElementById("os-crumb");
      const quarantinePillBtn = document.getElementById("os-quarantine-pill");
      const topbarExtStripEl = document.getElementById("os-topbar-ext-strip");
      const rawBtn = document.getElementById("os-raw-btn");
      const themeBtn = document.getElementById("os-theme-btn");
      const railThemeBtn = document.getElementById("os-rail-theme-btn");
      const privRibbonEl = document.getElementById("os-priv-ribbon");
      const privRibbonReasonEl = document.getElementById("os-priv-ribbon-reason");
      const privRibbonInspectBtn = document.getElementById("os-priv-ribbon-inspect");
      const titleEl = document.getElementById("view-title");
      const sourceBadgeEl = document.getElementById("view-source-badge");
      const privTagEl = document.getElementById("view-priv-tag");
      const descEl = document.getElementById("view-desc");
      const linksEl = document.getElementById("view-links");
      const studioEl = document.getElementById("view-studio");
      const interactiveEl = document.getElementById("view-interactive");
      const outputEl = document.getElementById("view-output");
      const drawerEl = document.getElementById("os-drawer");
      const drawerTitleEl = document.getElementById("os-drawer-title");
      const drawerBodyEl = document.getElementById("os-drawer-body");
      const drawerCloseBtn = document.getElementById("os-drawer-close");
      const cmdkEl = document.getElementById("os-cmdk");
      const cmdkTriggerBtn = document.getElementById("os-cmdk-trigger");
      const cmdkInput = document.getElementById("os-cmdk-input");
      const cmdkList = document.getElementById("os-cmdk-list");
      const toastsEl = document.getElementById("os-toasts");

      const studioRenderers = new Map();
      const loadedPackModules = new Map();
      const customCommandItems = [];
      let cmdkFiltered = [];
      let cmdkActiveIdx = 0;
      let activeView = VIEWS[0] || null;
      let activeAbortController = null;
      let activeCleanups = [];
      let renderSeq = 0;
      let rendererRevision = 0;
      let lastRenderedRevision = -1;
      let lastPayloadViewId = "";
      let lastPayloadText = "";

      function getTheme() {{
        const cur = document.documentElement.getAttribute("data-theme");
        return cur === "light" ? "light" : "dark";
      }}

      function updateThemeControls(theme) {{
        const isLight = theme === "light";
        if (themeBtn) {{
          themeBtn.textContent = isLight ? "Light" : "Dark";
          themeBtn.setAttribute("aria-pressed", isLight ? "true" : "false");
          themeBtn.setAttribute("title", isLight ? "Switch to Dark theme" : "Switch to Light theme");
        }}
        if (railThemeBtn) {{
          const lbl = railThemeBtn.querySelector(".os-label");
          if (lbl) {{
            lbl.textContent = isLight ? "Theme: Light" : "Theme: Dark";
          }}
          railThemeBtn.setAttribute("aria-pressed", isLight ? "true" : "false");
        }}
      }}

      function setTheme(nextTheme) {{
        const normalized = String(nextTheme || "").toLowerCase() === "light" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", normalized);
        try {{
          window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
        }} catch (_err) {{
          /* ignore storage restrictions */
        }}
        if (window.__TQR_OS_STORE__ && window.__TQR_OS_STORE__.state) {{
          window.__TQR_OS_STORE__.state.theme = normalized;
        }}
        updateThemeControls(normalized);
        return normalized;
      }}

      function toggleTheme() {{
        return setTheme(getTheme() === "dark" ? "light" : "dark");
      }}

      function setPrivateSurface(flag, label) {{
        const isPriv = Boolean(flag);
        document.documentElement.setAttribute("data-private-surface", isPriv ? "true" : "false");
        if (privRibbonEl) {{
          privRibbonEl.hidden = !isPriv;
        }}
        if (privRibbonReasonEl) {{
          const reason = label ? String(label) : "Quarantined local surface — zero public egress.";
          privRibbonReasonEl.textContent = reason;
        }}
        if (privTagEl) {{
          privTagEl.className = isPriv ? "os-priv-badge" : "os-pub-badge";
          privTagEl.textContent = isPriv ? "PRIVATE · LOCAL" : "PUBLIC";
        }}
        return isPriv;
      }}

      function mountTopbarPills(pills) {{
        if (!topbarExtStripEl) {{
          return () => {{}};
        }}
        const list = Array.isArray(pills) ? pills : (pills ? [pills] : []);
        const mounted = [];
        list.forEach((pill, idx) => {{
          if (!pill) {{
            return;
          }}
          if (typeof Node !== "undefined" && pill instanceof Node) {{
            topbarExtStripEl.appendChild(pill);
            mounted.push(pill);
            return;
          }}
          if (typeof pill !== "object") {{
            return;
          }}
          const pillId = String(pill.id || ("pill-" + idx + "-" + String(pill.label || pill.text || "item")));
          let existing = null;
          Array.from(topbarExtStripEl.children).forEach((child) => {{
            if (child.getAttribute && child.getAttribute("data-pill-id") === pillId) {{
              existing = child;
            }}
          }});
          const isButton = typeof pill.onClick === "function";
          const isLink = !isButton && Boolean(pill.href);
          const el = document.createElement(isButton ? "button" : (isLink ? "a" : "span"));
          if (isButton) {{
            el.type = "button";
            el.addEventListener("click", pill.onClick);
          }} else if (isLink) {{
            el.setAttribute("href", sanitizeUrl(pill.href));
          }}
          const classes = ["os-pill"];
          if (isButton || isLink) {{
            classes.push("os-pill-btn");
          }}
          if (pill.tone) {{
            classes.push("os-pill-" + String(pill.tone).replace(/[^a-z0-9_-]/gi, ""));
          }}
          if (pill.cls || pill.className) {{
            classes.push(String(pill.cls || pill.className));
          }}
          el.className = classes.join(" ");
          el.setAttribute("data-pill-id", pillId);
          if (pill.title) {{
            el.setAttribute("title", String(pill.title));
          }}
          if (pill.ariaLabel) {{
            el.setAttribute("aria-label", String(pill.ariaLabel));
          }}
          const textVal = String(pill.label || pill.text || pillId);
          const isPriv = Boolean(pill.private || pill.isPrivate || pill.private_quarantined);
          if (isPriv && textVal.toUpperCase().indexOf("PRIVATE") === -1) {{
            const tag = document.createElement("span");
            tag.className = "os-priv-badge";
            tag.textContent = "PRIVATE";
            el.appendChild(tag);
          }}
          const span = document.createElement("span");
          span.textContent = textVal;
          el.appendChild(span);
          if (existing && existing.parentNode) {{
            existing.replaceWith(el);
          }} else {{
            topbarExtStripEl.appendChild(el);
          }}
          mounted.push(el);
        }});
        return function unmount() {{
          mounted.forEach((node) => {{
            if (node && node.parentNode) {{
              node.remove();
            }}
          }});
        }};
      }}

      async function apiFetch(url, options) {{
        const rawTarget = String(url == null ? "" : url).trim();
        if (!rawTarget.startsWith("/api/") || rawTarget.startsWith("//")) {{
          const blockErr = new Error("Blocked non-API request URL: " + rawTarget);
          blockErr.status = 403;
          throw blockErr;
        }}
        const safeUrl = sanitizeUrl(rawTarget);
        const opts = Object.assign({{ credentials: "same-origin" }}, options || {{}});
        opts.headers = Object.assign({{ Accept: "application/json" }}, opts.headers || {{}});
        const resp = await fetch(safeUrl, opts);
        const text = await resp.text();
        let data = null;
        try {{
          data = text ? JSON.parse(text) : {{}};
        }} catch (_err) {{
          data = {{ raw: text }};
        }}
        if (!resp.ok) {{
          const err = new Error((data && (data.detail || data.error)) || ("HTTP " + resp.status));
          err.status = resp.status;
          err.data = data;
          throw err;
        }}
        return data;
      }}

      function openDrawer(title, nodeOrHtml) {{
        if (!drawerEl || !drawerTitleEl || !drawerBodyEl) {{
          return;
        }}
        drawerTitleEl.textContent = String(title == null ? "360° Inspector" : title);
        drawerBodyEl.replaceChildren();
        if (typeof Node !== "undefined" && nodeOrHtml instanceof Node) {{
          drawerBodyEl.appendChild(nodeOrHtml);
        }} else if (nodeOrHtml != null) {{
          const textNode = document.createElement("div");
          textNode.className = "os-drawer-text";
          textNode.textContent = String(nodeOrHtml);
          drawerBodyEl.appendChild(textNode);
        }}
        drawerEl.hidden = false;
        if (drawerCloseBtn) {{
          drawerCloseBtn.focus();
        }}
      }}

      function closeDrawer() {{
        if (!drawerEl) {{
          return;
        }}
        drawerEl.hidden = true;
      }}

      function toast(msg, kind) {{
        if (!toastsEl) {{
          return;
        }}
        const normalizedKind = kind === "success" ? "ok" : kind;
        const safeKind = ["info", "ok", "warn", "error"].includes(normalizedKind) ? normalizedKind : "info";
        const item = document.createElement("div");
        item.className = "os-toast os-toast-" + safeKind;
        item.setAttribute("data-kind", safeKind === "ok" ? "success" : safeKind);
        const textSpan = document.createElement("span");
        textSpan.textContent = String(msg == null ? "" : msg);
        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "os-btn os-btn-sm os-btn-ghost";
        closeBtn.textContent = "x";
        closeBtn.setAttribute("aria-label", "Dismiss notification");
        closeBtn.addEventListener("click", () => item.remove());
        item.appendChild(textSpan);
        item.appendChild(closeBtn);
        toastsEl.appendChild(item);
        window.setTimeout(() => {{
          if (item.parentNode) {{
            item.remove();
          }}
        }}, 4000);
      }}

      function toggleSidebar(forceState) {{
        if (!appEl || !sidebarToggleBtn) {{
          return;
        }}
        const collapse = typeof forceState === "boolean"
          ? forceState
          : !appEl.classList.contains("os-rail-collapsed");
        appEl.classList.toggle("os-rail-collapsed", collapse);
        sidebarToggleBtn.setAttribute("aria-expanded", collapse ? "false" : "true");
        sidebarToggleBtn.textContent = collapse ? "\u00bb" : "\u00ab";
      }}

      function navigate(hash) {{
        const target = sanitizeUrl(hash);
        if (window.location.hash === target) {{
          renderActiveView();
        }} else {{
          window.location.hash = target;
        }}
      }}

      function openQuarantineInspector() {{
        const wrap = document.createElement("div");
        wrap.className = "os-stack";
        const privViews = VIEWS.filter((v) => Boolean(v.private_quarantined));
        const pubViews = VIEWS.filter((v) => !v.private_quarantined);
        const packs = Array.isArray(META.packs) ? META.packs : [];
        const privPacks = packs.filter((p) => Boolean(p.private_quarantined) || p.tier === "private");
        const pubPacks = packs.filter((p) => !p.private_quarantined && p.tier !== "private");

        const summary = document.createElement("div");
        summary.className = "os-card" + (privViews.length > 0 || privPacks.length > 0 ? " os-quarantine-card" : "");
        const head = document.createElement("div");
        head.className = "os-row-between";
        const heading = document.createElement("strong");
        heading.textContent = "Egress & Quarantine Boundary";
        const badge = document.createElement("span");
        badge.className = privViews.length > 0 || privPacks.length > 0 ? "os-priv-badge" : "os-pub-badge";
        badge.textContent = privViews.length > 0 || privPacks.length > 0
          ? ("PRIVATE LOCAL (" + privViews.length + " views / " + privPacks.length + " packs)")
          : "PUBLIC CLEAN-ROOM";
        head.appendChild(heading);
        head.appendChild(badge);
        summary.appendChild(head);

        const note = document.createElement("p");
        note.className = "os-muted";
        note.textContent =
          "Public clean-room views and starter batteries pass the 5-layer publish-audit firewall. " +
          "Quarantined private packs stay bound to local loopback via packs.lock with zero public egress.";
        summary.appendChild(note);

        const statsRow = document.createElement("div");
        statsRow.className = "os-row";
        [
          "Public Views: " + pubViews.length,
          "Quarantined Views: " + privViews.length,
          "Public Packs: " + pubPacks.length,
          "Quarantined Packs: " + privPacks.length
        ].forEach((txt) => {{
          const pill = document.createElement("span");
          pill.className = "os-pill";
          pill.textContent = txt;
          statsRow.appendChild(pill);
        }});
        summary.appendChild(statsRow);
        wrap.appendChild(summary);

        function buildSection(title, items, isPrivate, kind) {{
          const card = document.createElement("div");
          card.className = "os-card os-stack" + (isPrivate ? " os-quarantine-card" : "");
          const titleElNode = document.createElement("strong");
          titleElNode.textContent = title + " (" + items.length + ")";
          card.appendChild(titleElNode);
          if (items.length === 0) {{
            const empty = document.createElement("span");
            empty.className = "os-muted";
            empty.textContent = "None active.";
            card.appendChild(empty);
            return card;
          }}
          items.forEach((item) => {{
            if (kind === "view") {{
              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = "os-list-btn";
              const left = document.createElement("span");
              left.textContent = String(item.label || item.id) + " (" + String(item.source || "core") + ")";
              const right = document.createElement("span");
              right.className = isPrivate ? "os-priv-badge" : "os-pub-badge";
              right.textContent = isPrivate ? "PRIVATE" : "PUBLIC";
              btn.appendChild(left);
              btn.appendChild(right);
              btn.addEventListener("click", () => {{
                closeDrawer();
                navigate(item.route);
              }});
              card.appendChild(btn);
            }} else {{
              const row = document.createElement("div");
              row.className = "os-row-between";
              const left = document.createElement("span");
              left.textContent = String(item.name) + " · v" + String(item.version || "0.0.0") + " (" + String(item.tier || "public") + ")";
              const right = document.createElement("span");
              right.className = isPrivate ? "os-priv-badge" : "os-pub-badge";
              right.textContent = isPrivate ? "QUARANTINED" : "PUBLIC";
              row.appendChild(left);
              row.appendChild(right);
              card.appendChild(row);
            }}
          }});
          return card;
        }}

        wrap.appendChild(buildSection("Quarantined Private Packs", privPacks, true, "pack"));
        wrap.appendChild(buildSection("Quarantined Private Views", privViews, true, "view"));
        wrap.appendChild(buildSection("Public Clean-Room Packs", pubPacks, false, "pack"));
        wrap.appendChild(buildSection("Public Clean-Room Views", pubViews, false, "view"));

        openDrawer("Quarantine & Egress Boundary Inspector", wrap);
      }}

      function openRawPayloadDrawer() {{
        const view = activeView || findViewByHash(window.location.hash);
        const wrap = document.createElement("div");
        wrap.className = "os-stack";
        const safeEndpoint = sanitizeUrl(view ? view.endpoint : "/api/v1/packs");

        const bar = document.createElement("div");
        bar.className = "os-row-between";
        const epLink = document.createElement("a");
        epLink.className = "os-pill";
        epLink.setAttribute("href", safeEndpoint);
        epLink.setAttribute("target", "_blank");
        epLink.setAttribute("rel", "noopener");
        epLink.textContent = "GET " + safeEndpoint;
        const actions = document.createElement("div");
        actions.className = "os-row";
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "os-btn os-btn-sm";
        copyBtn.textContent = "Copy JSON";
        const refreshBtn = document.createElement("button");
        refreshBtn.type = "button";
        refreshBtn.className = "os-btn os-btn-sm";
        refreshBtn.textContent = "Refresh";
        actions.appendChild(copyBtn);
        actions.appendChild(refreshBtn);
        bar.appendChild(epLink);
        bar.appendChild(actions);
        wrap.appendChild(bar);

        const pre = document.createElement("pre");
        pre.className = "os-code-view";
        wrap.appendChild(pre);

        async function loadPayload(forceFetch) {{
          if (!forceFetch && view && lastPayloadViewId === view.id && lastPayloadText) {{
            pre.textContent = lastPayloadText;
            return;
          }}
          pre.textContent = "Fetching " + safeEndpoint + "...";
          try {{
            const data = await apiFetch(safeEndpoint);
            const formatted = JSON.stringify(data, null, 2);
            if (view) {{
              lastPayloadViewId = view.id;
              lastPayloadText = formatted;
            }}
            if (outputEl) {{
              outputEl.textContent = formatted;
            }}
            pre.textContent = formatted;
          }} catch (err) {{
            pre.textContent = "Request failed: " + String(err && err.message ? err.message : err);
          }}
        }}

        copyBtn.addEventListener("click", () => {{
          if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {{
            navigator.clipboard.writeText(pre.textContent || "").then(
              () => toast("Copied JSON payload", "ok"),
              () => toast("Copy failed", "warn")
            );
          }}
        }});
        refreshBtn.addEventListener("click", () => loadPayload(true));

        openDrawer("Raw API Payload — " + String(view ? view.label : "View"), wrap);
        loadPayload(false);
      }}

      function buildCommandItems() {{
        const base = VIEWS.map((v) => ({{
          id: "view:" + v.id,
          label: v.label,
          category: v.private_quarantined ? "private" : (v.source || "core"),
          hint: v.private_quarantined ? ("PRIVATE · " + v.route) : v.route,
          action: () => navigate(v.route)
        }}));
        base.push({{
          id: "core:quarantine-inspector",
          label: "Quarantine & Egress Boundary Inspector",
          category: "security",
          hint: "boundary",
          action: () => openQuarantineInspector()
        }});
        base.push({{
          id: "core:raw-payload",
          label: "Inspect Raw API Payload",
          category: "shell",
          hint: "json",
          action: () => openRawPayloadDrawer()
        }});
        base.push({{
          id: "core:toggle-theme",
          label: "Toggle Color Theme (Dark / Light)",
          category: "shell",
          hint: getTheme(),
          action: () => toggleTheme()
        }});
        base.push({{
          id: "core:maintenance",
          label: "Maintenance Summary",
          category: "core",
          hint: META.maintenance_route,
          action: () => navigate(META.maintenance_route)
        }});
        base.push({{
          id: "core:toggle-sidebar",
          label: "Toggle Sidebar",
          category: "shell",
          hint: "layout",
          action: () => toggleSidebar()
        }});
        return base.concat(customCommandItems);
      }}

      function renderCommandList() {{
        if (!cmdkList || !cmdkInput) {{
          return;
        }}
        const q = String(cmdkInput.value || "").trim().toLowerCase();
        const allItems = buildCommandItems();
        cmdkFiltered = allItems.filter((it) => {{
          if (!q) {{
            return true;
          }}
          const hay = (String(it.label || "") + " " + String(it.category || "") + " " + String(it.hint || "")).toLowerCase();
          return hay.includes(q);
        }}).slice(0, 40);
        if (cmdkActiveIdx >= cmdkFiltered.length) {{
          cmdkActiveIdx = 0;
        }}
        cmdkList.replaceChildren();
        cmdkFiltered.forEach((item, idx) => {{
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "os-cmdk-item" + (idx === cmdkActiveIdx ? " active" : "");
          btn.setAttribute("role", "option");
          btn.setAttribute("aria-selected", idx === cmdkActiveIdx ? "true" : "false");
          const left = document.createElement("span");
          left.textContent = String(item.label || item.id);
          const right = document.createElement("small");
          right.className = "os-muted";
          right.textContent = String(item.hint || item.category || "");
          btn.appendChild(left);
          btn.appendChild(right);
          btn.addEventListener("click", () => {{
            closeCommandPalette();
            if (typeof item.action === "function") {{
              item.action();
            }} else if (item.route) {{
              navigate(item.route);
            }}
          }});
          cmdkList.appendChild(btn);
        }});
      }}

      function openCommandPalette() {{
        if (!cmdkEl || !cmdkInput) {{
          return;
        }}
        cmdkEl.hidden = false;
        cmdkInput.value = "";
        cmdkActiveIdx = 0;
        renderCommandList();
        cmdkInput.focus();
      }}

      function closeCommandPalette() {{
        if (!cmdkEl) {{
          return;
        }}
        cmdkEl.hidden = true;
      }}

      function registerCommandItems(items) {{
        if (!Array.isArray(items)) {{
          return;
        }}
        items.forEach((item) => {{
          if (!item || typeof item !== "object") {{
            return;
          }}
          const id = String(item.id || item.label || "");
          if (!id) {{
            return;
          }}
          const idx = customCommandItems.findIndex((existing) => existing.id === id);
          if (idx >= 0) {{
            customCommandItems[idx] = item;
          }} else {{
            customCommandItems.push(item);
          }}
        }});
        if (cmdkEl && !cmdkEl.hidden) {{
          renderCommandList();
        }}
      }}

      function registerStudioRenderer(viewIdsOrStar, renderFn, opts) {{
        if (typeof renderFn !== "function") {{
          return;
        }}
        const priority = (opts && typeof opts === "object" && Number.isFinite(Number(opts.priority)))
          ? Number(opts.priority)
          : 0;
        const keys = Array.isArray(viewIdsOrStar)
          ? viewIdsOrStar.map((vid) => String(vid))
          : [String(viewIdsOrStar || "*")];
        keys.forEach((key) => {{
          const existing = studioRenderers.get(key);
          if (!existing || priority >= existing.priority) {{
            studioRenderers.set(key, {{ fn: renderFn, priority }});
            rendererRevision += 1;
          }}
        }});
      }}

      function renderKpiCards(data) {{
        const entries = [];
        Object.keys(data).forEach((key) => {{
          const val = data[key];
          if (val == null || entries.length >= 6) {{
            return;
          }}
          if (typeof val === "number" || typeof val === "boolean" || (typeof val === "string" && val.length <= 48)) {{
            entries.push({{ label: key, value: String(val) }});
          }} else if (Array.isArray(val)) {{
            entries.push({{ label: key, value: String(val.length) }});
          }}
        }});
        if (entries.length === 0) {{
          return null;
        }}
        const grid = document.createElement("div");
        grid.className = "os-kpi-grid";
        entries.forEach((entry) => {{
          const card = document.createElement("div");
          card.className = "os-kpi-card";
          const lbl = document.createElement("div");
          lbl.className = "os-kpi-label";
          lbl.textContent = entry.label.replace(/_/g, " ");
          const valEl = document.createElement("div");
          valEl.className = "os-kpi-value";
          valEl.textContent = entry.value;
          card.appendChild(lbl);
          card.appendChild(valEl);
          grid.appendChild(card);
        }});
        return grid;
      }}

      function renderKanbanLanes(lanes) {{
        const board = document.createElement("div");
        board.className = "kanban-board";
        board.style.cssText = "display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:12px 0;";
        lanes.forEach((lane) => {{
          const col = document.createElement("div");
          col.className = "os-card";
          const hdr = document.createElement("h3");
          hdr.style.cssText = "margin:0 0 8px 0;font-size:0.95rem;";
          hdr.textContent = String(lane.title || lane.name || lane.id || "Lane");
          col.appendChild(hdr);
          const cards = Array.isArray(lane.items) ? lane.items : (Array.isArray(lane.cards) ? lane.cards : []);
          cards.forEach((card) => {{
            const item = document.createElement("div");
            item.style.cssText = "padding:6px 8px;margin-bottom:6px;border-radius:6px;background:var(--os-surface-elev);border:1px solid var(--os-border-subtle);font-size:0.85rem;";
            const label = typeof card === "string" ? card : (card.title || card.name || card.id || JSON.stringify(card));
            item.textContent = String(label == null ? "" : label);
            col.appendChild(item);
          }});
          board.appendChild(col);
        }});
        return board;
      }}

      function renderFilterableTable(rows) {{
        const wrap = document.createElement("div");
        wrap.className = "os-stack";
        const filterInput = document.createElement("input");
        filterInput.type = "search";
        filterInput.className = "os-input";
        filterInput.placeholder = "Filter rows...";
        filterInput.setAttribute("aria-label", "Filter table rows");
        filterInput.style.cssText = "width:100%;max-width:340px;";
        wrap.appendChild(filterInput);

        const cols = Array.from(new Set(rows.slice(0, 20).flatMap((r) => (r && typeof r === "object") ? Object.keys(r) : []))).slice(0, 8);
        const tableWrap = document.createElement("div");
        tableWrap.className = "os-table-wrap";
        const table = document.createElement("table");
        table.className = "os-table";
        const thead = document.createElement("thead");
        const headRow = document.createElement("tr");
        cols.forEach((c) => {{
          const th = document.createElement("th");
          th.textContent = String(c);
          headRow.appendChild(th);
        }});
        thead.appendChild(headRow);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        function fillRows(query) {{
          const q = String(query || "").trim().toLowerCase();
          tbody.replaceChildren();
          rows.forEach((row) => {{
            if (!row || typeof row !== "object") {{
              return;
            }}
            const textBlob = cols.map((c) => String(row[c] == null ? "" : row[c])).join(" ").toLowerCase();
            if (q && !textBlob.includes(q)) {{
              return;
            }}
            const tr = document.createElement("tr");
            cols.forEach((c) => {{
              const td = document.createElement("td");
              const rawVal = row[c];
              const renderedVal = typeof rawVal === "object" && rawVal !== null ? JSON.stringify(rawVal) : rawVal;
              td.textContent = String(renderedVal == null ? "" : renderedVal);
              tr.appendChild(td);
            }});
            tbody.appendChild(tr);
          }});
        }}
        fillRows("");
        filterInput.addEventListener("input", () => fillRows(filterInput.value));
        table.appendChild(tbody);
        tableWrap.appendChild(table);
        wrap.appendChild(tableWrap);
        return wrap;
      }}

      function renderActionForms(actions) {{
        const box = document.createElement("div");
        box.className = "os-row";
        actions.forEach((act) => {{
          if (!act || typeof act !== "object") {{
            return;
          }}
          const form = document.createElement("form");
          form.method = "POST";
          form.className = "os-card os-row";
          const safeActionUrl = sanitizeUrl(act.endpoint || act.url || "/api/v1/control-plane/hooks/simulate");
          const fields = Array.isArray(act.fields) ? act.fields : [];
          const inputs = {{}};
          fields.forEach((fld) => {{
            const fname = typeof fld === "string" ? fld : String(fld.name || "value");
            const inp = document.createElement("input");
            inp.type = "text";
            inp.className = "os-input";
            inp.name = fname;
            inp.placeholder = fname;
            inp.value = (typeof fld === "object" && fld.default != null) ? String(fld.default) : "";
            inputs[fname] = inp;
            form.appendChild(inp);
          }});
          const btn = document.createElement("button");
          btn.type = "submit";
          btn.className = "os-btn";
          btn.textContent = String(act.label || act.title || act.id || "Run Action");
          form.appendChild(btn);
          form.addEventListener("submit", async (ev) => {{
            ev.preventDefault();
            const payload = {{}};
            Object.keys(inputs).forEach((k) => {{ payload[k] = inputs[k].value; }});
            try {{
              const body = await apiFetch(safeActionUrl, {{
                method: "POST",
                headers: {{ "Content-Type": "application/json", "Accept": "application/json" }},
                body: JSON.stringify(payload)
              }});
              const formatted = JSON.stringify(body, null, 2);
              if (outputEl) {{
                outputEl.textContent = formatted;
              }}
              lastPayloadText = formatted;
              toast("Action completed", "ok");
            }} catch (err) {{
              toast("Action failed: " + String(err && err.message ? err.message : err), "error");
            }}
          }});
          box.appendChild(form);
        }});
        return box;
      }}

      function renderInteractivePayload(data) {{
        if (!interactiveEl) {{
          return;
        }}
        interactiveEl.replaceChildren();
        if (!data || typeof data !== "object") {{
          return;
        }}
        const kpis = renderKpiCards(data);
        if (kpis) {{
          interactiveEl.appendChild(kpis);
        }}
        if (Array.isArray(data.kanban_lanes) && data.kanban_lanes.length > 0) {{
          interactiveEl.appendChild(renderKanbanLanes(data.kanban_lanes));
        }}
        let tableRows = Array.isArray(data.items) ? data.items : (Array.isArray(data.rows) ? data.rows : null);
        if (!tableRows) {{
          for (const key of Object.keys(data)) {{
            const candidate = data[key];
            if (Array.isArray(candidate) && candidate.length > 0 && typeof candidate[0] === "object" && candidate[0] !== null) {{
              tableRows = candidate;
              break;
            }}
          }}
        }}
        if (tableRows && tableRows.length > 0 && typeof tableRows[0] === "object") {{
          interactiveEl.appendChild(renderFilterableTable(tableRows));
        }}
        if (Array.isArray(data.actions) && data.actions.length > 0) {{
          interactiveEl.appendChild(renderActionForms(data.actions));
        }}
        if (interactiveEl.childNodes.length === 0) {{
          const card = document.createElement("div");
          card.className = "os-card";
          const note = document.createElement("span");
          note.className = "os-muted";
          note.textContent = "Structured payload loaded. Click Payload in the topbar to inspect raw JSON.";
          card.appendChild(note);
          interactiveEl.appendChild(card);
        }}
      }}

      function findViewByHash(hashValue) {{
        const normalized = sanitizeUrl(hashValue || "#forge/repos");
        for (const view of VIEWS) {{
          if (sanitizeUrl(view.route) === normalized) {{
            return view;
          }}
        }}
        const maintRoute = String(META.maintenance_route || ("#" + META.slug + "-maintenance"));
        const maintId = String(META.maintenance_id || (META.slug + "-maintenance"));
        if (normalized === maintRoute || normalized === ("#view=" + maintId)) {{
          return {{
            id: maintId,
            label: "Maintenance",
            route: maintRoute,
            endpoint: "/api/v1/os/maintenance/summary",
            source: "core",
            description: "Ecosystem maintenance summary, drift control, and external runtime plugins.",
            private_quarantined: false
          }};
        }}
        for (const view of VIEWS) {{
          const safeRoute = sanitizeUrl(view.route);
          if (normalized.startsWith(safeRoute + "?") || normalized.startsWith(safeRoute + "&")) {{
            return view;
          }}
        }}
        const hashPrefix = normalized.split(/[?&]/)[0];
        for (const view of VIEWS) {{
          const routePrefix = sanitizeUrl(view.route).split(/[?&]/)[0];
          if (routePrefix && routePrefix === hashPrefix) {{
            return view;
          }}
        }}
        return VIEWS[0];
      }}

      async function ensurePackStudioLoaded(source) {{
        if (
          !source ||
          source === "core" ||
          (Array.isArray(META.enqueued_pack_sources) && META.enqueued_pack_sources.includes(source))
        ) {{
          return null;
        }}
        if (loadedPackModules.has(source)) {{
          return loadedPackModules.get(source);
        }}
        const modUrl = sanitizeUrl("/api/v1/packs/" + encodeURIComponent(source) + "/ui/studio.js");
        const pending = import(modUrl).catch(() => null);
        loadedPackModules.set(source, pending);
        return pending;
      }}

      async function renderCorePluginsFallback(ctx) {{
        const container = ctx.container;
        if (!container) {{
          return;
        }}
        const state = {{
          tier: "all",
          query: "",
          items: []
        }};

        const root = document.createElement("div");
        root.className = "os-stack";
        const controls = document.createElement("div");
        controls.className = "os-card os-row-between";

        const filters = document.createElement("div");
        filters.className = "os-row";
        const tierDefs = [
          ["all", "All"],
          ["battery", "Starter Batteries"],
          ["public", "Public Packs"],
          ["private", "Private Local"]
        ];
        const filterBtns = [];
        tierDefs.forEach(([key, label]) => {{
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "os-btn os-btn-sm";
          btn.textContent = label;
          btn.setAttribute("data-tier", key);
          btn.addEventListener("click", () => {{
            state.tier = key;
            renderRows();
          }});
          filters.appendChild(btn);
          filterBtns.push(btn);
        }});

        const rightControls = document.createElement("div");
        rightControls.className = "os-row";
        const searchInp = document.createElement("input");
        searchInp.type = "search";
        searchInp.className = "os-input";
        searchInp.placeholder = "Search plugins or batteries...";
        searchInp.setAttribute("aria-label", "Search plugins");
        searchInp.addEventListener("input", () => {{
          state.query = String(searchInp.value || "").trim().toLowerCase();
          renderRows();
        }});
        const updateAllBtn = document.createElement("button");
        updateAllBtn.type = "button";
        updateAllBtn.className = "os-btn os-btn-sm";
        updateAllBtn.textContent = "Update All";
        updateAllBtn.addEventListener("click", async () => {{
          try {{
            const res = await apiFetch("/api/v1/plugins/update", {{
              method: "POST",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify({{ all_plugins: true, dry_run: false }})
            }});
            toast("Plugin update complete (" + ((res.updated || []).length) + " updated)", res.ok ? "ok" : "warn");
            await loadPlugins();
          }} catch (err) {{
            toast("Update failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }});
        const refreshBtn = document.createElement("button");
        refreshBtn.type = "button";
        refreshBtn.className = "os-btn os-btn-sm";
        refreshBtn.textContent = "Refresh";
        refreshBtn.addEventListener("click", () => loadPlugins());
        rightControls.appendChild(searchInp);
        rightControls.appendChild(updateAllBtn);
        rightControls.appendChild(refreshBtn);

        controls.appendChild(filters);
        controls.appendChild(rightControls);
        root.appendChild(controls);

        const kpiHost = document.createElement("div");
        const tableHost = document.createElement("div");
        tableHost.className = "os-table-wrap";
        root.appendChild(kpiHost);
        root.appendChild(tableHost);
        container.replaceChildren(root);

        async function runPluginAction(methodUrl, payload, okMsg) {{
          try {{
            const res = await apiFetch(methodUrl, {{
              method: "POST",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify(payload || {{}})
            }});
            if (res && res.ok === false) {{
              toast(String(res.error || "Plugin operation failed"), "error");
            }} else {{
              toast(okMsg, "ok");
            }}
            await loadPlugins();
          }} catch (err) {{
            toast("Action failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }}

        function renderRows() {{
          filterBtns.forEach((b) => {{
            const isSel = b.getAttribute("data-tier") === state.tier;
            b.setAttribute("aria-pressed", isSel ? "true" : "false");
            b.style.borderColor = isSel ? "var(--os-accent)" : "";
          }});
          const filtered = state.items.filter((item) => {{
            if (state.tier !== "all" && String(item.tier || "") !== state.tier) {{
              return false;
            }}
            if (state.query) {{
              const hay = (
                String(item.name || "") + " " +
                String(item.description || "") + " " +
                String(item.tier || "") + " " +
                String(item.status || "")
              ).toLowerCase();
              if (!hay.includes(state.query)) {{
                return false;
              }}
            }}
            return true;
          }});

          const table = document.createElement("table");
          table.className = "os-table";
          const thead = document.createElement("thead");
          const htr = document.createElement("tr");
          ["Plugin", "Version", "Tier & Boundary", "Status", "Actions"].forEach((col) => {{
            const th = document.createElement("th");
            th.textContent = col;
            htr.appendChild(th);
          }});
          thead.appendChild(htr);
          table.appendChild(thead);

          const tbody = document.createElement("tbody");
          if (filtered.length === 0) {{
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 5;
            td.className = "os-muted";
            td.textContent = "No plugins match the current filter.";
            tr.appendChild(td);
            tbody.appendChild(tr);
          }} else {{
            filtered.forEach((item) => {{
              const tr = document.createElement("tr");
              const tdName = document.createElement("td");
              const strong = document.createElement("strong");
              strong.textContent = String(item.name || "");
              const desc = document.createElement("div");
              desc.className = "os-muted";
              desc.textContent = String(item.description || "");
              tdName.appendChild(strong);
              tdName.appendChild(desc);

              const tdVer = document.createElement("td");
              tdVer.textContent = "v" + String(item.version || "0.0.0") +
                (item.update_available && item.available_version ? (" -> v" + String(item.available_version)) : "");

              const tdTier = document.createElement("td");
              const tierWrap = document.createElement("div");
              tierWrap.className = "os-row";
              const tierPill = document.createElement("span");
              tierPill.className = "os-pill";
              tierPill.textContent = String(item.tier || "public");
              const boundBadge = document.createElement("span");
              const isPriv = Boolean(item.private_quarantined) || item.tier === "private";
              boundBadge.className = isPriv ? "os-priv-badge" : "os-pub-badge";
              boundBadge.textContent = isPriv ? "PRIVATE · LOCAL" : "PUBLIC";
              tierWrap.appendChild(tierPill);
              tierWrap.appendChild(boundBadge);
              tdTier.appendChild(tierWrap);

              const tdStatus = document.createElement("td");
              const stPill = document.createElement("span");
              stPill.className = "os-pill";
              stPill.textContent = String(item.status || "unknown");
              tdStatus.appendChild(stPill);

              const tdAct = document.createElement("td");
              const actRow = document.createElement("div");
              actRow.className = "os-row";
              const encName = encodeURIComponent(String(item.name || ""));
              if (item.status === "not_installed") {{
                const instBtn = document.createElement("button");
                instBtn.type = "button";
                instBtn.className = "os-btn os-btn-sm";
                instBtn.textContent = "Install";
                instBtn.addEventListener("click", () => runPluginAction(
                  "/api/v1/plugins/install",
                  {{ source: String(item.name || ""), activate: true, dry_run: false }},
                  "Installed " + String(item.name || "")
                ));
                actRow.appendChild(instBtn);
              }} else if (item.status === "active") {{
                const deactBtn = document.createElement("button");
                deactBtn.type = "button";
                deactBtn.className = "os-btn os-btn-sm";
                deactBtn.textContent = "Deactivate";
                deactBtn.addEventListener("click", () => runPluginAction(
                  "/api/v1/plugins/" + encName + "/deactivate",
                  {{ dry_run: false }},
                  "Deactivated " + String(item.name || "")
                ));
                actRow.appendChild(deactBtn);
              }} else {{
                const actBtn = document.createElement("button");
                actBtn.type = "button";
                actBtn.className = "os-btn os-btn-sm";
                actBtn.textContent = "Activate";
                actBtn.addEventListener("click", () => runPluginAction(
                  "/api/v1/plugins/" + encName + "/activate",
                  {{ dry_run: false }},
                  "Activated " + String(item.name || "")
                ));
                actRow.appendChild(actBtn);
              }}
              if (item.installed && item.update_available) {{
                const updBtn = document.createElement("button");
                updBtn.type = "button";
                updBtn.className = "os-btn os-btn-sm";
                updBtn.textContent = "Update";
                updBtn.addEventListener("click", () => runPluginAction(
                  "/api/v1/plugins/update",
                  {{ name: String(item.name || ""), dry_run: false }},
                  "Updated " + String(item.name || "")
                ));
                actRow.appendChild(updBtn);
              }}
              tdAct.appendChild(actRow);

              tr.appendChild(tdName);
              tr.appendChild(tdVer);
              tr.appendChild(tdTier);
              tr.appendChild(tdStatus);
              tr.appendChild(tdAct);
              tbody.appendChild(tr);
            }});
          }}
          table.appendChild(tbody);
          tableHost.replaceChildren(table);
        }}

        async function loadPlugins() {{
          try {{
            const data = await apiFetch("/api/v1/plugins", ctx.signal ? {{ signal: ctx.signal }} : undefined);
            if (ctx.isCancelled && ctx.isCancelled()) {{
              return;
            }}
            state.items = Array.isArray(data.plugins) ? data.plugins : [];
            const formatted = JSON.stringify(data, null, 2);
            lastPayloadViewId = "plugins";
            lastPayloadText = formatted;
            if (outputEl) {{
              outputEl.textContent = formatted;
            }}
            const kpis = renderKpiCards({{
              total: data.total || state.items.length,
              active: data.active_count || 0,
              installed: data.installed_count || 0,
              available_in_catalog: data.not_installed_count || 0,
              updates_available: data.updates_available || 0
            }});
            kpiHost.replaceChildren();
            if (kpis) {{
              kpiHost.appendChild(kpis);
            }}
            renderRows();
          }} catch (err) {{
            if (ctx.isCancelled && ctx.isCancelled()) {{
              return;
            }}
            const errCard = document.createElement("div");
            errCard.className = "os-card";
            errCard.textContent = "Failed to load plugins: " + String(err && err.message ? err.message : err);
            tableHost.replaceChildren(errCard);
          }}
        }}

        await loadPlugins();
      }}

      registerStudioRenderer("plugins", renderCorePluginsFallback, {{ priority: -10 }});

      async function renderCoreObservabilityFallback(ctx) {{
        const container = ctx.container;
        if (!container) {{
          return;
        }}
        const obsState = {{
          serviceFilter: "all",
          logLevel: "",
          logQuery: "",
          services: [],
          logs: [],
          audit: {{ valid: true, total: 0, tip_hash: "" }}
        }};

        const LEVEL_TONE = {{
          TRACE: "color:var(--os-text-muted);background:var(--os-surface-elev);",
          DEBUG: "color:var(--gh-cyan);background:var(--gh-cyan-bg);",
          INFO: "color:var(--gh-blue);background:var(--gh-blue-bg);",
          AUDIT: "color:var(--gh-purple);background:var(--gh-purple-bg);",
          WARN: "color:var(--gh-amber);background:var(--gh-amber-bg);",
          WARNING: "color:var(--gh-amber);background:var(--gh-amber-bg);",
          ERROR: "color:var(--gh-red);background:var(--gh-red-bg);",
          CRITICAL: "color:#ffffff;background:#b91c1c;",
          SECURITY: "color:#ffffff;background:#991b1b;",
          HEAL: "color:#0b0f14;background:var(--gh-green-bright);"
        }};
        const STATE_TONE = {{
          active: "color:var(--gh-green-bright);background:var(--gh-green-bg);",
          enabled: "color:var(--gh-blue);background:var(--gh-blue-bg);",
          available: "color:var(--gh-cyan);background:var(--gh-cyan-bg);",
          deactivated: "color:var(--gh-amber);background:var(--gh-amber-bg);",
          broken: "color:var(--gh-red);background:var(--gh-red-bg);",
          repaired: "color:#0b0f14;background:var(--gh-green-bright);"
        }};

        const root = document.createElement("div");
        root.className = "os-stack";
        const kpiHost = document.createElement("div");

        const svcSection = document.createElement("div");
        svcSection.className = "os-card os-stack";
        const svcHeader = document.createElement("div");
        svcHeader.className = "os-row-between";
        const svcTitle = document.createElement("strong");
        svcTitle.textContent = "6-State Service Monitor & Self-Healing";
        const svcActions = document.createElement("div");
        svcActions.className = "os-row";
        const healDryBtn = document.createElement("button");
        healDryBtn.type = "button";
        healDryBtn.className = "os-btn os-btn-sm";
        healDryBtn.textContent = "Preview Heal All";
        const healApplyBtn = document.createElement("button");
        healApplyBtn.type = "button";
        healApplyBtn.className = "os-btn os-btn-sm os-btn-warn";
        healApplyBtn.textContent = "Repair Broken";
        const verifyAuditBtn = document.createElement("button");
        verifyAuditBtn.type = "button";
        verifyAuditBtn.className = "os-btn os-btn-sm";
        verifyAuditBtn.textContent = "Verify Audit Chain";
        const refreshObsBtn = document.createElement("button");
        refreshObsBtn.type = "button";
        refreshObsBtn.className = "os-btn os-btn-sm";
        refreshObsBtn.textContent = "Refresh";
        svcActions.appendChild(healDryBtn);
        svcActions.appendChild(healApplyBtn);
        svcActions.appendChild(verifyAuditBtn);
        svcActions.appendChild(refreshObsBtn);
        svcHeader.appendChild(svcTitle);
        svcHeader.appendChild(svcActions);
        svcSection.appendChild(svcHeader);

        const stateFilterRow = document.createElement("div");
        stateFilterRow.className = "os-row";
        const stateBtns = [];
        ["all", "active", "enabled", "available", "deactivated", "broken", "repaired"].forEach((st) => {{
          const b = document.createElement("button");
          b.type = "button";
          b.className = "os-btn os-btn-sm";
          b.textContent = st.toUpperCase();
          b.setAttribute("data-state", st);
          b.addEventListener("click", () => {{
            obsState.serviceFilter = st;
            renderServices();
          }});
          stateFilterRow.appendChild(b);
          stateBtns.push(b);
        }});
        svcSection.appendChild(stateFilterRow);
        const svcTableHost = document.createElement("div");
        svcTableHost.className = "os-table-wrap";
        svcSection.appendChild(svcTableHost);

        const logSection = document.createElement("div");
        logSection.className = "os-card os-stack";
        const logBar = document.createElement("div");
        logBar.className = "os-row-between";
        const logTitle = document.createElement("strong");
        logTitle.textContent = "Structured Runtime Logs & 8-Format Exports";
        const logControls = document.createElement("div");
        logControls.className = "os-row";
        const logSearchInp = document.createElement("input");
        logSearchInp.type = "search";
        logSearchInp.className = "os-input";
        logSearchInp.placeholder = "Search logs (FTS5)...";
        logSearchInp.setAttribute("aria-label", "Search observability logs");
        const logSearchBtn = document.createElement("button");
        logSearchBtn.type = "button";
        logSearchBtn.className = "os-btn os-btn-sm";
        logSearchBtn.textContent = "Filter";
        logControls.appendChild(logSearchInp);
        logControls.appendChild(logSearchBtn);
        logBar.appendChild(logTitle);
        logBar.appendChild(logControls);
        logSection.appendChild(logBar);

        const exportBar = document.createElement("div");
        exportBar.className = "os-row";
        const expLabel = document.createElement("span");
        expLabel.className = "os-muted";
        expLabel.textContent = "Export Logs:";
        exportBar.appendChild(expLabel);
        ["json", "jsonl", "csv", "tsv", "txt", "ansi", "md", "html"].forEach((fmt) => {{
          const a = document.createElement("a");
          a.className = "os-pill";
          a.setAttribute("href", sanitizeUrl("/api/v1/observability/logs/export?format=" + fmt));
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener");
          a.textContent = fmt.toUpperCase();
          exportBar.appendChild(a);
        }});
        const audExpLabel = document.createElement("span");
        audExpLabel.className = "os-muted";
        audExpLabel.textContent = "Audit:";
        exportBar.appendChild(audExpLabel);
        ["json", "csv", "html"].forEach((fmt) => {{
          const a = document.createElement("a");
          a.className = "os-pill";
          a.setAttribute("href", sanitizeUrl("/api/v1/observability/audit/export?format=" + fmt));
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener");
          a.textContent = "AUDIT " + fmt.toUpperCase();
          exportBar.appendChild(a);
        }});
        logSection.appendChild(exportBar);

        const logTableHost = document.createElement("div");
        logTableHost.className = "os-table-wrap";
        logSection.appendChild(logTableHost);

        root.appendChild(kpiHost);
        root.appendChild(svcSection);
        root.appendChild(logSection);
        container.replaceChildren(root);

        async function triggerRepair(serviceId, dryRun) {{
          try {{
            const res = await apiFetch("/api/v1/services/repair", {{
              method: "POST",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify({{
                service_id: serviceId || null,
                repair_all: !serviceId,
                dry_run: Boolean(dryRun)
              }})
            }});
            const modeLabel = dryRun ? "Previewed" : "Repaired";
            toast(modeLabel + " " + String(res.attempted || 0) + " service(s)", res.ok ? "ok" : "warn");
            await loadAll();
          }} catch (err) {{
            toast("Repair failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }}

        function renderServices() {{
          stateBtns.forEach((b) => {{
            const sel = b.getAttribute("data-state") === obsState.serviceFilter;
            b.setAttribute("aria-pressed", sel ? "true" : "false");
            b.style.borderColor = sel ? "var(--os-accent)" : "";
          }});
          const rows = obsState.services.filter((s) =>
            obsState.serviceFilter === "all" || String(s.state || "") === obsState.serviceFilter
          );
          const table = document.createElement("table");
          table.className = "os-table";
          const thead = document.createElement("thead");
          const htr = document.createElement("tr");
          ["State", "Service", "Kind", "Latency", "Detail / Error", "Actions"].forEach((c) => {{
            const th = document.createElement("th");
            th.textContent = c;
            htr.appendChild(th);
          }});
          thead.appendChild(htr);
          table.appendChild(thead);

          const tbody = document.createElement("tbody");
          if (rows.length === 0) {{
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 6;
            td.className = "os-muted";
            td.textContent = "No services match filter.";
            tr.appendChild(td);
            tbody.appendChild(tr);
          }} else {{
            rows.forEach((svc) => {{
              const tr = document.createElement("tr");
              const tdSt = document.createElement("td");
              const stPill = document.createElement("span");
              stPill.className = "os-pill";
              const stKey = String(svc.state || "enabled").toLowerCase();
              stPill.style.cssText = STATE_TONE[stKey] || "";
              stPill.textContent = stKey.toUpperCase();
              tdSt.appendChild(stPill);

              const tdName = document.createElement("td");
              const strong = document.createElement("strong");
              strong.textContent = String(svc.service_id || "");
              const sub = document.createElement("div");
              sub.className = "os-muted";
              sub.textContent = String(svc.label || "");
              tdName.appendChild(strong);
              tdName.appendChild(sub);

              const tdKind = document.createElement("td");
              tdKind.textContent = String(svc.kind || "");

              const tdLat = document.createElement("td");
              tdLat.textContent = svc.latency_ms != null ? (Number(svc.latency_ms).toFixed(1) + "ms") : "-";

              const tdDetail = document.createElement("td");
              tdDetail.textContent = String(svc.last_error || svc.endpoint_or_path || "");

              const tdAct = document.createElement("td");
              if (svc.repairable) {{
                const row = document.createElement("div");
                row.className = "os-row";
                const dryBtn = document.createElement("button");
                dryBtn.type = "button";
                dryBtn.className = "os-btn os-btn-sm";
                dryBtn.textContent = "Dry-Run";
                dryBtn.addEventListener("click", () => triggerRepair(svc.service_id, true));
                const repBtn = document.createElement("button");
                repBtn.type = "button";
                repBtn.className = "os-btn os-btn-sm os-btn-warn";
                repBtn.textContent = "Repair";
                repBtn.addEventListener("click", () => triggerRepair(svc.service_id, false));
                row.appendChild(dryBtn);
                row.appendChild(repBtn);
                tdAct.appendChild(row);
              }}
              tr.appendChild(tdSt);
              tr.appendChild(tdName);
              tr.appendChild(tdKind);
              tr.appendChild(tdLat);
              tr.appendChild(tdDetail);
              tr.appendChild(tdAct);
              tbody.appendChild(tr);
            }});
          }}
          table.appendChild(tbody);
          svcTableHost.replaceChildren(table);
        }}

        function renderLogs() {{
          const table = document.createElement("table");
          table.className = "os-table";
          const thead = document.createElement("thead");
          const htr = document.createElement("tr");
          ["Timestamp", "Level", "Service", "Latency", "Message"].forEach((c) => {{
            const th = document.createElement("th");
            th.textContent = c;
            htr.appendChild(th);
          }});
          thead.appendChild(htr);
          table.appendChild(thead);
          const tbody = document.createElement("tbody");
          if (obsState.logs.length === 0) {{
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 5;
            td.className = "os-muted";
            td.textContent = "No structured logs recorded yet.";
            tr.appendChild(td);
            tbody.appendChild(tr);
          }} else {{
            obsState.logs.forEach((entry) => {{
              const tr = document.createElement("tr");
              const tdTs = document.createElement("td");
              tdTs.textContent = String(entry.ts_utc || "").slice(0, 23);
              const tdLvl = document.createElement("td");
              const lvlPill = document.createElement("span");
              lvlPill.className = "os-pill";
              const lk = String(entry.level || "INFO").toUpperCase();
              lvlPill.style.cssText = LEVEL_TONE[lk] || "";
              lvlPill.textContent = lk;
              tdLvl.appendChild(lvlPill);
              const tdSvc = document.createElement("td");
              tdSvc.textContent = String(entry.service || "core") + (entry.component ? ("/" + String(entry.component)) : "");
              const tdLat = document.createElement("td");
              tdLat.textContent = entry.duration_ms != null ? (Number(entry.duration_ms).toFixed(1) + "ms") : "-";
              const tdMsg = document.createElement("td");
              tdMsg.textContent = String(entry.message || "");
              tr.appendChild(tdTs);
              tr.appendChild(tdLvl);
              tr.appendChild(tdSvc);
              tr.appendChild(tdLat);
              tr.appendChild(tdMsg);
              tbody.appendChild(tr);
            }});
          }}
          table.appendChild(tbody);
          logTableHost.replaceChildren(table);
        }}

        async function loadLogs() {{
          const q = String(logSearchInp.value || "").trim();
          const url = "/api/v1/observability/logs?limit=50" + (q ? ("&q=" + encodeURIComponent(q)) : "");
          const logData = await apiFetch(url, ctx.signal ? {{ signal: ctx.signal }} : undefined);
          if (ctx.isCancelled && ctx.isCancelled()) {{
            return;
          }}
          obsState.logs = Array.isArray(logData.logs) ? logData.logs : [];
          renderLogs();
        }}

        async function loadAll() {{
          try {{
            const ov = await apiFetch("/api/v1/observability/overview", ctx.signal ? {{ signal: ctx.signal }} : undefined);
            if (ctx.isCancelled && ctx.isCancelled()) {{
              return;
            }}
            const formatted = JSON.stringify(ov, null, 2);
            lastPayloadViewId = "observability";
            lastPayloadText = formatted;
            if (outputEl) {{
              outputEl.textContent = formatted;
            }}
            const svcInfo = ov.services || {{}};
            const counts = svcInfo.counts_by_state || {{}};
            obsState.services = Array.isArray(svcInfo.snapshots) ? svcInfo.snapshots : [];
            obsState.audit = ov.audit || {{ valid: true, total: 0 }};
            const kpis = renderKpiCards({{
              total_logs: (ov.logs && ov.logs.total) || 0,
              audit_chain: obsState.audit.valid ? ("VALID (" + String(obsState.audit.total || 0) + ")") : "TAMPERED",
              active_services: counts.active || 0,
              broken_services: counts.broken || 0,
              repaired_services: counts.repaired || 0,
              total_services: svcInfo.total || obsState.services.length
            }});
            kpiHost.replaceChildren();
            if (kpis) {{
              kpiHost.appendChild(kpis);
            }}
            renderServices();
            await loadLogs();
          }} catch (err) {{
            if (ctx.isCancelled && ctx.isCancelled()) {{
              return;
            }}
            toast("Observability load failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }}

        healDryBtn.addEventListener("click", () => triggerRepair(null, true));
        healApplyBtn.addEventListener("click", () => triggerRepair(null, false));
        verifyAuditBtn.addEventListener("click", async () => {{
          try {{
            const v = await apiFetch("/api/v1/observability/audit/verify");
            toast(v.valid ? ("Audit chain VALID (" + String(v.total) + " records)") : "Audit chain TAMPERED!", v.valid ? "ok" : "error");
          }} catch (err) {{
            toast("Verify failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }});
        refreshObsBtn.addEventListener("click", () => loadAll());
        logSearchBtn.addEventListener("click", () => loadLogs());
        logSearchInp.addEventListener("keydown", (ev) => {{
          if (ev.key === "Enter") {{
            loadLogs();
          }}
        }});

        await loadAll();
      }}

      registerStudioRenderer("observability", renderCoreObservabilityFallback, {{ priority: -10 }});

      async function renderCoreEvolutionFallback(ctx) {{
        const container = ctx.container;
        if (!container) {{
          return;
        }}
        const root = document.createElement("div");
        root.className = "os-stack";
        const kpiHost = document.createElement("div");

        const symCard = document.createElement("div");
        symCard.className = "os-card os-stack";
        const symHeader = document.createElement("div");
        symHeader.className = "os-row-between";
        const symTitle = document.createElement("strong");
        symTitle.textContent = "Holobiont Symbionts, Castes & Epistasis";
        const refreshEvoBtn = document.createElement("button");
        refreshEvoBtn.type = "button";
        refreshEvoBtn.className = "os-btn os-btn-sm";
        refreshEvoBtn.textContent = "Refresh";
        symHeader.appendChild(symTitle);
        symHeader.appendChild(refreshEvoBtn);
        symCard.appendChild(symHeader);
        const symTableHost = document.createElement("div");
        symTableHost.className = "os-table-wrap";
        symCard.appendChild(symTableHost);

        const toolsCard = document.createElement("div");
        toolsCard.className = "os-card os-stack";
        const toolsTitle = document.createElement("strong");
        toolsTitle.textContent = "Tinbergen 4Q Inspector & Mutation Shock Simulator";
        toolsCard.appendChild(toolsTitle);

        const tinRow = document.createElement("div");
        tinRow.className = "os-row";
        const tinInp = document.createElement("input");
        tinInp.type = "text";
        tinInp.className = "os-input";
        tinInp.value = "core";
        tinInp.placeholder = "Component id (core or pack slug)";
        tinInp.setAttribute("aria-label", "Tinbergen target component");
        const tinBtn = document.createElement("button");
        tinBtn.type = "button";
        tinBtn.className = "os-btn os-btn-sm";
        tinBtn.textContent = "Inspect 4Q";
        tinRow.appendChild(tinInp);
        tinRow.appendChild(tinBtn);

        const simRow = document.createElement("div");
        simRow.className = "os-row";
        const simInp = document.createElement("input");
        simInp.type = "text";
        simInp.className = "os-input";
        simInp.placeholder = "Candidate pack slug or path...";
        simInp.setAttribute("aria-label", "Candidate pack to simulate");
        const simBtn = document.createElement("button");
        simBtn.type = "button";
        simBtn.className = "os-btn os-btn-sm os-btn-primary";
        simBtn.textContent = "Simulate Shock";
        simRow.appendChild(simInp);
        simRow.appendChild(simBtn);

        const expRow = document.createElement("div");
        expRow.className = "os-row";
        const expLbl = document.createElement("span");
        expLbl.className = "os-muted";
        expLbl.textContent = "Export Report:";
        expRow.appendChild(expLbl);
        ["json", "jsonl", "csv", "tsv", "txt", "ansi", "md", "html"].forEach((fmt) => {{
          const a = document.createElement("a");
          a.className = "os-pill";
          a.setAttribute("href", sanitizeUrl("/api/v1/evolution/export?format=" + fmt));
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener");
          a.textContent = fmt.toUpperCase();
          expRow.appendChild(a);
        }});

        const resultPre = document.createElement("pre");
        resultPre.className = "os-pre";
        resultPre.textContent = "Select a component for Tinbergen 4Q or simulate a candidate.";

        toolsCard.appendChild(tinRow);
        toolsCard.appendChild(simRow);
        toolsCard.appendChild(expRow);
        toolsCard.appendChild(resultPre);

        root.appendChild(kpiHost);
        root.appendChild(symCard);
        root.appendChild(toolsCard);
        container.replaceChildren(root);

        async function loadEvolution() {{
          try {{
            const data = await apiFetch("/api/v1/evolution/status", ctx.signal ? {{ signal: ctx.signal }} : undefined);
            if (ctx.isCancelled && ctx.isCancelled()) {{
              return;
            }}
            const formatted = JSON.stringify(data, null, 2);
            lastPayloadViewId = "evolution";
            lastPayloadText = formatted;
            if (outputEl) {{
              outputEl.textContent = formatted;
            }}
            const ep = data.epistasis || {{}};
            const kpis = renderKpiCards({{
              status: String(data.status || "HOMEOSTATIC"),
              homeostasis_index: Number(data.homeostasis_index || 0).toFixed(4),
              allostatic_load: Number(data.allostatic_load || 0).toFixed(4),
              ashby_ratio: Number(data.ashby_ratio || 0).toFixed(2),
              may_damping_margin: Number(data.damping_margin || 0).toFixed(4),
              quorum_met: data.quorum_met ? "MET" : "UNMET",
              epistatic_conflicts: Number(ep.conflict_count || 0) + Number(ep.policing_violation_count || 0)
            }});
            kpiHost.replaceChildren();
            if (kpis) {{
              kpiHost.appendChild(kpis);
            }}
            const symbionts = Array.isArray(data.symbionts) ? data.symbionts : [];
            const table = document.createElement("table");
            table.className = "os-table";
            const thead = document.createElement("thead");
            const htr = document.createElement("tr");
            ["Component", "Version", "Caste", "Symbiosis", "Hooks", "Tools"].forEach((col) => {{
              const th = document.createElement("th");
              th.textContent = col;
              htr.appendChild(th);
            }});
            thead.appendChild(htr);
            table.appendChild(thead);
            const tbody = document.createElement("tbody");
            symbionts.forEach((sym) => {{
              const tr = document.createElement("tr");
              [
                String(sym.component_id || ""),
                String(sym.version || ""),
                String(sym.caste || ""),
                String(sym.symbiosis || ""),
                String(sym.hookimpls_count || 0),
                String(sym.mcp_tools_count || 0)
              ].forEach((val) => {{
                const td = document.createElement("td");
                td.textContent = val;
                tr.appendChild(td);
              }});
              tbody.appendChild(tr);
            }});
            table.appendChild(tbody);
            symTableHost.replaceChildren(table);
          }} catch (err) {{
            if (ctx.isCancelled && ctx.isCancelled()) {{
              return;
            }}
            toast("Evolution load failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }}

        refreshEvoBtn.addEventListener("click", () => loadEvolution());
        tinBtn.addEventListener("click", async () => {{
          const tgt = String(tinInp.value || "core").trim() || "core";
          try {{
            const res = await apiFetch("/api/v1/evolution/tinbergen/" + encodeURIComponent(tgt));
            resultPre.textContent = JSON.stringify(res, null, 2);
          }} catch (err) {{
            toast("Tinbergen query failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }});
        simBtn.addEventListener("click", async () => {{
          const src = String(simInp.value || "").trim();
          if (!src) {{
            toast("Enter a candidate pack slug or path.", "warn");
            return;
          }}
          try {{
            const res = await apiFetch("/api/v1/evolution/simulate", {{
              method: "POST",
              headers: {{ "Content-Type": "application/json", "X-TQR-Workbench": "1" }},
              body: JSON.stringify({{ source: src }})
            }});
            resultPre.textContent = JSON.stringify(res, null, 2);
            toast(res.allowed ? "Candidate ALLOWED" : "Candidate BLOCKED", res.allowed ? "ok" : "warn");
          }} catch (err) {{
            toast("Simulation failed: " + String(err && err.message ? err.message : err), "error");
          }}
        }});

        await loadEvolution();
      }}

      registerStudioRenderer("evolution", renderCoreEvolutionFallback, {{ priority: -10 }});

      function runActiveCleanups() {{
        if (activeAbortController) {{
          try {{
            activeAbortController.abort();
          }} catch (_err) {{
            /* ignore abort errors */
          }}
          activeAbortController = null;
        }}
        const fns = activeCleanups;
        activeCleanups = [];
        fns.forEach((fn) => {{
          try {{
            fn();
          }} catch (_err) {{
            /* isolate cleanup errors */
          }}
        }});
      }}

      async function renderActiveView() {{
        const view = findViewByHash(window.location.hash);
        if (!view) {{
          return;
        }}
        renderSeq += 1;
        const mySeq = renderSeq;
        runActiveCleanups();
        activeView = view;
        activeAbortController = typeof AbortController !== "undefined" ? new AbortController() : null;
        const signal = activeAbortController ? activeAbortController.signal : undefined;

        document.querySelectorAll(".nav-tab[data-view-id]").forEach((el) => {{
          const active = el.getAttribute("data-view-id") === view.id;
          el.classList.toggle("active", active);
          el.setAttribute("aria-selected", active ? "true" : "false");
          if (active) {{
            el.setAttribute("aria-current", "page");
          }} else {{
            el.removeAttribute("aria-current");
          }}
        }});

        if (crumbEl) {{
          crumbEl.textContent = META.display_name + " OS / " + view.label;
        }}
        if (titleEl) {{
          titleEl.textContent = META.display_name + " OS — " + view.label;
        }}
        if (sourceBadgeEl) {{
          sourceBadgeEl.textContent = view.source || "core";
        }}
        if (descEl) {{
          descEl.textContent = view.description || ("Source: " + view.source);
        }}

        setPrivateSurface(
          Boolean(view.private_quarantined),
          view.private_quarantined ? (view.label + " (" + view.source + " · local-only)") : ""
        );

        const safeEndpoint = sanitizeUrl(view.endpoint);
        if (linksEl) {{
          const linkNode = document.createElement("a");
          linkNode.className = "os-pill";
          linkNode.setAttribute("href", safeEndpoint);
          linkNode.setAttribute("target", "_blank");
          linkNode.setAttribute("rel", "noopener");
          linkNode.textContent = "API: " + safeEndpoint;
          linksEl.replaceChildren(linkNode);
        }}

        const rawHash = window.location.hash || view.route || "#forge/repos";
        const qIndex = rawHash.indexOf("?");
        const params = new URLSearchParams(qIndex >= 0 ? rawHash.slice(qIndex + 1) : "");

        await ensurePackStudioLoaded(view.source);
        if (mySeq !== renderSeq) {{
          return;
        }}

        const chosen = studioRenderers.get(view.id) || studioRenderers.get("*");
        const renderer = chosen ? chosen.fn : null;
        lastRenderedRevision = rendererRevision;
        if (renderer && studioEl) {{
          studioEl.replaceChildren();
          if (interactiveEl) {{
            interactiveEl.replaceChildren();
          }}
          try {{
            await renderer({{
              view,
              hash: rawHash,
              params,
              container: studioEl,
              interactiveEl,
              outputEl,
              meta: META,
              views: VIEWS,
              os: window.TQR_OS,
              apiFetch,
              signal,
              setHash: navigate,
              isCancelled: () => mySeq !== renderSeq,
              onCleanup: (fn) => {{
                if (typeof fn === "function") {{
                  activeCleanups.push(fn);
                }}
              }}
            }});
            return;
          }} catch (err) {{
            if (mySeq !== renderSeq) {{
              return;
            }}
            toast("Studio renderer failed: " + String(err && err.message ? err.message : err), "warn");
          }}
        }}

        if (studioEl) {{
          studioEl.replaceChildren();
        }}
        if (outputEl) {{
          outputEl.textContent = "Fetching " + safeEndpoint + "...";
        }}
        try {{
          const data = await apiFetch(safeEndpoint, signal ? {{ signal }} : undefined);
          if (mySeq !== renderSeq) {{
            return;
          }}
          const formatted = JSON.stringify(data, null, 2);
          lastPayloadViewId = view.id;
          lastPayloadText = formatted;
          if (outputEl) {{
            outputEl.textContent = formatted;
          }}
          renderInteractivePayload(data);
        }} catch (err) {{
          if (mySeq !== renderSeq) {{
            return;
          }}
          const errText = "Request failed: " + String(err && err.message ? err.message : err);
          lastPayloadViewId = view.id;
          lastPayloadText = errText;
          if (outputEl) {{
            outputEl.textContent = errText;
          }}
          if (interactiveEl) {{
            const errCard = document.createElement("div");
            errCard.className = "os-card";
            errCard.textContent = errText;
            interactiveEl.replaceChildren(errCard);
          }}
        }}
      }}

      window.TQR_OS = {{
        version: META.version,
        VIEWS,
        META,
        escapeHtml,
        sanitizeUrl,
        navigate,
        openDrawer,
        closeDrawer,
        toast,
        openCommandPalette,
        registerCommandItems,
        registerStudioRenderer,
        getTheme,
        setTheme,
        toggleTheme,
        setPrivateSurface,
        mountTopbarPills,
        openQuarantineInspector,
        rerender: renderActiveView
      }};

      try {{
        const savedTheme = window.localStorage.getItem(THEME_STORAGE_KEY);
        setTheme(savedTheme === "light" ? "light" : "dark");
      }} catch (_err) {{
        setTheme("dark");
      }}

      if (sidebarToggleBtn) {{
        sidebarToggleBtn.addEventListener("click", () => toggleSidebar());
      }}
      if (quarantinePillBtn) {{
        quarantinePillBtn.addEventListener("click", openQuarantineInspector);
      }}
      if (privRibbonInspectBtn) {{
        privRibbonInspectBtn.addEventListener("click", openQuarantineInspector);
      }}
      if (rawBtn) {{
        rawBtn.addEventListener("click", openRawPayloadDrawer);
      }}
      if (themeBtn) {{
        themeBtn.addEventListener("click", toggleTheme);
      }}
      if (railThemeBtn) {{
        railThemeBtn.addEventListener("click", toggleTheme);
      }}
      if (drawerCloseBtn) {{
        drawerCloseBtn.addEventListener("click", closeDrawer);
      }}
      if (cmdkTriggerBtn) {{
        cmdkTriggerBtn.addEventListener("click", openCommandPalette);
      }}
      if (cmdkEl) {{
        cmdkEl.addEventListener("click", (ev) => {{
          if (ev.target === cmdkEl) {{
            closeCommandPalette();
          }}
        }});
      }}
      if (cmdkInput) {{
        cmdkInput.addEventListener("input", () => {{
          cmdkActiveIdx = 0;
          renderCommandList();
        }});
        cmdkInput.addEventListener("keydown", (ev) => {{
          if (ev.key === "ArrowDown") {{
            ev.preventDefault();
            if (cmdkFiltered.length > 0) {{
              cmdkActiveIdx = (cmdkActiveIdx + 1) % cmdkFiltered.length;
              renderCommandList();
            }}
          }} else if (ev.key === "ArrowUp") {{
            ev.preventDefault();
            if (cmdkFiltered.length > 0) {{
              cmdkActiveIdx = (cmdkActiveIdx - 1 + cmdkFiltered.length) % cmdkFiltered.length;
              renderCommandList();
            }}
          }} else if (ev.key === "Enter") {{
            ev.preventDefault();
            const chosen = cmdkFiltered[cmdkActiveIdx];
            if (chosen) {{
              closeCommandPalette();
              if (typeof chosen.action === "function") {{
                chosen.action();
              }} else if (chosen.route) {{
                navigate(chosen.route);
              }}
            }}
          }} else if (ev.key === "Escape") {{
            ev.preventDefault();
            closeCommandPalette();
          }}
        }});
      }}
      document.addEventListener("keydown", (ev) => {{
        if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {{
          ev.preventDefault();
          if (cmdkEl && !cmdkEl.hidden) {{
            closeCommandPalette();
          }} else {{
            openCommandPalette();
          }}
        }} else if (ev.key === "Escape") {{
          if (cmdkEl && !cmdkEl.hidden) {{
            closeCommandPalette();
          }} else if (drawerEl && !drawerEl.hidden) {{
            closeDrawer();
          }}
        }}
      }});

      window.addEventListener("hashchange", renderActiveView);

      const privateSources = Array.from(
        new Set(
          VIEWS
            .filter((v) => v && v.private_quarantined && v.source && v.source !== "core")
            .map((v) => String(v.source))
        )
      );
      if (privateSources.length > 0) {{
        Promise.all(privateSources.map((src) => ensurePackStudioLoaded(src)))
          .catch(() => null)
          .finally(() => {{
            if (renderSeq === 0 || lastRenderedRevision !== rendererRevision) {{
              renderActiveView();
            }}
          }});
      }} else {{
        renderActiveView();
      }}
    }})();
  </script>{eager_studio_tag}
</body>
</html>
"""
