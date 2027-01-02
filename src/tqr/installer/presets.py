"""Dynamic public-safe starter battery discovery, installer presets, and declarative selection models."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tqr.identity import default_accepted_protocols

SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,23}$")
BATTERY_ID_RE = re.compile(r"^battery-[a-z0-9][a-z0-9-]{0,47}$")
MAX_HOOK_CHARS = 8000

PRESET_NAMES: tuple[str, ...] = ("minimal", "recommended", "full-generic")

SUPPORTED_HOST_ADAPTERS: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "cursor",
    "windsurf",
    "codex",
    "kilo",
)

SUPPORTED_MODES: tuple[str, ...] = (
    "standard",
    "independent-fork",
    "migrate-legacy",
)

SUPPORTED_PROFILES: tuple[str, ...] = (
    "default",
    "minimal",
    "legacy-ai",
    "home-private",
    "work-clean",
)


def _load_catalog_toml(
    catalog_file: Path,
) -> tuple[list[str], dict[str, str], dict[str, list[str]]]:
    """Parse one external catalog.toml for public-safe starter batteries and presets."""
    battery_ids: list[str] = []
    descriptions: dict[str, str] = {}
    presets_map: dict[str, list[str]] = {name: [] for name in PRESET_NAMES}

    if not catalog_file.is_file():
        return battery_ids, descriptions, presets_map

    try:
        parsed = tomllib.loads(catalog_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return battery_ids, descriptions, presets_map

    raw_plugins = parsed.get("plugins")
    if isinstance(raw_plugins, list):
        for entry in raw_plugins:
            if not isinstance(entry, Mapping):
                continue
            tier = str(entry.get("tier", "")).strip().lower()
            allow_public = entry.get("allow_public_release", True) is True
            private_q = entry.get("private_quarantined", False) is True
            if tier != "battery" or not allow_public or private_q:
                continue
            name = str(entry.get("name", "")).strip()
            if not name or not BATTERY_ID_RE.fullmatch(name):
                continue
            if name not in battery_ids:
                battery_ids.append(name)
            desc = str(entry.get("description", "")).strip()
            if desc:
                descriptions[name] = desc
            entry_presets = entry.get("presets")
            if isinstance(entry_presets, list):
                for p_raw in entry_presets:
                    p_name = str(p_raw).strip().replace("_", "-")
                    if p_name in presets_map and name not in presets_map[p_name]:
                        presets_map[p_name].append(name)

    raw_presets = parsed.get("presets")
    if isinstance(raw_presets, Mapping):
        for canonical in PRESET_NAMES:
            raw_list = raw_presets.get(canonical)
            if raw_list is None:
                raw_list = raw_presets.get(canonical.replace("-", "_"))
            if isinstance(raw_list, list):
                ordered: list[str] = []
                for item in raw_list:
                    bid = str(item).strip()
                    if bid and BATTERY_ID_RE.fullmatch(bid) and bid not in ordered:
                        ordered.append(bid)
                        if bid not in battery_ids:
                            battery_ids.append(bid)
                if ordered:
                    presets_map[canonical] = ordered

    return battery_ids, descriptions, presets_map


def _scan_battery_manifests(
    search_dirs: Iterable[Path],
) -> tuple[list[str], dict[str, str]]:
    """Scan search_paths/*/pack.toml for public-safe tier=='battery' manifests."""
    found_ids: list[str] = []
    descriptions: dict[str, str] = {}
    seen_manifests: set[Path] = set()

    for raw_root in search_dirs:
        root = Path(raw_root).expanduser()
        if not root.is_dir():
            continue
        candidates: list[Path] = []
        direct = root / "pack.toml"
        if direct.is_file():
            candidates.append(direct)
        try:
            children = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            children = []
        for child in children:
            if not child.is_dir():
                continue
            nested = child / "pack.toml"
            if nested.is_file():
                candidates.append(nested)
            elif child.name == "batteries":
                try:
                    grandchildren = sorted(child.iterdir(), key=lambda p: p.name)
                except OSError:
                    grandchildren = []
                for grandchild in grandchildren:
                    if grandchild.is_dir() and (grandchild / "pack.toml").is_file():
                        candidates.append(grandchild / "pack.toml")

        for manifest_path in candidates:
            try:
                resolved = manifest_path.resolve()
            except OSError:
                continue
            if resolved in seen_manifests:
                continue
            seen_manifests.add(resolved)
            try:
                raw = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError):
                continue
            data = raw.get("pack") if isinstance(raw.get("pack"), dict) else raw
            if not isinstance(data, Mapping):
                continue
            tier = str(data.get("tier", "")).strip().lower()
            private_q = data.get("private_quarantined") is True
            allow_pub = data.get("allow_public_release", not private_q) is True
            if tier != "battery" or private_q or not allow_pub:
                continue
            name = str(data.get("name", "")).strip()
            if not name or not BATTERY_ID_RE.fullmatch(name):
                continue
            if name not in found_ids:
                found_ids.append(name)
            desc = str(data.get("description", "")).strip()
            if desc and name not in descriptions:
                descriptions[name] = desc

    return found_ids, descriptions


def _sibling_catalog_files(base_dir: Path) -> list[Path]:
    """Locate sibling *-packs/catalog.toml manifests under base_dir if present on disk."""
    results: list[Path] = []
    if not base_dir.is_dir():
        return results
    preferred = base_dir / "tqr-packs" / "catalog.toml"
    if preferred.is_file():
        results.append(preferred)
    try:
        children = sorted(base_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        children = []
    for child in children:
        if child.is_dir() and child.name.endswith("-packs"):
            cand = child / "catalog.toml"
            if cand.is_file() and cand not in results:
                results.append(cand)
    return results


def _append_catalog_file(candidates: list[Path], path_val: Path) -> None:
    if path_val.is_file() and path_val not in candidates:
        candidates.append(path_val)


def _collect_catalog_from_config(
    config: Any,
    catalog_candidates: list[Path],
    scan_dirs: list[Path],
    explicit_catalog_control: bool,
) -> bool:
    packs_dir = getattr(config, "packs_dir", None)
    if packs_dir is not None:
        _append_catalog_file(catalog_candidates, Path(packs_dir).expanduser() / "catalog.toml")

    raw_cfg = getattr(config, "raw", None)
    if isinstance(raw_cfg, Mapping):
        plugins_tbl = raw_cfg.get("plugins")
        if isinstance(plugins_tbl, Mapping) and "catalogs" in plugins_tbl:
            explicit_catalog_control = True
            raw_cats = plugins_tbl.get("catalogs")
            if isinstance(raw_cats, list):
                cfg_dir = getattr(config, "config_dir", None)
                for item in raw_cats:
                    if not isinstance(item, str) or not item.strip():
                        continue
                    p = Path(item).expanduser()
                    if not p.is_absolute() and cfg_dir is not None:
                        p = Path(cfg_dir) / p
                    if p.is_dir():
                        p = p / "catalog.toml"
                    _append_catalog_file(catalog_candidates, p)

    core_dir = getattr(config, "core_dir", None)
    if core_dir is not None and not explicit_catalog_control and not catalog_candidates:
        for sib in _sibling_catalog_files(Path(core_dir).expanduser().parent):
            _append_catalog_file(catalog_candidates, sib)

    for sp in getattr(config, "packs_search_paths", None) or ():
        sp_path = Path(sp).expanduser()
        if sp_path not in scan_dirs:
            scan_dirs.append(sp_path)
    return explicit_catalog_control


def _collect_catalog_sources(
    search_paths: Sequence[Path | str] | None,
    catalog_path: Path | str | None,
    config: Any | None,
) -> tuple[list[Path], list[Path]]:
    catalog_candidates: list[Path] = []
    scan_dirs: list[Path] = []
    explicit_catalog_control = False

    if catalog_path is not None:
        explicit_catalog_control = True
        cat_p = Path(catalog_path).expanduser()
        if cat_p.is_dir():
            cat_p = cat_p / "catalog.toml"
        _append_catalog_file(catalog_candidates, cat_p)

    if search_paths is not None:
        explicit_catalog_control = True
        for sp in search_paths:
            sp_path = Path(sp).expanduser()
            scan_dirs.append(sp_path)
            if catalog_path is None:
                _append_catalog_file(catalog_candidates, sp_path / "catalog.toml")
                _append_catalog_file(catalog_candidates, sp_path.parent / "catalog.toml")

    if config is not None:
        explicit_catalog_control = _collect_catalog_from_config(
            config, catalog_candidates, scan_dirs, explicit_catalog_control
        )

    if not explicit_catalog_control and not catalog_candidates:
        resolved_here = Path(__file__).resolve()
        if len(resolved_here.parents) > 4:
            for sib in _sibling_catalog_files(resolved_here.parents[4]):
                _append_catalog_file(catalog_candidates, sib)

    return catalog_candidates, scan_dirs


def discover_battery_catalog(
    search_paths: Sequence[Path | str] | None = None,
    catalog_path: Path | str | None = None,
    config: Any | None = None,
) -> tuple[tuple[str, ...], dict[str, str], dict[str, tuple[str, ...]]]:
    """Dynamically discover public-safe starter batteries, descriptions, and presets.

    Zero hardcoded battery identifiers exist in core: catalog entries are loaded from
    explicit `catalog_path`, `<config.packs_dir>/catalog.toml`, `[plugins].catalogs`,
    sibling `*-packs/catalog.toml` when present on disk, and `packs_search_paths/*/pack.toml`.
    Returns `(battery_ids, descriptions, presets_map)` cleanly even when empty.
    """
    catalog_candidates, scan_dirs = _collect_catalog_sources(search_paths, catalog_path, config)
    ordered_ids: list[str] = []
    descriptions: dict[str, str] = {}
    presets_lists: dict[str, list[str]] = {name: [] for name in PRESET_NAMES}

    seen_catalogs: set[Path] = set()
    for cat_file in catalog_candidates:
        try:
            resolved_cat = cat_file.resolve()
        except OSError:
            continue
        if resolved_cat in seen_catalogs:
            continue
        seen_catalogs.add(resolved_cat)
        c_ids, c_descs, c_presets = _load_catalog_toml(cat_file)
        for bid in c_ids:
            if bid not in ordered_ids:
                ordered_ids.append(bid)
        for bid, desc in c_descs.items():
            descriptions.setdefault(bid, desc)
        for p_name in PRESET_NAMES:
            for bid in c_presets.get(p_name, []):
                if bid not in presets_lists[p_name]:
                    presets_lists[p_name].append(bid)

    if scan_dirs:
        m_ids, m_descs = _scan_battery_manifests(scan_dirs)
        for bid in m_ids:
            if bid not in ordered_ids:
                ordered_ids.append(bid)
        for bid, desc in m_descs.items():
            descriptions.setdefault(bid, desc)

    for bid in ordered_ids:
        descriptions.setdefault(bid, f"Starter battery plugin {bid}")
        if bid not in presets_lists["full-generic"]:
            presets_lists["full-generic"].append(bid)

    return (
        tuple(ordered_ids),
        descriptions,
        {name: tuple(presets_lists[name]) for name in PRESET_NAMES},
    )


def __getattr__(name: str) -> Any:
    """Provide dynamic backward-compatible access to catalog-backed battery constants."""
    if name == "PUBLIC_SAFE_BATTERIES":
        return discover_battery_catalog()[0]
    if name == "BATTERY_DESCRIPTIONS":
        return discover_battery_catalog()[1]
    if name == "BATTERY_PRESETS":
        return discover_battery_catalog()[2]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def validate_slug(slug: str) -> str:
    """Validate white-label brand slug against ^[a-z][a-z0-9-]{1,23}$."""
    try:
        from tqr.identity import validate_slug as sdk_validate_slug

        return str(sdk_validate_slug(slug))
    except ImportError:
        pass
    cleaned = slug.strip()
    if not SLUG_RE.match(cleaned):
        raise ValueError(
            f"Invalid slug '{slug}'. Expected lowercase pattern ^[a-z][a-z0-9-]{{1,23}}$."
        )
    return cleaned


def validate_batteries(
    batteries: Iterable[str],
    *,
    catalog: Iterable[str] | None = None,
    allow_unlisted: bool = False,
) -> tuple[str, ...]:
    """Validate starter battery identifiers against pattern and discovered catalog."""
    resolved_catalog: set[str] | None = None
    if not allow_unlisted:
        if catalog is not None:
            resolved_catalog = {str(item).strip() for item in catalog if str(item).strip()}
        else:
            discovered = discover_battery_catalog()[0]
            if discovered:
                resolved_catalog = set(discovered)

    ordered: list[str] = []
    seen: set[str] = set()
    for item in batteries:
        name = str(item).strip()
        if not name:
            continue
        if not BATTERY_ID_RE.fullmatch(name):
            raise ValueError(
                f"Battery '{name}' is not in PUBLIC_SAFE_BATTERIES. "
                "Private or unknown packs must be attached via local packs.lock, never starter batteries."
            )
        if resolved_catalog is not None and name not in resolved_catalog:
            raise ValueError(
                f"Battery '{name}' is not in PUBLIC_SAFE_BATTERIES. "
                "Private or unknown packs must be attached via local packs.lock, never starter batteries."
            )
        if name not in seen:
            ordered.append(name)
            seen.add(name)
    return tuple(ordered)


def resolve_preset(
    preset_name: str,
    custom_batteries: Iterable[str] | None = None,
    *,
    search_paths: Sequence[Path | str] | None = None,
    catalog_path: Path | str | None = None,
    config: Any | None = None,
) -> tuple[str, ...]:
    """Resolve a named battery preset or validate a custom battery subset."""
    catalog_ids, _descs, presets_map = discover_battery_catalog(
        search_paths=search_paths,
        catalog_path=catalog_path,
        config=config,
    )
    if preset_name == "custom":
        if custom_batteries is None:
            raise ValueError("Preset 'custom' requires an explicit battery list.")
        return validate_batteries(
            custom_batteries,
            catalog=catalog_ids if catalog_ids else None,
        )
    if preset_name not in presets_map:
        raise ValueError(
            f"Unknown battery preset '{preset_name}'. "
            f"Expected one of {tuple(presets_map.keys())} or 'custom'."
        )
    if custom_batteries is not None:
        return validate_batteries(
            custom_batteries,
            catalog=catalog_ids if catalog_ids else None,
        )
    return presets_map[preset_name]


def validate_host_adapters(hosts: Iterable[str]) -> tuple[str, ...]:
    """Validate host AI agent adapter names against SUPPORTED_HOST_ADAPTERS."""
    allowed = set(SUPPORTED_HOST_ADAPTERS)
    ordered: list[str] = []
    seen: set[str] = set()
    for host in hosts:
        name = host.strip().lower()
        if not name:
            continue
        if name not in allowed:
            raise ValueError(
                f"Unsupported host adapter '{host}'. Expected one of {SUPPORTED_HOST_ADAPTERS}."
            )
        if name not in seen:
            ordered.append(name)
            seen.add(name)
    return tuple(ordered)


def default_paths_for_slug(slug: str, home: Path | None = None) -> dict[str, Any]:
    """Build single-slug source umbrella and flat single-level XDG path defaults."""
    valid_slug = validate_slug(slug)
    root = Path(home) if home is not None else Path.home()
    umbrella_src = root / "src" / valid_slug
    packs_dir = umbrella_src / f"{valid_slug}-packs"
    config_dir = root / ".config" / valid_slug
    data_dir = root / ".local" / "share" / valid_slug
    state_dir = root / ".local" / "state" / valid_slug
    cache_dir = root / ".cache" / valid_slug

    return {
        "umbrella_src_dir": str(umbrella_src),
        "core_dir": str(umbrella_src / f"{valid_slug}-core"),
        "genesis_dir": str(umbrella_src / f"{valid_slug}-genesis"),
        "packs_dir": str(packs_dir),
        "config_dir": str(config_dir),
        "data_dir": str(data_dir),
        "state_dir": str(state_dir),
        "cache_dir": str(cache_dir),
        "plugins_dir": str(data_dir / "plugins"),
        "skills_dir": str(data_dir / "skills"),
        "rules_dir": str(data_dir / "rules"),
        "workflows_dir": str(data_dir / "workflows"),
        "indexes_dir": str(data_dir / "indexes"),
        "vaults_dir": str(data_dir / "vaults"),
        "logs_dir": str(state_dir / "logs"),
        "packs_search_paths": [
            str(packs_dir / "batteries"),
            str(packs_dir / "public"),
            str(packs_dir / "private"),
        ],
        "default_pack_install_dir": str(packs_dir / "public"),
    }


@dataclass(frozen=True)
class InstallerSelection:
    """Validated declarative state captured across all 7 installer wizard steps."""

    slug: str = "tqr"
    display_name: str = "TQR"
    mode: str = "standard"
    pack_protocol: str = "harness-pack/v1"
    accepted_protocols: tuple[str, ...] = default_accepted_protocols("tqr")
    upstream_origin: str = "none"
    preset: str = "recommended"
    batteries: tuple[str, ...] = field(default_factory=lambda: resolve_preset("recommended"))
    external_packs: tuple[dict[str, str], ...] = ()
    host_adapters: tuple[str, ...] = ("antigravity", "claude-code", "cursor")
    modify_shell_path: bool = False
    server_port: int = 8010
    legacy_coexistence_port: int = 8001
    active_profile: str = "default"
    preserve_legacy_ai: bool = True
    legacy_ai_path: str = ""
    secrets_backend: str = "env_file_0600"
    paths: dict[str, Any] = field(default_factory=dict)

    @property
    def env_prefix(self) -> str:
        """Return UPPER_SNAKE environment variable prefix for this brand slug."""
        return self.slug.upper().replace("-", "_")

    @property
    def cli_binary(self) -> str:
        """Return CLI executable name for this brand slug."""
        return self.slug

    @property
    def mcp_server_name(self) -> str:
        """Return white-label MCP binary/server name."""
        return f"{self.slug}-mcp"

    @property
    def hook_binary_name(self) -> str:
        """Return white-label hook runner binary name."""
        return f"{self.slug}-hook"

    @property
    def maintenance_binary_name(self) -> str:
        """Return white-label maintenance CLI binary name."""
        return f"{self.slug}-maintenance"

    @property
    def agy_launcher_binary_name(self) -> str:
        """Return white-label mode-aware Antigravity launcher binary name."""
        return f"{self.slug}-agy"

    def to_dict(self) -> dict[str, Any]:
        """Serialize selection into a JSON-safe dictionary."""
        return {
            "slug": self.slug,
            "display_name": self.display_name,
            "cli_binary": self.cli_binary,
            "env_prefix": self.env_prefix,
            "mode": self.mode,
            "pack_protocol": self.pack_protocol,
            "accepted_protocols": list(self.accepted_protocols),
            "upstream_origin": self.upstream_origin,
            "preset": self.preset,
            "batteries": list(self.batteries),
            "external_packs": [dict(p) for p in self.external_packs],
            "host_adapters": list(self.host_adapters),
            "modify_shell_path": self.modify_shell_path,
            "server_port": self.server_port,
            "active_profile": self.active_profile,
            "preserve_legacy_ai": self.preserve_legacy_ai,
            "legacy_ai_path": self.legacy_ai_path,
            "secrets_backend": self.secrets_backend,
            "paths": dict(self.paths),
        }


def load_preset_file(path: Path) -> dict[str, Any]:
    """Load a declarative TOML preset file for headless --non-interactive execution."""
    preset_path = Path(path)
    if not preset_path.exists():
        raise FileNotFoundError(f"Preset TOML file not found: {preset_path}")
    return tomllib.loads(preset_path.read_text(encoding="utf-8"))


def selection_from_mapping(
    raw: Mapping[str, Any],
    *,
    home: Path | None = None,
    default_secrets_backend: str = "env_file_0600",
) -> InstallerSelection:
    """Build a validated InstallerSelection from a flat or sectioned preset mapping."""
    resolved_home = Path(home) if home is not None else Path.home()
    fw = raw.get("framework", raw.get("identity", {}))
    prof = raw.get("profile", {})
    bat = raw.get("batteries", {})
    hosts_cfg = raw.get("host_adapters", raw.get("hosts", {}))
    srv = raw.get("server", {})
    sec = raw.get("secrets", {})
    raw_paths = raw.get("paths", {})

    slug = validate_slug(str(fw.get("slug", raw.get("slug", "tqr"))))
    display_name = str(fw.get("display_name", raw.get("display_name", slug.upper())))
    mode = str(fw.get("mode", raw.get("mode", "standard")))
    if mode not in SUPPORTED_MODES:
        raise ValueError(f"Unsupported installer mode '{mode}'. Expected one of {SUPPORTED_MODES}.")

    pack_protocol = str(fw.get("pack_protocol", "harness-pack/v1"))
    if pack_protocol != "harness-pack/v1":
        raise ValueError("pack_protocol must remain 'harness-pack/v1' for interoperability.")

    default_accepted = ("harness-pack/v1", f"{slug}-pack/v1")
    raw_accepted = fw.get("accepted_protocols", raw.get("accepted_protocols", default_accepted))
    accepted_list = [str(p) for p in raw_accepted]
    if "harness-pack/v1" not in accepted_list:
        accepted_list.insert(0, "harness-pack/v1")
    accepted_protocols = tuple(dict.fromkeys(accepted_list))

    upstream_origin = str(
        fw.get("upstream_origin", "none" if mode == "independent-fork" else "local-forge")
    )

    preset_name = str(bat.get("preset", raw.get("preset", "recommended")))
    explicit_bats = bat.get("enabled", raw.get("batteries_enabled"))
    if explicit_bats is not None:
        batteries = validate_batteries(explicit_bats)
    else:
        batteries = resolve_preset(preset_name)

    if isinstance(hosts_cfg, Mapping):
        raw_hosts = hosts_cfg.get("enabled", ("antigravity", "claude-code", "cursor"))
        modify_shell_path = bool(
            hosts_cfg.get("modify_shell_path", raw.get("modify_shell_path", False))
        )
    else:
        raw_hosts = hosts_cfg
        modify_shell_path = bool(raw.get("modify_shell_path", False))
    host_adapters = validate_host_adapters(raw_hosts)

    paths = default_paths_for_slug(slug, home=resolved_home)
    if isinstance(raw_paths, Mapping):
        for k, v in raw_paths.items():
            if v is not None:
                paths[str(k)] = list(v) if isinstance(v, (list, tuple)) else str(v)

    # Re-derive dependent flat XDG subdirs when top-level dirs were overridden without explicit subdirs.
    data_root = Path(str(paths["data_dir"]))
    for sub in ("plugins", "skills", "rules", "workflows", "indexes", "vaults"):
        key = f"{sub}_dir"
        if not isinstance(raw_paths, Mapping) or key not in raw_paths:
            paths[key] = str(data_root / sub)
    state_root = Path(str(paths["state_dir"]))
    if not isinstance(raw_paths, Mapping) or "logs_dir" not in raw_paths:
        paths["logs_dir"] = str(state_root / "logs")
    umbrella_root = Path(str(paths["umbrella_src_dir"]))
    if not isinstance(raw_paths, Mapping) or "core_dir" not in raw_paths:
        paths["core_dir"] = str(umbrella_root / f"{slug}-core")
    if not isinstance(raw_paths, Mapping) or "genesis_dir" not in raw_paths:
        paths["genesis_dir"] = str(umbrella_root / f"{slug}-genesis")
    if not isinstance(raw_paths, Mapping) or "packs_dir" not in raw_paths:
        paths["packs_dir"] = str(umbrella_root / f"{slug}-packs")
    packs_root = Path(str(paths["packs_dir"]))
    if not isinstance(raw_paths, Mapping) or "packs_search_paths" not in raw_paths:
        paths["packs_search_paths"] = [
            str(packs_root / "batteries"),
            str(packs_root / "public"),
            str(packs_root / "private"),
        ]
    if not isinstance(raw_paths, Mapping) or "default_pack_install_dir" not in raw_paths:
        paths["default_pack_install_dir"] = str(packs_root / "public")

    raw_ext = raw.get("external_packs", raw.get("packs", {}).get("external", ()))
    ext_packs: list[dict[str, str]] = []
    for entry in raw_ext:
        if isinstance(entry, str):
            p_name = Path(entry.rstrip("/")).name or "external-pack"
            ext_packs.append({"name": p_name, "source": entry, "tier": "local"})
        elif isinstance(entry, Mapping):
            ext_packs.append({str(k): str(v) for k, v in entry.items()})

    active_profile = str(prof.get("active", raw.get("active_profile", "default")))
    if active_profile not in SUPPORTED_PROFILES:
        raise ValueError(
            f"Unsupported profile '{active_profile}'. Expected one of {SUPPORTED_PROFILES}."
        )
    legacy_ai_path = str(
        prof.get("legacy_ai_path", raw.get("legacy_ai_path", str(resolved_home / ".ai")))
    )
    server_port = int(srv.get("port", raw.get("server_port", 8010)))
    secrets_backend = str(sec.get("backend", default_secrets_backend))

    return InstallerSelection(
        slug=slug,
        display_name=display_name,
        mode=mode,
        pack_protocol=pack_protocol,
        accepted_protocols=accepted_protocols,
        upstream_origin=upstream_origin,
        preset=preset_name,
        batteries=batteries,
        external_packs=tuple(ext_packs),
        host_adapters=host_adapters,
        modify_shell_path=modify_shell_path,
        server_port=server_port,
        active_profile=active_profile,
        preserve_legacy_ai=True,
        legacy_ai_path=legacy_ai_path,
        secrets_backend=secrets_backend,
        paths=paths,
    )
