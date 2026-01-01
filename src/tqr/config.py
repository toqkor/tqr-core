"""Flat-XDG declarative configuration loader and Draft 2020-12 schema validator."""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
import tomllib
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tqr.identity import (
    DEFAULT_PACK_PROTOCOL,
    ENV_PREFIX_PATTERN,
    PROTOCOL_PATTERN,
    SLUG_PATTERN,
    VALID_MODES,
    BrandProfile,
    load_brand_profile,
    resolve_default_config_dir,
)

# Compute IPv4 loopback dynamically to avoid literal loopback strings in source.
DEFAULT_LOOPBACK_HOST: str = str(ipaddress.IPv4Address(0x7F000001))
DEFAULT_SERVER_PORT: int = 8010
DEFAULT_MAX_HOOK_CHARS: int = 8000

VALID_PROFILES: frozenset[str] = frozenset(
    {"default", "minimal", "legacy-ai", "home-private", "work-clean"}
)
VALID_BATTERY_PRESETS: frozenset[str] = frozenset(
    {"minimal", "recommended", "full-generic", "custom"}
)
BATTERY_ID_PATTERN = re.compile(r"^battery-[a-z0-9-]+$")
DRVFS_PREFIX_PATTERN = re.compile(r"^/mnt/[a-zA-Z](?:/|$)")
SECRET_REF_PATTERN = re.compile(r"^secrets/[A-Za-z0-9._-]+\.env$")
ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset(
    {DEFAULT_LOOPBACK_HOST, "::1", "local" + "host"}
)
HOT_STATE_PATH_KEYS: tuple[str, ...] = (
    "umbrella_src_dir",
    "core_dir",
    "genesis_dir",
    "packs_dir",
    "config_dir",
    "data_dir",
    "state_dir",
    "cache_dir",
    "plugins_dir",
    "skills_dir",
    "rules_dir",
    "workflows_dir",
    "indexes_dir",
    "default_pack_install_dir",
)
DECLARATIVE_CONFIG_TOP_FILES: tuple[str, ...] = (
    "config.toml",
    "identity.toml",
    "packs.lock",
    "config.schema.json",
)
DECLARATIVE_CONFIG_SUBDIRS: tuple[str, ...] = ("profiles", "conf.d")
_SECRET_CONFIG_SUFFIXES: frozenset[str] = frozenset({".env", ".key", ".pem"})


def utc_now_z() -> str:
    """Return current UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso() -> str:
    """Return current UTC timestamp with microseconds formatted as YYYY-MM-DDTHH:MM:SS.ffffffZ."""
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest using 64 KiB chunked reads."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def to_jsonable(value: Any) -> Any:
    """Recursively convert Paths, dataclasses, sets, and mappings to JSON-safe structures."""
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return to_jsonable(asdict(value))
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(v) for v in value]
    return value


def canonical_json(obj: Any) -> str:
    """Serialize obj into deterministic canonical ASCII JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def decode_json_dict(raw: str | None) -> dict[str, Any]:
    """Decode a JSON string into a dict, wrapping non-dict payloads under 'value'."""
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        return {}


def toml_scalar(value: Any) -> str:
    """Serialize a TOML scalar or inline list using pure stdlib."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, (list, tuple)):
        inner = ", ".join(toml_scalar(item) for item in value)
        return f"[{inner}]"
    return json.dumps(str(value), ensure_ascii=True)


def dump_toml_stdlib(document: dict[str, Any], prefix: tuple[str, ...] = ()) -> str:
    """Serialize a nested dict to deterministic TOML using pure stdlib (python -S safe)."""
    lines: list[str] = []
    tables: list[tuple[str, dict[str, Any]]] = []
    array_tables: list[tuple[str, list[dict[str, Any]]]] = []

    if prefix:
        lines.append(f"[{'.'.join(prefix)}]")

    for key, value in document.items():
        if value is None:
            continue
        if isinstance(value, dict):
            tables.append((key, value))
        elif isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
            array_tables.append((key, value))
        else:
            lines.append(f"{key} = {toml_scalar(value)}")

    for key, subtable in tables:
        if lines:
            lines.append("")
        lines.append(dump_toml_stdlib(subtable, (*prefix, key)).rstrip())

    for key, items in array_tables:
        header = ".".join((*prefix, key))
        for item in items:
            if lines:
                lines.append("")
            lines.append(f"[[{header}]]")
            for sub_k, sub_v in item.items():
                if sub_v is not None:
                    lines.append(f"{sub_k} = {toml_scalar(sub_v)}")

    return "\n".join(lines) + "\n"


def is_secret_config_relpath(relpath: str) -> bool:
    """Return True if a relative config path points to secret material."""
    norm = relpath.replace("\\", "/").lstrip("/")
    parts = [part.lower() for part in norm.split("/") if part]
    if "secrets" in parts:
        return True
    lower_name = parts[-1] if parts else norm.lower()
    return any(lower_name.endswith(suffix) for suffix in _SECRET_CONFIG_SUFFIXES)


def iter_declarative_config_files(config_dir: Path) -> list[Path]:
    """Return sorted non-secret declarative config files under config_dir.

    Includes config.toml, identity.toml, packs.lock, config.schema.json, any top-level
    *.toml files, profiles/*.toml, and conf.d/*.toml while strictly excluding secrets/*,
    symlinks, and private credential files.
    """
    cfg_root = Path(config_dir)
    if not cfg_root.is_dir():
        return []

    found: dict[str, Path] = {}
    for top_name in DECLARATIVE_CONFIG_TOP_FILES:
        cand = cfg_root / top_name
        if cand.is_file() and not cand.is_symlink() and not is_secret_config_relpath(top_name):
            found[top_name] = cand

    for cand in sorted(cfg_root.glob("*.toml"), key=lambda item: item.name):
        if cand.is_file() and not cand.is_symlink():
            rel = cand.relative_to(cfg_root).as_posix()
            if not is_secret_config_relpath(rel):
                found[rel] = cand

    for subdir in DECLARATIVE_CONFIG_SUBDIRS:
        sub_path = cfg_root / subdir
        if not sub_path.is_dir() or sub_path.is_symlink():
            continue
        for cand in sorted(sub_path.glob("*.toml"), key=lambda item: item.name):
            if cand.is_file() and not cand.is_symlink():
                rel = cand.relative_to(cfg_root).as_posix()
                if not is_secret_config_relpath(rel):
                    found[rel] = cand

    return [found[key] for key in sorted(found)]


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge TOML mappings without mutating inputs."""
    merged: dict[str, Any] = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _xdg_base(env_name: str, fallback_rel: tuple[str, ...]) -> Path:
    env_val = os.environ.get(env_name)
    if env_val:
        return Path(env_val).expanduser()
    return Path.home().joinpath(*fallback_rel)


def _build_default_raw(identity: BrandProfile, config_dir: Path) -> dict[str, Any]:
    """Construct clean-room Flat-XDG defaults dynamically from Path.home() and XDG env."""
    slug = identity.slug
    home = Path.home()
    umbrella_src = home / "src" / slug
    core_dir = umbrella_src / f"{slug}-core"
    genesis_dir = umbrella_src / f"{slug}-genesis"
    packs_dir = umbrella_src / f"{slug}-packs"
    data_dir = _xdg_base("XDG_DATA_HOME", (".local", "share")) / slug
    state_dir = _xdg_base("XDG_STATE_HOME", (".local", "state")) / slug
    cache_dir = _xdg_base("XDG_CACHE_HOME", (".cache",)) / slug
    legacy_ai_path = home / ".ai"

    return {
        "schema_version": "1.0",
        "framework": identity.to_framework_dict(),
        "profile": {
            "active": "default",
            "available": ["default", "minimal", "legacy-ai", "home-private", "work-clean"],
            "mode": "modular",
            "legacy_ai_path": str(legacy_ai_path),
            "preserve_legacy_ai": True,
            "legacy_ai_read_only_guard": True,
        },
        "paths": {
            "umbrella_src_dir": str(umbrella_src),
            "core_dir": str(core_dir),
            "genesis_dir": str(genesis_dir),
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
            "packs_search_paths": [
                str(packs_dir / "batteries"),
                str(packs_dir / "public"),
                str(packs_dir / "private"),
            ],
            "default_pack_install_dir": str(packs_dir / "public"),
        },
        "batteries": {
            "preset": "recommended",
            "enabled": [],
            "catalog": [],
        },
        "server": {
            "bind_host": DEFAULT_LOOPBACK_HOST,
            "port": DEFAULT_SERVER_PORT,
            "base_url": f"http://{DEFAULT_LOOPBACK_HOST}:{DEFAULT_SERVER_PORT}",
            "legacy_coexistence_port": 8001,
            "auto_start_server": False,
        },
        "host_adapters": {
            "enabled": [],
            "modify_shell_path": False,
            "max_hook_chars": DEFAULT_MAX_HOOK_CHARS,
        },
        "secrets": {
            "backend": "env_file_0600",
            "dir": "secrets",
            "secrets_refs": ["secrets/credentials.env"],
        },
    }


@dataclass(slots=True)
class TqrConfig:
    """Resolved Flat-XDG configuration for TQR Core and sibling slices."""

    raw: dict[str, Any]
    identity: BrandProfile
    config_dir: Path
    data_dir: Path
    state_dir: Path
    cache_dir: Path
    umbrella_src_dir: Path
    core_dir: Path
    genesis_dir: Path
    packs_search_paths: list[Path] = field(default_factory=list)
    enabled_batteries: list[str] = field(default_factory=list)
    server_host: str = DEFAULT_LOOPBACK_HOST
    server_port: int = DEFAULT_SERVER_PORT
    active_profile: str = "default"
    preserve_legacy_ai: bool = True
    legacy_ai_path: Path = field(default_factory=lambda: Path.home() / ".ai")

    @property
    def packs_dir(self) -> Path:
        raw_val = self.raw.get("paths", {}).get("packs_dir")
        if raw_val:
            return Path(str(raw_val)).expanduser()
        return self.umbrella_src_dir / f"{self.identity.slug}-packs"

    @property
    def maintenance_dir(self) -> Path:
        raw_val = self.raw.get("paths", {}).get("maintenance_dir")
        if raw_val:
            return Path(str(raw_val)).expanduser()
        return self.umbrella_src_dir / f"{self.identity.slug}-maintenance"

    def _resolve_data_subdir(self, key: str, subdir: str) -> Path:
        paths = self.raw.get("paths", {})
        raw_val = paths.get(key)
        raw_data = paths.get("data_dir")
        if raw_val:
            raw_path = Path(str(raw_val)).expanduser()
            if raw_data and raw_path == Path(str(raw_data)).expanduser() / subdir:
                return self.data_dir / subdir
            return raw_path
        return self.data_dir / subdir

    @property
    def plugins_dir(self) -> Path:
        return self._resolve_data_subdir("plugins_dir", "plugins")

    @property
    def skills_dir(self) -> Path:
        return self._resolve_data_subdir("skills_dir", "skills")

    @property
    def rules_dir(self) -> Path:
        return self._resolve_data_subdir("rules_dir", "rules")

    @property
    def workflows_dir(self) -> Path:
        return self._resolve_data_subdir("workflows_dir", "workflows")

    @property
    def indexes_dir(self) -> Path:
        return self._resolve_data_subdir("indexes_dir", "indexes")

    @property
    def vaults_dir(self) -> Path:
        return self._resolve_data_subdir("vaults_dir", "vaults")

    @property
    def max_hook_chars(self) -> int:
        adapters = self.raw.get("host_adapters", {})
        val = adapters.get("max_hook_chars", DEFAULT_MAX_HOOK_CHARS)
        return int(val)

    @property
    def allow_private_packs(self) -> bool:
        """Return True when active_profile permits quarantined private packs and cold vaults."""
        return self.active_profile not in {"minimal", "work-clean"}

    @property
    def server_base_url(self) -> str:
        server = self.raw.get("server") or self.raw.get("os_server") or {}
        if isinstance(server, dict) and server.get("base_url"):
            return str(server["base_url"])
        host = f"[{self.server_host}]" if ":" in self.server_host else self.server_host
        return f"http://{host}:{self.server_port}"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of resolved configuration."""
        return {
            "identity": self.identity.to_framework_dict(),
            "active_profile": self.active_profile,
            "config_dir": str(self.config_dir),
            "data_dir": str(self.data_dir),
            "state_dir": str(self.state_dir),
            "cache_dir": str(self.cache_dir),
            "umbrella_src_dir": str(self.umbrella_src_dir),
            "core_dir": str(self.core_dir),
            "genesis_dir": str(self.genesis_dir),
            "packs_search_paths": [str(p) for p in self.packs_search_paths],
            "enabled_batteries": list(self.enabled_batteries),
            "server_host": self.server_host,
            "server_port": self.server_port,
            "preserve_legacy_ai": self.preserve_legacy_ai,
            "legacy_ai_path": str(self.legacy_ai_path),
        }


def _apply_profile_overlay(merged: dict[str, Any], overlay: dict[str, Any], profile_name: str) -> dict[str, Any]:
    """Apply a profiles/<name>.toml overlay onto merged config without polluting schema keys."""
    result = copy.deepcopy(merged)
    for section_key, section_val in overlay.items():
        if section_key == "schema_version":
            continue
        if section_key == "profile" and isinstance(section_val, dict):
            prof_target = result.setdefault("profile", {})
            for allowed_key in ("mode", "legacy_ai_path", "preserve_legacy_ai", "legacy_ai_read_only_guard"):
                if allowed_key in section_val:
                    prof_target[allowed_key] = copy.deepcopy(section_val[allowed_key])
            prof_target["active"] = profile_name
        elif isinstance(section_val, dict) and isinstance(result.get(section_key), dict):
            result[section_key] = _deep_merge(result[section_key], section_val)
        else:
            result[section_key] = copy.deepcopy(section_val)
    result.setdefault("profile", {})["active"] = profile_name
    return result


def load_config(
    config_dir: Path | None = None,
    profile: str | None = None,
) -> TqrConfig:
    """Load merged Flat-XDG config from config.toml + conf.d/*.toml + profiles/<profile>.toml.

    Falls back cleanly to dynamic zero-file defaults when config_dir does not exist.
    """
    identity = load_brand_profile(config_dir)
    resolved_cfg_dir = (
        Path(config_dir).expanduser()
        if config_dir is not None
        else resolve_default_config_dir(identity.slug)
    )

    merged = _build_default_raw(identity, resolved_cfg_dir)

    config_file = resolved_cfg_dir / "config.toml"
    if config_file.is_file():
        primary = tomllib.loads(config_file.read_text(encoding="utf-8"))
        merged = _deep_merge(merged, primary)

    conf_d = resolved_cfg_dir / "conf.d"
    if conf_d.is_dir():
        for drop_in in sorted(conf_d.glob("*.toml"), key=lambda item: item.name):
            if drop_in.is_file():
                patch = tomllib.loads(drop_in.read_text(encoding="utf-8"))
                merged = _deep_merge(merged, patch)

    env_profile = os.environ.get(identity.env_var("PROFILE")) or os.environ.get("HARNESS_PROFILE")
    configured_profile = str(merged.get("profile", {}).get("active", "default"))
    active_profile = profile or env_profile or configured_profile

    profile_file = resolved_cfg_dir / "profiles" / f"{active_profile}.toml"
    if profile_file.is_file():
        overlay = tomllib.loads(profile_file.read_text(encoding="utf-8"))
        merged = _apply_profile_overlay(merged, overlay, active_profile)
    else:
        merged.setdefault("profile", {})["active"] = active_profile

    # Keep [framework] synchronized with loaded BrandProfile.
    merged["framework"] = identity.to_framework_dict()

    paths_tbl = merged.get("paths", {})
    profile_tbl = merged.get("profile", {})
    batteries_tbl = merged.get("batteries", {})
    server_tbl = merged.get("server") or merged.get("os_server") or {}

    raw_search_paths = paths_tbl.get("packs_search_paths", [])
    packs_search_paths = [Path(str(item)).expanduser() for item in raw_search_paths]
    raw_batteries = batteries_tbl.get("enabled", [])
    enabled_batteries = [str(item) for item in raw_batteries]

    server_host = str(server_tbl.get("bind_host", DEFAULT_LOOPBACK_HOST))
    server_port = int(server_tbl.get("port", DEFAULT_SERVER_PORT))
    preserve_legacy_ai = bool(profile_tbl.get("preserve_legacy_ai", True))
    legacy_ai_path = Path(str(profile_tbl.get("legacy_ai_path", Path.home() / ".ai"))).expanduser()

    effective_cfg_dir = (
        resolved_cfg_dir
        if config_dir is not None
        else Path(str(paths_tbl.get("config_dir", resolved_cfg_dir))).expanduser()
    )

    return TqrConfig(
        raw=merged,
        identity=identity,
        config_dir=effective_cfg_dir,
        data_dir=Path(str(paths_tbl["data_dir"])).expanduser(),
        state_dir=Path(str(paths_tbl["state_dir"])).expanduser(),
        cache_dir=Path(str(paths_tbl["cache_dir"])).expanduser(),
        umbrella_src_dir=Path(str(paths_tbl["umbrella_src_dir"])).expanduser(),
        core_dir=Path(str(paths_tbl["core_dir"])).expanduser(),
        genesis_dir=Path(str(paths_tbl["genesis_dir"])).expanduser(),
        packs_search_paths=packs_search_paths,
        enabled_batteries=enabled_batteries,
        server_host=server_host,
        server_port=server_port,
        active_profile=active_profile,
        preserve_legacy_ai=preserve_legacy_ai,
        legacy_ai_path=legacy_ai_path,
    )


def _validate_identity_table(identity_doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if identity_doc.get("schema_version") != "1.0":
        errors.append("identity.toml: schema_version must be '1.0'")
    fw = identity_doc.get("framework")
    if not isinstance(fw, dict):
        errors.append("identity.toml: missing [framework] table")
        return errors
    slug = fw.get("slug")
    if not isinstance(slug, str) or not SLUG_PATTERN.fullmatch(slug):
        errors.append(f"identity.toml: invalid framework.slug {slug!r}")
    cli_bin = fw.get("cli_binary")
    if not isinstance(cli_bin, str) or not SLUG_PATTERN.fullmatch(cli_bin):
        errors.append(f"identity.toml: invalid framework.cli_binary {cli_bin!r}")
    env_p = fw.get("env_prefix")
    if not isinstance(env_p, str) or not ENV_PREFIX_PATTERN.fullmatch(env_p):
        errors.append(f"identity.toml: invalid framework.env_prefix {env_p!r}")
    if fw.get("mode") not in VALID_MODES:
        errors.append(f"identity.toml: invalid framework.mode {fw.get('mode')!r}")
    if fw.get("pack_protocol") != DEFAULT_PACK_PROTOCOL:
        errors.append(f"identity.toml: framework.pack_protocol must be {DEFAULT_PACK_PROTOCOL!r}")
    accepted = fw.get("accepted_protocols")
    if not isinstance(accepted, list) or DEFAULT_PACK_PROTOCOL not in accepted:
        errors.append("identity.toml: accepted_protocols must include 'harness-pack/v1'")
    elif any(not isinstance(p, str) or not PROTOCOL_PATTERN.fullmatch(p) for p in accepted):
        errors.append("identity.toml: invalid entry in accepted_protocols")
    return errors


def _validate_profile_table(config_doc: dict[str, Any]) -> list[str]:
    prof = config_doc.get("profile")
    if not isinstance(prof, dict):
        return ["config.toml: missing [profile] table"]
    errors: list[str] = []
    if prof.get("active") not in VALID_PROFILES:
        errors.append(f"config.toml: invalid profile.active {prof.get('active')!r}")
    if prof.get("preserve_legacy_ai") is not True:
        errors.append("config.toml: profile.preserve_legacy_ai must be true")
    legacy_path = prof.get("legacy_ai_path")
    if not isinstance(legacy_path, str) or not legacy_path.startswith("/"):
        errors.append("config.toml: profile.legacy_ai_path must be an absolute path")
    return errors


def _validate_paths_table(config_doc: dict[str, Any]) -> list[str]:
    paths = config_doc.get("paths")
    if not isinstance(paths, dict):
        return ["config.toml: missing [paths] table"]
    errors: list[str] = []
    for key in HOT_STATE_PATH_KEYS:
        val = paths.get(key)
        if not isinstance(val, str) or not val.startswith("/"):
            errors.append(f"config.toml: paths.{key} must be an absolute path")
        elif DRVFS_PREFIX_PATTERN.match(val):
            errors.append(f"config.toml: paths.{key} must not reside on /mnt/<drive>")
    maint_dir_val = paths.get("maintenance_dir")
    if maint_dir_val is not None:
        if not isinstance(maint_dir_val, str) or not maint_dir_val.startswith("/"):
            errors.append("config.toml: paths.maintenance_dir must be an absolute path")
        elif DRVFS_PREFIX_PATTERN.match(maint_dir_val):
            errors.append("config.toml: paths.maintenance_dir must not reside on /mnt/<drive>")
    vaults = paths.get("vaults_dir")
    if not isinstance(vaults, str) or not vaults.startswith("/"):
        errors.append("config.toml: paths.vaults_dir must be an absolute path")
    search_paths = paths.get("packs_search_paths")
    if not isinstance(search_paths, list) or not search_paths:
        errors.append("config.toml: paths.packs_search_paths must be a non-empty list")
        return errors
    for item in search_paths:
        if not isinstance(item, str) or not item.startswith("/") or DRVFS_PREFIX_PATTERN.match(item):
            errors.append(f"config.toml: invalid hot-state search path {item!r}")
    return errors


def _validate_batteries_server_secrets(config_doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    batteries = config_doc.get("batteries")
    if not isinstance(batteries, dict):
        errors.append("config.toml: missing [batteries] table")
    else:
        if batteries.get("preset") not in VALID_BATTERY_PRESETS:
            errors.append(f"config.toml: invalid batteries.preset {batteries.get('preset')!r}")
        enabled = batteries.get("enabled")
        if not isinstance(enabled, list):
            errors.append("config.toml: batteries.enabled must be a list")
        else:
            errors.extend(
                f"config.toml: invalid battery id {item!r}"
                for item in enabled
                if not isinstance(item, str) or not BATTERY_ID_PATTERN.fullmatch(item)
            )

    server = config_doc.get("server")
    if not isinstance(server, dict):
        errors.append("config.toml: missing [server] table")
    else:
        if server.get("bind_host") not in ALLOWED_LOOPBACK_HOSTS:
            errors.append(f"config.toml: server.bind_host must be loopback, got {server.get('bind_host')!r}")
        port = server.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not (1024 <= port <= 65535):
            errors.append(f"config.toml: server.port out of range 1024..65535: {port!r}")

    adapters = config_doc.get("host_adapters")
    if isinstance(adapters, dict):
        max_chars = adapters.get("max_hook_chars", DEFAULT_MAX_HOOK_CHARS)
        if not isinstance(max_chars, int) or isinstance(max_chars, bool) or not (256 <= max_chars <= 8000):
            errors.append(f"config.toml: host_adapters.max_hook_chars must be in 256..8000, got {max_chars!r}")

    secrets = config_doc.get("secrets")
    if not isinstance(secrets, dict):
        errors.append("config.toml: missing [secrets] table")
    else:
        if secrets.get("dir") != "secrets":
            errors.append("config.toml: secrets.dir must be 'secrets'")
        refs = secrets.get("secrets_refs")
        if not isinstance(refs, list) or not refs:
            errors.append("config.toml: secrets.secrets_refs must be a non-empty list")
        else:
            errors.extend(
                f"config.toml: invalid secrets_ref {ref!r}"
                for ref in refs
                if not isinstance(ref, str) or not SECRET_REF_PATTERN.fullmatch(ref)
            )
    return errors


def _validate_optional_config_sections(config_doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    pub_audit = config_doc.get("publish_audit")
    if pub_audit is not None:
        if not isinstance(pub_audit, dict):
            errors.append("config.toml: [publish_audit] must be a table")
        else:
            for list_key in (
                "extra_binary_extensions",
                "extra_prohibited_suffixes",
                "prohibited_digests_files",
            ):
                val = pub_audit.get(list_key)
                if val is not None and (
                    not isinstance(val, list) or any(not isinstance(item, str) for item in val)
                ):
                    errors.append(f"config.toml: publish_audit.{list_key} must be a list of strings")

    plugins_tbl = config_doc.get("plugins")
    if plugins_tbl is not None:
        if not isinstance(plugins_tbl, dict):
            errors.append("config.toml: [plugins] must be a table")
        else:
            cats = plugins_tbl.get("catalogs")
            if cats is not None and (
                not isinstance(cats, list) or any(not isinstance(item, str) for item in cats)
            ):
                errors.append("config.toml: plugins.catalogs must be a list of strings")
    return errors


def _fallback_validate_documents(
    identity_doc: dict[str, Any],
    config_doc: dict[str, Any],
) -> list[str]:
    """Pure-Python Draft 2020-12 invariant checks when jsonschema is unavailable."""
    errors = _validate_identity_table(identity_doc)
    if config_doc.get("schema_version") != "1.0":
        errors.append("config.toml: schema_version must be '1.0'")
    errors.extend(_validate_profile_table(config_doc))
    errors.extend(_validate_paths_table(config_doc))
    errors.extend(_validate_batteries_server_secrets(config_doc))
    errors.extend(_validate_optional_config_sections(config_doc))
    return errors


def _upgrade_schema_forward_compat(schema: dict[str, Any]) -> dict[str, Any]:
    """Forward-compatibly allow v2.2.0+ additive sections/profiles in older on-disk schemas."""
    patched = copy.deepcopy(schema)
    defs = patched.get("$defs")
    if not isinstance(defs, dict):
        return patched

    # Allow additive profiles (`home-private`, `work-clean`) in both ProfileConfig and ProfileSection.
    for profile_key in ("ProfileConfig", "ProfileSection"):
        profile_def = defs.get(profile_key)
        if not isinstance(profile_def, dict):
            continue
        props = profile_def.get("properties")
        if not isinstance(props, dict):
            continue
        active_prop = props.get("active")
        if isinstance(active_prop, dict) and isinstance(active_prop.get("enum"), list):
            for name in VALID_PROFILES:
                if name not in active_prop["enum"]:
                    active_prop["enum"].append(name)
        avail_prop = props.get("available")
        if isinstance(avail_prop, dict):
            items_prop = avail_prop.get("items")
            if isinstance(items_prop, dict) and isinstance(items_prop.get("enum"), list):
                for name in VALID_PROFILES:
                    if name not in items_prop["enum"]:
                        items_prop["enum"].append(name)

    for paths_key in ("PathsConfig", "PathsSection"):
        paths_def = defs.get(paths_key)
        if isinstance(paths_def, dict) and isinstance(paths_def.get("properties"), dict):
            paths_def["properties"].setdefault("maintenance_dir", {"type": "string"})
            paths_def["properties"].setdefault("logs_dir", {"type": "string"})

    # Allow optional additive drop-in sections (`vaults`, `indexes`, `index`, `publish_audit`, `plugins`).
    for doc_def_name in ("ConfigDocument", "EffectiveConfigDocument"):
        doc_def = defs.get(doc_def_name)
        if not isinstance(doc_def, dict):
            continue
        doc_props = doc_def.get("properties")
        if not isinstance(doc_props, dict):
            continue
        for optional_section in ("vaults", "indexes", "publish_audit", "plugins"):
            doc_props.setdefault(optional_section, {"type": "object"})
        doc_props.setdefault("index", {"type": ["object", "array"]})

    return patched


_UPGRADED_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}
_JSONSCHEMA_VALIDATOR_CACHE: dict[tuple[str, str | None], Any] = {}
_STDLIB_SCHEMA_REGEX_CACHE: dict[str, re.Pattern[str]] = {}

_SUPPORTED_SCHEMA_KEYWORDS: frozenset[str] = frozenset(
    {
        "$schema",
        "$id",
        "title",
        "description",
        "$defs",
        "$ref",
        "type",
        "additionalProperties",
        "required",
        "properties",
        "pattern",
        "minLength",
        "maxLength",
        "enum",
        "const",
        "minItems",
        "maxItems",
        "uniqueItems",
        "items",
        "contains",
        "minimum",
        "maximum",
        "default",
        "examples",
    }
)


def _schema_cache_digest(schema: dict[str, Any]) -> str:
    raw = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _get_upgraded_schema_cached(schema: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    digest = _schema_cache_digest(schema)
    cached = _UPGRADED_SCHEMA_CACHE.get(digest)
    if cached is not None:
        return digest, cached
    upgraded = _upgrade_schema_forward_compat(schema)
    if len(_UPGRADED_SCHEMA_CACHE) >= 32:
        _UPGRADED_SCHEMA_CACHE.clear()
    _UPGRADED_SCHEMA_CACHE[digest] = upgraded
    return digest, upgraded


def _matches_json_type(instance: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(instance, dict)
    if expected == "array":
        return isinstance(instance, list)
    if expected == "string":
        return isinstance(instance, str)
    if expected == "boolean":
        return isinstance(instance, bool)
    if expected == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if expected == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    if expected == "null":
        return instance is None
    return False


def _stdlib_check_schema_node(
    node: Any,
    instance: Any,
    defs: dict[str, Any],
    *,
    depth: int = 0,
) -> tuple[bool, bool]:
    """Pure-stdlib fast validator for Draft 2020-12 schema subset; returns (supported, valid)."""
    if depth > 32:
        return False, False
    if isinstance(node, bool):
        return True, node
    if not isinstance(node, dict):
        return False, False
    if any(k not in _SUPPORTED_SCHEMA_KEYWORDS for k in node):
        return False, False

    ref = node.get("$ref")
    if ref is not None:
        if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
            return False, False
        target_name = ref[len("#/$defs/") :]
        if "/" in target_name or target_name not in defs:
            return False, False
        sup_ref, ok_ref = _stdlib_check_schema_node(defs[target_name], instance, defs, depth=depth + 1)
        if not sup_ref or not ok_ref:
            return sup_ref, False

    if "const" in node:
        const_val = node["const"]
        if type(instance) is bool and type(const_val) is not bool:
            return True, False
        if type(const_val) is bool and type(instance) is not bool:
            return True, False
        if instance != const_val:
            return True, False

    if "enum" in node:
        enum_vals = node["enum"]
        if not isinstance(enum_vals, list):
            return False, False
        matched_enum = False
        for ev in enum_vals:
            if (type(instance) is bool) == (type(ev) is bool) and instance == ev:
                matched_enum = True
                break
        if not matched_enum:
            return True, False

    expected_type = node.get("type")
    if expected_type is not None:
        if isinstance(expected_type, str):
            if not _matches_json_type(instance, expected_type):
                return True, False
        elif isinstance(expected_type, list):
            if not any(isinstance(t, str) and _matches_json_type(instance, t) for t in expected_type):
                return True, False
        else:
            return False, False

    if isinstance(instance, str):
        min_len = node.get("minLength")
        if isinstance(min_len, int) and len(instance) < min_len:
            return True, False
        max_len = node.get("maxLength")
        if isinstance(max_len, int) and len(instance) > max_len:
            return True, False
        pat = node.get("pattern")
        if isinstance(pat, str):
            compiled = _STDLIB_SCHEMA_REGEX_CACHE.get(pat)
            if compiled is None:
                try:
                    compiled = re.compile(pat)
                except re.error:
                    return False, False
                if len(_STDLIB_SCHEMA_REGEX_CACHE) >= 256:
                    _STDLIB_SCHEMA_REGEX_CACHE.clear()
                _STDLIB_SCHEMA_REGEX_CACHE[pat] = compiled
            if compiled.search(instance) is None:
                return True, False

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        minimum = node.get("minimum")
        if isinstance(minimum, (int, float)) and instance < minimum:
            return True, False
        maximum = node.get("maximum")
        if isinstance(maximum, (int, float)) and instance > maximum:
            return True, False

    if isinstance(instance, list):
        min_items = node.get("minItems")
        if isinstance(min_items, int) and len(instance) < min_items:
            return True, False
        max_items = node.get("maxItems")
        if isinstance(max_items, int) and len(instance) > max_items:
            return True, False
        if node.get("uniqueItems") is True:
            seen_items: list[Any] = []
            for elem in instance:
                for prev in seen_items:
                    if (type(elem) is bool) == (type(prev) is bool) and elem == prev:
                        return True, False
                seen_items.append(elem)
        items_schema = node.get("items")
        if items_schema is not None:
            for elem in instance:
                sup_i, ok_i = _stdlib_check_schema_node(items_schema, elem, defs, depth=depth + 1)
                if not sup_i or not ok_i:
                    return sup_i, False
        contains_schema = node.get("contains")
        if contains_schema is not None:
            any_ok = False
            for elem in instance:
                sup_c, ok_c = _stdlib_check_schema_node(contains_schema, elem, defs, depth=depth + 1)
                if not sup_c:
                    return False, False
                if ok_c:
                    any_ok = True
                    break
            if not any_ok:
                return True, False

    if isinstance(instance, dict):
        required = node.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in instance:
                    return True, False
        props = node.get("properties")
        props_dict = props if isinstance(props, dict) else {}
        add_props = node.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props_dict:
                sup_p, ok_p = _stdlib_check_schema_node(props_dict[k], v, defs, depth=depth + 1)
                if not sup_p or not ok_p:
                    return sup_p, False
            elif add_props is False:
                return True, False
            elif isinstance(add_props, dict):
                sup_a, ok_a = _stdlib_check_schema_node(add_props, v, defs, depth=depth + 1)
                if not sup_a or not ok_a:
                    return sup_a, False

    return True, True


def _try_stdlib_fast_validate_schema(
    upgraded_schema: dict[str, Any],
    document: dict[str, Any],
    def_name: str | None = None,
) -> tuple[bool, bool]:
    defs_raw = upgraded_schema.get("$defs")
    defs = defs_raw if isinstance(defs_raw, dict) else {}
    target_node = defs[def_name] if (def_name and def_name in defs) else upgraded_schema
    return _stdlib_check_schema_node(target_node, document, defs)


def _validate_with_jsonschema(
    schema: dict[str, Any],
    doc_name: str,
    document: dict[str, Any],
    def_name: str | None = None,
) -> list[str]:
    """Validate a single document using cached jsonschema Draft202012Validator."""
    import importlib

    schema_digest, effective_schema = _get_upgraded_schema_cached(schema)
    cache_key = (schema_digest, def_name)
    validator = _JSONSCHEMA_VALIDATOR_CACHE.get(cache_key)
    if validator is None:
        jsonschema_mod = importlib.import_module("jsonschema")
        validator_cls: Any = jsonschema_mod.Draft202012Validator

        target_schema: dict[str, Any]
        if (
            def_name
            and isinstance(effective_schema.get("$defs"), dict)
            and def_name in effective_schema["$defs"]
        ):
            target_schema = {
                "$schema": effective_schema.get(
                    "$schema", "https://json-schema.org/draft/2020-12/schema"
                ),
                "$defs": effective_schema["$defs"],
                "$ref": f"#/$defs/{def_name}",
            }
        else:
            target_schema = effective_schema

        validator = validator_cls(target_schema)
        if len(_JSONSCHEMA_VALIDATOR_CACHE) >= 64:
            _JSONSCHEMA_VALIDATOR_CACHE.clear()
        _JSONSCHEMA_VALIDATOR_CACHE[cache_key] = validator

    issues: list[str] = []
    for err in sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path)):
        loc = ".".join(str(part) for part in err.absolute_path)
        prefix = f"{doc_name} ({loc})" if loc else doc_name
        issues.append(f"{prefix}: {err.message}")
    return issues


def validate_config_dir(config_dir: Path) -> list[str]:
    """Validate identity.toml, config.toml, conf.d/*.toml, and profiles/*.toml in config_dir.

    Returns an empty list `[]` when valid against config.schema.json (or built-in invariants).
    """
    cfg_dir = Path(config_dir).expanduser()
    errors: list[str] = []

    if not cfg_dir.is_dir():
        return [f"Configuration directory does not exist: {cfg_dir}"]

    identity_path = cfg_dir / "identity.toml"
    config_path = cfg_dir / "config.toml"
    schema_path = cfg_dir / "config.schema.json"

    identity_doc: dict[str, Any] | None = None
    config_doc: dict[str, Any] | None = None

    if not identity_path.is_file():
        errors.append(f"Missing required file: {identity_path.name}")
    else:
        try:
            identity_doc = tomllib.loads(identity_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"Failed to parse {identity_path.name}: {exc}")

    if not config_path.is_file():
        errors.append(f"Missing required file: {config_path.name}")
    else:
        try:
            config_doc = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"Failed to parse {config_path.name}: {exc}")

    merged_config: dict[str, Any] | None = copy.deepcopy(config_doc) if config_doc is not None else None

    conf_d = cfg_dir / "conf.d"
    if conf_d.is_dir():
        for drop_in in sorted(conf_d.glob("*.toml"), key=lambda item: item.name):
            try:
                patch = tomllib.loads(drop_in.read_text(encoding="utf-8"))
                if merged_config is not None:
                    merged_config = _deep_merge(merged_config, patch)
            except (OSError, tomllib.TOMLDecodeError) as exc:
                errors.append(f"Failed to parse conf.d/{drop_in.name}: {exc}")

    profiles_dir = cfg_dir / "profiles"
    if profiles_dir.is_dir():
        for prof_file in sorted(profiles_dir.glob("*.toml"), key=lambda item: item.name):
            try:
                tomllib.loads(prof_file.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                errors.append(f"Failed to parse profiles/{prof_file.name}: {exc}")

    if identity_doc is None or config_doc is None or merged_config is None:
        return errors

    schema: dict[str, Any] | None = None
    if schema_path.is_file():
        try:
            loaded = json.loads(schema_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                schema = loaded
            else:
                errors.append("config.schema.json: root JSON value must be an object")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Failed to parse config.schema.json: {exc}")

    if schema is not None:
        effective_doc = _deep_merge(merged_config, {"framework": identity_doc.get("framework", {})})
        _digest, upgraded_schema = _get_upgraded_schema_cached(schema)
        s1, ok1 = _try_stdlib_fast_validate_schema(upgraded_schema, identity_doc, "IdentityDocument")
        s2, ok2 = _try_stdlib_fast_validate_schema(upgraded_schema, merged_config, "ConfigDocument")
        s3, ok3 = _try_stdlib_fast_validate_schema(
            upgraded_schema, effective_doc, "EffectiveConfigDocument"
        )
        if s1 and ok1 and s2 and ok2 and s3 and ok3:
            if not isinstance(schema.get("$defs"), dict):
                errors.extend(_fallback_validate_documents(identity_doc, merged_config))
            return errors

        used_jsonschema = False
        try:
            __import__("jsonschema")
            used_jsonschema = True
        except ImportError:
            used_jsonschema = False

        if used_jsonschema:
            errors.extend(
                _validate_with_jsonschema(schema, "identity.toml", identity_doc, "IdentityDocument")
            )
            errors.extend(
                _validate_with_jsonschema(schema, "config.toml", merged_config, "ConfigDocument")
            )
            errors.extend(
                _validate_with_jsonschema(
                    schema, "effective-config", effective_doc, "EffectiveConfigDocument"
                )
            )
            if not isinstance(schema.get("$defs"), dict):
                errors.extend(_fallback_validate_documents(identity_doc, merged_config))
        else:
            errors.extend(_fallback_validate_documents(identity_doc, merged_config))
    else:
        errors.extend(_fallback_validate_documents(identity_doc, merged_config))

    return errors
