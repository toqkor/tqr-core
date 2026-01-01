"""Declarative pack.toml manifest model and validation for harness-pack/v1 and v1.1."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tqr.config import utc_now_z
from tqr.identity import (
    DEFAULT_PACK_PROTOCOL,
    PACK_PROTOCOL_V1_1,
    PROTOCOL_PATTERN,
    default_accepted_protocols,
)

VALID_TIERS: frozenset[str] = frozenset({"battery", "public", "private"})
VALID_PACK_STATES: frozenset[str] = frozenset({"active", "suspended", "ignored"})
PACK_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_SEMVER_CLAUSE_RE = re.compile(r"^(>=|<=|==|!=|~=|>|<)\s*(.+)$")
_SEMVER_OPS: dict[str, Callable[[tuple[int, int, int], tuple[int, int, int]], bool]] = {
    ">=": lambda cur, tgt: cur >= tgt,
    "<=": lambda cur, tgt: cur <= tgt,
    ">": lambda cur, tgt: cur > tgt,
    "<": lambda cur, tgt: cur < tgt,
    "==": lambda cur, tgt: cur == tgt,
    "!=": lambda cur, tgt: cur != tgt,
    "~=": lambda cur, tgt: cur >= tgt and cur < (tgt[0], tgt[1] + 1, 0),
}
DEFAULT_ACCEPTED_PROTOCOLS: tuple[str, ...] = default_accepted_protocols("tqr")
SUPPORTED_WIRE_PROTOCOLS: tuple[str, ...] = (DEFAULT_PACK_PROTOCOL, PACK_PROTOCOL_V1_1)
MAX_HOOK_CHARS_CEILING = 8000


@dataclass(frozen=True, slots=True)
class PackInfo:
    """Validated metadata descriptor for a discovered pack or starter battery."""

    name: str
    version: str
    protocol: str
    tier: str
    path: Path | None
    private_quarantined: bool = False
    allow_public_release: bool = True
    entry_module: str | None = None
    plugin_class: str | None = None
    core_api_range: str = ">=2.0.0,<3.0.0"
    max_hook_chars: int = MAX_HOOK_CHARS_CEILING
    description: str = ""
    source: str = "directory"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not PACK_NAME_PATTERN.fullmatch(self.name):
            raise ValueError(
                f"Invalid pack name {self.name!r}: must match {PACK_NAME_PATTERN.pattern}"
            )
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("Pack version must be a non-empty string")
        if not isinstance(self.protocol, str) or not PROTOCOL_PATTERN.fullmatch(self.protocol):
            raise ValueError(
                f"Invalid pack protocol {self.protocol!r}: must match {PROTOCOL_PATTERN.pattern}"
            )
        if self.tier not in VALID_TIERS:
            raise ValueError(
                f"Invalid pack tier {self.tier!r}: expected one of {sorted(VALID_TIERS)}"
            )
        if self.tier == "private" and self.allow_public_release:
            raise ValueError(
                f"Private pack {self.name!r} cannot set allow_public_release=True"
            )
        if self.max_hook_chars <= 0 or self.max_hook_chars > MAX_HOOK_CHARS_CEILING:
            raise ValueError(
                f"max_hook_chars must be in 1..{MAX_HOOK_CHARS_CEILING}, got {self.max_hook_chars}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize PackInfo into a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "version": self.version,
            "protocol": self.protocol,
            "tier": self.tier,
            "path": str(self.path) if self.path is not None else None,
            "private_quarantined": self.private_quarantined,
            "allow_public_release": self.allow_public_release,
            "entry_module": self.entry_module,
            "plugin_class": self.plugin_class,
            "core_api_range": self.core_api_range,
            "max_hook_chars": self.max_hook_chars,
            "description": self.description,
            "source": self.source,
        }


def load_pack_manifest(
    manifest_path: Path,
    *,
    accepted_protocols: Sequence[str] = DEFAULT_ACCEPTED_PROTOCOLS,
    source: str = "directory",
) -> PackInfo:
    """Parse and validate a pack.toml file against accepted wire protocols."""
    path = Path(manifest_path).expanduser()
    if path.is_dir():
        path = path / "pack.toml"
    if not path.is_file():
        raise FileNotFoundError(f"Pack manifest not found: {path}")

    parsed = tomllib.loads(path.read_text(encoding="utf-8"))
    data = parsed.get("pack") if isinstance(parsed.get("pack"), dict) else parsed
    if not isinstance(data, dict):
        raise ValueError(f"Manifest {path} must define a TOML table")

    protocol = str(data.get("pack_protocol") or data.get("protocol") or "").strip()
    if protocol not in set(accepted_protocols):
        raise ValueError(
            f"Unsupported pack protocol {protocol!r} in {path}; accepted: {list(accepted_protocols)}"
        )

    name = str(data.get("name", "")).strip()
    version = str(data.get("version", "")).strip()
    tier = str(data.get("tier", "public")).strip()
    if tier not in VALID_TIERS:
        raise ValueError(f"Invalid tier {tier!r} in {path}")

    if tier == "private":
        explicit_public = data.get("allow_public_release", False)
        if explicit_public is True:
            raise ValueError(
                f"Private pack {name!r} in {path} cannot set allow_public_release = true"
            )
        private_quarantined = True
        allow_public_release = False
    else:
        private_quarantined = bool(data.get("private_quarantined", False))
        if private_quarantined and data.get("allow_public_release") is True:
            raise ValueError(
                f"Quarantined pack {name!r} in {path} cannot set allow_public_release = true"
            )
        allow_public_release = bool(data.get("allow_public_release", not private_quarantined))

    max_hook_chars = int(data.get("max_hook_chars", MAX_HOOK_CHARS_CEILING))
    entry_module_raw = data.get("entry_module")
    entry_module = str(entry_module_raw).strip() if entry_module_raw else None
    plugin_class_raw = data.get("plugin_class")
    plugin_class = str(plugin_class_raw).strip() if plugin_class_raw else None

    return PackInfo(
        name=name,
        version=version,
        protocol=protocol,
        tier=tier,
        path=path.parent.resolve(),
        private_quarantined=private_quarantined,
        allow_public_release=allow_public_release,
        entry_module=entry_module,
        plugin_class=plugin_class,
        core_api_range=str(data.get("core_api_range", ">=2.0.0,<3.0.0")),
        max_hook_chars=max_hook_chars,
        description=str(data.get("description", "")),
        source=source,
    )


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    """Parse major.minor.patch SemVer tuple from raw version string."""
    match = _SEMVER_RE.match(str(raw or "").strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2) or 0), int(match.group(3) or 0))


def satisfies_semver_range(version: str, spec: str) -> bool:
    """Evaluate comma-separated SemVer clauses (>=, <=, >, <, ==, !=, ~=) using pure stdlib."""
    current = parse_semver(version)
    if current is None:
        return False
    cleaned = str(spec or "").strip()
    if not cleaned or cleaned == "*":
        return True
    for raw_clause in cleaned.split(","):
        clause = raw_clause.strip()
        if not clause:
            continue
        match = _SEMVER_CLAUSE_RE.match(clause)
        if not match:
            target = parse_semver(clause)
            if target is None or current != target:
                return False
            continue
        op, raw_target = match.group(1), match.group(2).strip()
        target = parse_semver(raw_target)
        op_fn = _SEMVER_OPS.get(op)
        if target is None or op_fn is None or not op_fn(current, target):
            return False
    return True


def read_packs_lock_entries(
    config: Any,
) -> tuple[bool, dict[str, dict[str, Any]], list[str]]:
    """Read `config.config_dir / packs.lock` supporting both `[[packs]]` and legacy `[[pack]]`."""
    lock_path = Path(config.config_dir) / "packs.lock"
    if not lock_path.is_file():
        return False, {}, []
    try:
        parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return True, {}, [f"packs.lock parse error ({lock_path}): {exc}"]

    entries: dict[str, dict[str, Any]] = {}
    if isinstance(parsed, dict):
        for key in ("packs", "pack"):
            raw_list = parsed.get(key)
            if isinstance(raw_list, list):
                for item in raw_list:
                    if isinstance(item, dict):
                        name = str(item.get("name", "")).strip()
                        if name and name not in entries:
                            entries[name] = dict(item)
    return True, entries, []


def read_packs_lock(config: Any) -> dict[str, Any]:
    """Read and normalize `packs.lock`, consolidating `[[packs]]` and `[[pack]]` into `packs`."""
    lock_file = Path(config.config_dir) / "packs.lock"
    doc: dict[str, Any] = {}
    if lock_file.is_file():
        try:
            loaded = tomllib.loads(lock_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = dict(loaded)
        except (OSError, tomllib.TOMLDecodeError):
            doc = {}

    combined: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for key in ("packs", "pack"):
        raw_entries = doc.get(key)
        if isinstance(raw_entries, list):
            for item in raw_entries:
                if isinstance(item, dict):
                    name = str(item.get("name", "")).strip()
                    if name and name in seen_names:
                        continue
                    if name:
                        seen_names.add(name)
                    combined.append(dict(item))
    doc.pop("pack", None)
    doc["packs"] = combined
    doc.setdefault("lock_version", 1)
    doc.setdefault("schema_version", "1.0")
    doc.setdefault("slug", config.identity.slug)
    doc.setdefault("pack_protocol", config.identity.pack_protocol)
    doc.setdefault("accepted_protocols", list(config.identity.accepted_protocols))
    doc.setdefault("generated_at", utc_now_z())
    return doc


def validate_pack_manifest(
    manifest_path: Path,
    *,
    accepted_protocols: Sequence[str] = DEFAULT_ACCEPTED_PROTOCOLS,
) -> list[str]:
    """Validate pack.toml and return an empty list if valid or diagnostic errors."""
    try:
        load_pack_manifest(manifest_path, accepted_protocols=accepted_protocols)
    except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
        return [str(exc)]
    return []
