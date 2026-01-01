"""Read-only FTS5 SQLite index and pack data vault mounting service.

Guarantees zero writes to external or legacy SQLite files by opening every
index connection strictly via SQLite URI `mode=ro&immutable=1`.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from tqr.config import TqrConfig, load_config
from tqr.lifecycle.publish_audit import PROHIBITED_TOKEN_DIGESTS
from tqr.sdk.registry import PackRegistry

_SQLITE_SUFFIXES: frozenset[str] = frozenset({".db", ".sqlite", ".sqlite3"})
_SHADOW_TABLE_SUFFIXES: tuple[str, ...] = (
    "_content",
    "_data",
    "_docsize",
    "_idx",
    "_config",
)
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SUBTOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_QUERY_TOKEN_RE = re.compile(r"\w+")
_MAX_CELL_PREVIEW_CHARS: int = 400
_PRIVATE_DOMAIN_DIGESTS: frozenset[str] = frozenset(
    digest
    for digest, label in PROHIBITED_TOKEN_DIGESTS.items()
    if label.startswith(("domain_", "private_", "legacy_"))
)


def _identifier_matches_private_digest(raw_ident: str) -> bool:
    for tok in _SUBTOKEN_RE.findall(raw_ident.lower()):
        if hashlib.sha256(tok.encode("utf-8")).hexdigest() in _PRIVATE_DOMAIN_DIGESTS:
            return True
    return False


@dataclass(frozen=True, slots=True)
class MountedVault:
    """Materialized pack vault directory and optional backing index descriptor."""

    vault_id: str
    pack: str
    tier: str
    relative_path: str
    mount_dir: Path
    read_only: bool = True
    source_index: str = ""
    source_relpath: str = ""
    env_var: str = ""
    exists: bool = False
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize vault metadata to a JSON-compatible dictionary."""
        return {
            "vault_id": self.vault_id,
            "pack": self.pack,
            "tier": self.tier,
            "relative_path": self.relative_path,
            "mount_dir": str(self.mount_dir),
            "read_only": self.read_only,
            "source_index": self.source_index,
            "source_relpath": self.source_relpath,
            "env_var": self.env_var,
            "exists": self.exists,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class MountedIndex:
    """Mounted read-only SQLite index link and introspected table metadata."""

    index_id: str
    mount_path: Path
    source_path: Path
    fts_tables: tuple[str, ...] = ()
    tables: tuple[str, ...] = ()
    read_only: bool = True
    source_origin: str = "legacy_scan"
    vault_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize index metadata to a JSON-compatible dictionary."""
        return {
            "index_id": self.index_id,
            "mount_path": str(self.mount_path),
            "source_path": str(self.source_path),
            "fts_tables": list(self.fts_tables),
            "tables": list(self.tables),
            "has_fts5": len(self.fts_tables) > 0,
            "read_only": self.read_only,
            "source_origin": self.source_origin,
            "vault_id": self.vault_id,
        }


def build_readonly_sqlite_uri(db_path: Path) -> str:
    """Build an immutable read-only SQLite URI guaranteeing zero WAL/SHM writes."""
    resolved = db_path.resolve()
    encoded = quote(str(resolved), safe="/:")
    return f"file:{encoded}?mode=ro&immutable=1"


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _safe_segment(raw: str, *, fallback: str = "vault") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", raw.strip()).strip("._-")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned


def _normalize_index_id(raw: str) -> str:
    cleaned = raw.strip()
    for suffix in (".sqlite3", ".sqlite", ".db"):
        if cleaned.lower().endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
            break
    return cleaned.strip().lower()


def _is_sqlite_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if path.suffix.lower() not in _SQLITE_SUFFIXES:
        return False
    return not path.name.lower().endswith(("-wal", "-shm"))


def _extract_query_tokens(query: str) -> list[str]:
    return [str(match.group(0)) for match in _QUERY_TOKEN_RE.finditer(query)]


def sanitize_fts5_query(query: str, *, operator: str = "AND", prefix: bool = False) -> str:
    """Convert raw user query text into a safe FTS5 MATCH expression."""
    tokens = _extract_query_tokens(query)
    if not tokens:
        return ""
    quoted: list[str] = []
    for tok in tokens[:16]:
        piece = '"' + tok.replace('"', '""') + '"'
        if prefix and len(tok) >= 3:
            piece += "*"
        quoted.append(piece)
    if len(quoted) == 1:
        return quoted[0]
    joiner = " OR " if operator.upper() == "OR" else " "
    return joiner.join(quoted)


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    uri = build_readonly_sqlite_uri(db_path)
    return sqlite3.connect(uri, uri=True, timeout=5.0)


def _introspect_tables(db_path: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Introspect FTS5 virtual tables and regular user tables strictly read-only."""
    if not db_path.is_file():
        return (), ()
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_ro(db_path)
        rows = conn.execute(
            "SELECT name, coalesce(sql, '') FROM sqlite_master "
            "WHERE type = 'table' ORDER BY name"
        ).fetchall()
    except sqlite3.Error:
        return (), ()
    finally:
        if conn is not None:
            conn.close()

    fts_tables: list[str] = []
    user_tables: list[str] = []
    for raw_name, raw_sql in rows:
        name = str(raw_name)
        sql_lower = str(raw_sql).lower()
        if name.startswith("sqlite_"):
            continue
        if "using fts5" in sql_lower:
            fts_tables.append(name)
            user_tables.append(name)
        elif not any(name.endswith(sfx) for sfx in _SHADOW_TABLE_SUFFIXES):
            user_tables.append(name)
    return tuple(fts_tables), tuple(user_tables)


def discover_fts5_tables(db_path: Path) -> list[str]:
    """Return all FTS5 virtual table names discovered read-only inside db_path."""
    fts_tables, _ = _introspect_tables(db_path)
    return list(fts_tables)


def _truncate_cell(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, str) and len(value) > _MAX_CELL_PREVIEW_CHARS:
        return value[: _MAX_CELL_PREVIEW_CHARS - 3] + "..."
    return value


def _safe_resolve_under(base: Path, relpath: str) -> Path | None:
    cleaned = relpath.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/"):
        return None
    parts = [part for part in cleaned.split("/") if part]
    if ".." in parts:
        return None
    try:
        base_resolved = base.resolve()
        candidate = (base_resolved / cleaned).resolve()
        if candidate == base_resolved or base_resolved in candidate.parents:
            return candidate
    except OSError:
        return None
    return None


def _collect_pack_vault_descriptors(registry: PackRegistry) -> list[dict[str, Any]]:
    descriptors: list[dict[str, Any]] = []
    raw_batches = registry.pm.hook.register_data_vaults()
    for batch in raw_batches:
        if not batch:
            continue
        entries = batch if isinstance(batch, (list, tuple)) else [batch]
        for item in entries:
            if isinstance(item, Mapping):
                descriptors.append(dict(item))
            elif hasattr(item, "to_dict") and callable(item.to_dict):
                maybe = item.to_dict()
                if isinstance(maybe, Mapping):
                    descriptors.append(dict(maybe))
    return descriptors


class VaultMountService:
    """Materialize pack data vaults and mount/query read-only FTS5 SQLite indexes."""

    def __init__(
        self,
        config: TqrConfig | None = None,
        registry: PackRegistry | None = None,
        *,
        legacy_root: Path | None = None,
        vaults_dir: Path | None = None,
        indexes_dir: Path | None = None,
    ) -> None:
        self._explicit_config: bool = config is not None
        self._explicit_indexes_dir: bool = indexes_dir is not None
        self.config: TqrConfig = config if config is not None else load_config()
        self.registry: PackRegistry = (
            registry if registry is not None else PackRegistry.discover(self.config)
        )
        self.vaults_dir: Path = (
            Path(vaults_dir).expanduser() if vaults_dir is not None else self.config.vaults_dir
        )
        self.indexes_dir: Path = (
            Path(indexes_dir).expanduser() if indexes_dir is not None else self.config.indexes_dir
        )
        self._explicit_legacy_root: Path | None = (
            Path(legacy_root).expanduser() if legacy_root is not None else None
        )

    def _read_vaults_toml(self) -> dict[str, Any]:
        """Load merged vaults/indexes metadata from config.raw and conf.d/*vault*.toml."""
        merged: dict[str, Any] = {}
        raw_cfg = self.config.raw if isinstance(self.config.raw, dict) else {}
        for key in ("vaults", "indexes", "index"):
            val = raw_cfg.get(key)
            if isinstance(val, dict):
                merged[key] = dict(val)
            elif isinstance(val, list):
                merged[key] = list(val)

        conf_d = self.config.config_dir / "conf.d"
        if conf_d.is_dir():
            for cand in sorted(conf_d.glob("*vault*.toml"), key=lambda p: p.name):
                if not cand.is_file():
                    continue
                try:
                    parsed = tomllib.loads(cand.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
                for key, val in parsed.items():
                    if isinstance(val, dict) and isinstance(merged.get(key), dict):
                        merged[key].update(val)
                    elif isinstance(val, list) and isinstance(merged.get(key), list):
                        merged[key].extend(val)
                    else:
                        merged[key] = val
        return merged

    def _private_pack_names(self) -> frozenset[str]:
        names: set[str] = set()
        for pack in self.registry.list_packs():
            if pack.tier == "private" or pack.private_quarantined:
                names.add(pack.name.strip().lower())
                names.add(pack.name.strip().lower().replace("_", "-"))
        return frozenset(names)

    def _is_private_resource(
        self,
        identifier: str,
        *,
        path: Path | None = None,
        tier: str = "",
        pack_name: str = "",
        private_quarantined: bool = False,
    ) -> bool:
        if private_quarantined:
            return True
        norm_tier = tier.strip().lower()
        if norm_tier.startswith(("private", "s0", "secret", "restricted")):
            return True
        norm_pack = pack_name.strip().lower()
        if norm_pack and norm_pack in self._private_pack_names():
            return True
        if _identifier_matches_private_digest(identifier) or (
            norm_pack and _identifier_matches_private_digest(norm_pack)
        ):
            return True
        if path is not None:
            path_posix = path.as_posix()
            if path_posix.startswith("/mnt/") or _identifier_matches_private_digest(path.name):
                return True
        return False

    def _collect_toml_vault_descriptors(self, toml_doc: Mapping[str, Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        vaults_tbl = toml_doc.get("vaults")
        if not isinstance(vaults_tbl, Mapping):
            return out

        for key, val in sorted(vaults_tbl.items(), key=lambda kv: str(kv[0])):
            k_str = str(key).strip()
            if isinstance(val, Mapping):
                raw_path = str(val.get("path") or "").strip()
                if not raw_path:
                    continue
                vid = _safe_segment(k_str.replace("_", "-"))
                tier = str(val.get("tier") or "private").strip()
                manifest_note = str(val.get("manifest") or val.get("description") or "").strip()
                out.append(
                    {
                        "vault_id": vid,
                        "pack": "vaults_toml",
                        "tier": tier,
                        "relative_path": raw_path,
                        "explicit_path": raw_path,
                        "read_only": bool(val.get("read_only", True)),
                        "description": manifest_note,
                    }
                )
            elif isinstance(val, str) and val.strip():
                if k_str.startswith("out_of_git_") and k_str.endswith("_dir"):
                    stem = k_str[len("out_of_git_") : -len("_dir")].replace("_", "-")
                    vid = _safe_segment(f"out-of-git-{stem}")
                    out.append(
                        {
                            "vault_id": vid,
                            "pack": "vaults_toml",
                            "tier": "out-of-git",
                            "relative_path": val.strip(),
                            "explicit_path": val.strip(),
                            "read_only": True,
                            "description": f"Out-of-git XDG vault ({k_str})",
                        }
                    )
                elif k_str.startswith("cold_") and k_str.endswith("_root"):
                    prefix = k_str[: -len("_root")]
                    ro_flag = bool(vaults_tbl.get(f"{prefix}_read_only", True))
                    manifest_note = str(vaults_tbl.get(f"{prefix}_manifest") or "").strip()
                    vid = _safe_segment(prefix.replace("_", "-"))
                    out.append(
                        {
                            "vault_id": vid,
                            "pack": "vaults_toml",
                            "tier": "private",
                            "relative_path": val.strip(),
                            "explicit_path": val.strip(),
                            "read_only": ro_flag,
                            "description": manifest_note,
                        }
                    )
        return out

    def resolve_legacy_root(self) -> Path | None:
        """Resolve optional legacy knowledge root from args, vaults.toml, env, or config."""
        if self._explicit_legacy_root is not None:
            return self._explicit_legacy_root if self._explicit_legacy_root.is_dir() else None

        if not self.config.allow_private_packs:
            return None

        toml_doc = self._read_vaults_toml()
        vaults_tbl = toml_doc.get("vaults")
        if isinstance(vaults_tbl, dict):
            raw_root = vaults_tbl.get("legacy_root")
            if isinstance(raw_root, str) and raw_root.strip():
                cand = Path(raw_root.strip()).expanduser()
                return cand if cand.is_dir() else None
            if bool(vaults_tbl.get("standalone_only")):
                return None

        for env_key in (self.config.identity.env_var("LEGACY_ROOT"), "TQR_LEGACY_ROOT"):
            if env_key in os.environ:
                raw_env = os.environ.get(env_key, "").strip()
                if not raw_env:
                    return None
                cand = Path(raw_env).expanduser()
                return cand if cand.is_dir() else None

        cfg_legacy = self.config.legacy_ai_path
        if cfg_legacy is not None and cfg_legacy.is_dir():
            return cfg_legacy
        return None

    def _collect_toml_index_sources(
        self,
        sources: dict[str, tuple[Path, str, str]],
        legacy_root: Path | None,
    ) -> None:
        use_host_vaults_toml = self._explicit_config or (
            self._explicit_legacy_root is None and not self._explicit_indexes_dir
        )
        toml_doc = self._read_vaults_toml() if use_host_vaults_toml else {}
        raw_idx_map = toml_doc.get("indexes")
        if isinstance(raw_idx_map, dict):
            for key, raw_path in sorted(raw_idx_map.items()):
                if not isinstance(raw_path, str) or not raw_path.strip():
                    continue
                cand = Path(raw_path.strip()).expanduser()
                if _is_sqlite_file(cand):
                    sources.setdefault(_normalize_index_id(str(key)), (cand.resolve(), "vaults_toml", ""))

        raw_idx_list = toml_doc.get("index")
        if not isinstance(raw_idx_list, list):
            return
        for entry in raw_idx_list:
            if not isinstance(entry, dict):
                continue
            idx_id = _normalize_index_id(str(entry.get("id") or entry.get("index_id") or ""))
            cand_path: Path | None = None
            env_name = str(entry.get("env_var") or "").strip()
            if env_name and os.environ.get(env_name):
                cand_path = Path(os.environ[env_name]).expanduser()
            elif isinstance(entry.get("path"), str) and str(entry["path"]).strip():
                cand_path = Path(str(entry["path"]).strip()).expanduser()
            elif legacy_root is not None and isinstance(entry.get("relpath"), str) and str(entry["relpath"]).strip():
                cand_path = _safe_resolve_under(legacy_root, str(entry["relpath"]))
            if cand_path is not None and _is_sqlite_file(cand_path):
                key = idx_id or _normalize_index_id(cand_path.stem)
                sources.setdefault(key, (cand_path.resolve(), "vaults_toml", ""))

    @staticmethod
    def _collect_descriptor_index_sources(
        descriptors: Sequence[Mapping[str, Any]],
        sources: dict[str, tuple[Path, str, str]],
        legacy_root: Path | None,
    ) -> list[tuple[str, str]]:
        requested_aliases: list[tuple[str, str]] = []
        for desc in descriptors:
            vault_id = str(desc.get("vault_id") or desc.get("id") or desc.get("name") or "").strip()
            src_index = _normalize_index_id(str(desc.get("source_index") or ""))
            src_rel = str(desc.get("source_relpath") or "").strip()
            env_var = str(desc.get("env_var") or "").strip()

            resolved_src: Path | None = None
            origin = "pack_descriptor"
            if env_var and os.environ.get(env_var):
                env_cand = Path(os.environ[env_var]).expanduser()
                if _is_sqlite_file(env_cand):
                    resolved_src = env_cand.resolve()
                    origin = f"env:{env_var}"
            if resolved_src is None and src_rel and legacy_root is not None:
                rel_cand = _safe_resolve_under(legacy_root, src_rel)
                if rel_cand is not None and _is_sqlite_file(rel_cand):
                    resolved_src = rel_cand.resolve()
                    origin = "pack_relpath"

            if resolved_src is not None:
                key = src_index or _normalize_index_id(resolved_src.stem)
                sources.setdefault(key, (resolved_src, origin, vault_id))
            elif src_index:
                requested_aliases.append((src_index, vault_id))
        return requested_aliases

    @staticmethod
    def _collect_legacy_root_index_sources(
        legacy_root: Path,
        sources: dict[str, tuple[Path, str, str]],
    ) -> None:
        for rel_sub, origin_label in (("var/indexes", "legacy_indexes"), ("var/state", "legacy_state")):
            scan_dir = legacy_root / rel_sub
            if not scan_dir.is_dir():
                continue
            for child in sorted(scan_dir.iterdir(), key=lambda p: p.name):
                if _is_sqlite_file(child):
                    sources.setdefault(_normalize_index_id(child.stem), (child.resolve(), origin_label, ""))
        domains_dir = legacy_root / "domains"
        if not domains_dir.is_dir():
            return
        for pattern in ("*fts*.db", "*fts*.sqlite", "*fts*.sqlite3"):
            for found in sorted(domains_dir.rglob(pattern), key=lambda p: p.as_posix()):
                if _is_sqlite_file(found):
                    sources.setdefault(_normalize_index_id(found.stem), (found.resolve(), "legacy_domains_fts", ""))

    def _discover_index_sources(
        self,
        descriptors: Sequence[Mapping[str, Any]],
    ) -> dict[str, tuple[Path, str, str]]:
        """Discover index_id -> (source_path, origin, vault_id) dynamically without hardcoding."""
        sources: dict[str, tuple[Path, str, str]] = {}
        legacy_root = self.resolve_legacy_root()

        scan_standalone_dir = self._explicit_indexes_dir or self._explicit_legacy_root is None
        if scan_standalone_dir and self.indexes_dir.is_dir():
            for child in sorted(self.indexes_dir.iterdir(), key=lambda p: p.name):
                if not child.is_symlink() and _is_sqlite_file(child):
                    sources.setdefault(_normalize_index_id(child.stem), (child.resolve(), "standalone_xdg", ""))

        self._collect_toml_index_sources(sources, legacy_root)
        requested_aliases = self._collect_descriptor_index_sources(descriptors, sources, legacy_root)

        if legacy_root is not None:
            self._collect_legacy_root_index_sources(legacy_root, sources)

        if self.indexes_dir.is_dir():
            for child in sorted(self.indexes_dir.iterdir(), key=lambda p: p.name):
                if _is_sqlite_file(child):
                    sources.setdefault(_normalize_index_id(child.stem), (child.resolve(), "mounted_dir", ""))

        for req_idx, vault_id in requested_aliases:
            if req_idx in sources:
                continue
            matched_key = self._match_alias_key(req_idx, sources)
            if matched_key is not None:
                target_path, _orig, _vid = sources[matched_key]
                sources[req_idx] = (target_path, f"alias:{matched_key}", vault_id)

        if not self.config.allow_private_packs:
            sources = {
                idx_key: val
                for idx_key, val in sources.items()
                if not self._is_private_resource(idx_key, path=val[0])
            }
        return sources

    @staticmethod
    def _match_alias_key(
        requested: str,
        sources: Mapping[str, tuple[Path, str, str]],
    ) -> str | None:
        norm = _normalize_index_id(requested)
        if not norm:
            return None
        if norm in sources:
            return norm

        for exact_cand in (f"{norm}_library_fts", f"{norm}_fts"):
            if exact_cand in sources:
                return exact_cand

        prefix_matches = sorted(k for k in sources if k.startswith(f"{norm}_"))
        fts_prefix = [k for k in prefix_matches if "fts" in k]
        if fts_prefix:
            return fts_prefix[0]
        if prefix_matches:
            return prefix_matches[0]

        suffix_matches = sorted(k for k in sources if k.endswith(f"_{norm}"))
        if suffix_matches:
            return suffix_matches[0]
        return None

    def mount_vaults(self, *, materialize: bool = True) -> dict[str, Any]:
        """Inspect pack/TOML data vaults and mount read-only SQLite index symlinks.

        Never creates empty ghost subdirectories under `self.vaults_dir`.
        """
        raw_descriptors = _collect_pack_vault_descriptors(self.registry)
        use_host_vaults_toml = self._explicit_config or (
            self._explicit_legacy_root is None and not self._explicit_indexes_dir
        )
        toml_doc = self._read_vaults_toml() if use_host_vaults_toml else {}
        raw_descriptors.extend(self._collect_toml_vault_descriptors(toml_doc))

        descriptors: list[dict[str, Any]] = []
        for desc in raw_descriptors:
            raw_vid = str(desc.get("vault_id") or desc.get("id") or desc.get("name") or "").strip()
            if not raw_vid:
                continue
            tier_val = str(desc.get("tier") or "public")
            pack_val = str(desc.get("pack") or "")
            explicit_raw = str(desc.get("explicit_path") or "").strip()
            explicit_path = Path(explicit_raw).expanduser() if explicit_raw else None
            if not self.config.allow_private_packs and self._is_private_resource(
                raw_vid,
                path=explicit_path,
                tier=tier_val,
                pack_name=pack_val,
                private_quarantined=bool(desc.get("private_quarantined")),
            ):
                continue
            descriptors.append(desc)

        mounted_vaults: list[MountedVault] = []
        seen_vault_ids: set[str] = set()

        if materialize:
            self.vaults_dir.mkdir(parents=True, exist_ok=True)
            self.indexes_dir.mkdir(parents=True, exist_ok=True)

        for desc in descriptors:
            raw_vid = str(desc.get("vault_id") or desc.get("id") or desc.get("name") or "").strip()
            if not raw_vid:
                continue
            vault_id = _safe_segment(raw_vid)
            if vault_id in seen_vault_ids:
                continue
            seen_vault_ids.add(vault_id)

            raw_rel = str(
                desc.get("relative_path") or desc.get("storage_root") or f"vaults/{vault_id}"
            ).strip()
            explicit_raw = str(desc.get("explicit_path") or "").strip()
            mount_dir = (
                Path(explicit_raw).expanduser()
                if explicit_raw
                else (self.vaults_dir / vault_id)
            )

            mounted_vaults.append(
                MountedVault(
                    vault_id=vault_id,
                    pack=str(desc.get("pack") or ""),
                    tier=str(desc.get("tier") or "public"),
                    relative_path=raw_rel,
                    mount_dir=mount_dir,
                    read_only=bool(desc.get("read_only", True)),
                    source_index=str(desc.get("source_index") or ""),
                    source_relpath=str(desc.get("source_relpath") or ""),
                    env_var=str(desc.get("env_var") or ""),
                    exists=mount_dir.exists(),
                    description=str(desc.get("description") or ""),
                )
            )

        sources = self._discover_index_sources(descriptors)
        mounted_indexes: list[MountedIndex] = []

        for index_id in sorted(sources):
            src_path, origin, vault_id = sources[index_id]
            safe_idx = _safe_segment(index_id, fallback="index")
            link_path = self.indexes_dir / f"{safe_idx}.db"

            if materialize:
                try:
                    if link_path.is_symlink():
                        if link_path.resolve() != src_path.resolve():
                            link_path.unlink()
                            link_path.symlink_to(src_path.resolve())
                    elif not link_path.exists():
                        link_path.symlink_to(src_path.resolve())
                except OSError:
                    pass

            fts_tables, tables = _introspect_tables(src_path)
            mounted_indexes.append(
                MountedIndex(
                    index_id=safe_idx,
                    mount_path=link_path if link_path.exists() else src_path,
                    source_path=src_path,
                    fts_tables=fts_tables,
                    tables=tables,
                    read_only=True,
                    source_origin=origin,
                    vault_id=vault_id,
                )
            )

        return {
            "vaults_dir": str(self.vaults_dir),
            "indexes_dir": str(self.indexes_dir),
            "legacy_root": str(self.resolve_legacy_root()) if self.resolve_legacy_root() else None,
            "materialized": materialize,
            "vault_count": len(mounted_vaults),
            "index_count": len(mounted_indexes),
            "fts5_index_count": sum(1 for item in mounted_indexes if item.fts_tables),
            "vaults": [v.to_dict() for v in mounted_vaults],
            "indexes": [idx.to_dict() for idx in mounted_indexes],
        }

    def list_mounted_indexes(self) -> list[dict[str, Any]]:
        """List all mounted and discoverable read-only SQLite indexes without mutating disk."""
        descriptors = _collect_pack_vault_descriptors(self.registry)
        sources = self._discover_index_sources(descriptors)
        items: list[dict[str, Any]] = []
        for index_id in sorted(sources):
            src_path, origin, vault_id = sources[index_id]
            safe_idx = _safe_segment(index_id, fallback="index")
            link_path = self.indexes_dir / f"{safe_idx}.db"
            fts_tables, tables = _introspect_tables(src_path)
            items.append(
                MountedIndex(
                    index_id=safe_idx,
                    mount_path=link_path if link_path.exists() else src_path,
                    source_path=src_path,
                    fts_tables=fts_tables,
                    tables=tables,
                    read_only=True,
                    source_origin=origin,
                    vault_id=vault_id,
                ).to_dict()
            )
        return items

    def resolve_index_path(self, index_id: str) -> tuple[str | None, Path | None]:
        """Resolve an index identifier or alias to a readable SQLite file path."""
        norm = _normalize_index_id(index_id)
        if not norm:
            return None, None

        if not self.config.allow_private_packs and self._is_private_resource(norm):
            return None, None

        direct_link = self.indexes_dir / f"{norm}.db"
        if _is_sqlite_file(direct_link):
            resolved_direct = direct_link.resolve()
            if not self.config.allow_private_packs and self._is_private_resource(
                norm, path=resolved_direct
            ):
                return None, None
            return norm, resolved_direct

        descriptors = [
            d
            for d in _collect_pack_vault_descriptors(self.registry)
            if self.config.allow_private_packs
            or not self._is_private_resource(
                str(d.get("vault_id") or d.get("id") or d.get("name") or ""),
                tier=str(d.get("tier") or ""),
                pack_name=str(d.get("pack") or ""),
                private_quarantined=bool(d.get("private_quarantined")),
            )
        ]
        sources = self._discover_index_sources(descriptors)
        matched = self._match_alias_key(norm, sources)
        if matched is not None:
            return matched, sources[matched][0]
        return None, None

    def _query_fts5_table(
        self,
        conn: sqlite3.Connection,
        table_name: str,
        query: str,
        limit: int,
    ) -> list[dict[str, Any]]:
        q_ident = _quote_ident(table_name)
        col_rows = conn.execute(f"PRAGMA table_info({q_ident})").fetchall()
        columns = [str(row[1]) for row in col_rows]
        if not columns:
            return []

        tokens = _extract_query_tokens(query)
        if not tokens:
            return []
        has_prefix_candidate = any(len(tok) >= 3 for tok in tokens[:16])
        attempts: list[tuple[str, bool]] = [("AND", False)]
        if len(tokens) > 1:
            attempts.append(("OR", False))
        if has_prefix_candidate:
            attempts.append(("AND", True))
            if len(tokens) > 1:
                attempts.append(("OR", True))

        for op, use_prefix in attempts:
            fts_expr = sanitize_fts5_query(query, operator=op, prefix=use_prefix)
            if not fts_expr:
                return []
            rows: list[tuple[Any, ...]] = []
            used_bm25 = True
            try:
                rows = conn.execute(
                    f"SELECT bm25({q_ident}) AS _score, * FROM {q_ident} "
                    f"WHERE {q_ident} MATCH ? ORDER BY _score LIMIT ?",
                    (fts_expr, limit),
                ).fetchall()
            except sqlite3.Error:
                used_bm25 = False
                try:
                    rows = conn.execute(
                        f"SELECT 0.0 AS _score, * FROM {q_ident} WHERE {q_ident} MATCH ? LIMIT ?",
                        (fts_expr, limit),
                    ).fetchall()
                except sqlite3.Error:
                    return []
            if rows:
                hits: list[dict[str, Any]] = []
                for row in rows:
                    score_val = float(row[0]) if used_bm25 and row[0] is not None else 0.0
                    fields = {
                        col: _truncate_cell(val)
                        for col, val in zip(columns, row[1:], strict=False)
                    }
                    hits.append(
                        {
                            "table": table_name,
                            "score": round(score_val, 6),
                            "engine": "fts5",
                            "fields": fields,
                        }
                    )
                return hits
        return []

    def _query_like_fallback(
        self,
        conn: sqlite3.Connection,
        tables: Sequence[str],
        query: str,
        limit: int,
    ) -> list[dict[str, Any]]:
        tokens = _extract_query_tokens(query)
        needle = tokens[0] if tokens else query.strip()
        if not needle:
            return []
        like_param = f"%{needle}%"
        hits: list[dict[str, Any]] = []

        for table_name in tables:
            if len(hits) >= limit:
                break
            q_ident = _quote_ident(table_name)
            try:
                col_rows = conn.execute(f"PRAGMA table_info({q_ident})").fetchall()
            except sqlite3.Error:
                continue
            columns = [str(row[1]) for row in col_rows]
            text_cols = [
                str(row[1])
                for row in col_rows
                if not str(row[2] or "").upper().startswith(("INT", "REAL", "BLOB", "NUM"))
            ]
            if not text_cols:
                text_cols = columns[:4]
            if not text_cols:
                continue

            where_clause = " OR ".join(f"CAST({_quote_ident(c)} AS TEXT) LIKE ?" for c in text_cols)
            params: list[Any] = [like_param] * len(text_cols)
            remaining = max(1, limit - len(hits))
            params.append(remaining)
            try:
                rows = conn.execute(
                    f"SELECT * FROM {q_ident} WHERE {where_clause} LIMIT ?",
                    params,
                ).fetchall()
            except sqlite3.Error:
                continue

            for row in rows:
                fields = {
                    col: _truncate_cell(val)
                    for col, val in zip(columns, row, strict=False)
                }
                hits.append(
                    {
                        "table": table_name,
                        "score": 0.0,
                        "engine": "like_fallback",
                        "fields": fields,
                    }
                )
                if len(hits) >= limit:
                    break
        return hits

    def search_index(
        self,
        index_id: str,
        query: str,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search one mounted SQLite index strictly read-only (`mode=ro&immutable=1`)."""
        bounded_limit = max(1, min(int(limit), 100))
        resolved_key, db_path = self.resolve_index_path(index_id)
        if db_path is None or not db_path.is_file():
            return {
                "index_id": index_id,
                "resolved_index": None,
                "mounted": False,
                "read_only": True,
                "mode": "ro+immutable",
                "engine": "unmounted",
                "query": query,
                "count": 0,
                "hits": [],
            }

        fts_tables, user_tables = _introspect_tables(db_path)
        clean_query = query.strip()
        if not clean_query:
            return {
                "index_id": index_id,
                "resolved_index": resolved_key,
                "mounted": True,
                "read_only": True,
                "mode": "ro+immutable",
                "engine": "fts5" if fts_tables else "like_fallback",
                "query": query,
                "count": 0,
                "hits": [],
            }

        conn: sqlite3.Connection | None = None
        hits: list[dict[str, Any]] = []
        engine_used = "fts5" if fts_tables else "like_fallback"
        try:
            conn = _connect_ro(db_path)
            if fts_tables:
                for fts_table in fts_tables:
                    if len(hits) >= bounded_limit:
                        break
                    table_hits = self._query_fts5_table(
                        conn,
                        fts_table,
                        clean_query,
                        bounded_limit - len(hits),
                    )
                    for item in table_hits:
                        item["index_id"] = resolved_key or index_id
                    hits.extend(table_hits)
            if not hits:
                fallback_tables = [t for t in user_tables if t not in set(fts_tables)] or list(
                    user_tables
                )
                fallback_hits = self._query_like_fallback(
                    conn,
                    fallback_tables,
                    clean_query,
                    bounded_limit,
                )
                for item in fallback_hits:
                    item["index_id"] = resolved_key or index_id
                if fallback_hits:
                    engine_used = "like_fallback"
                    hits.extend(fallback_hits)
        except sqlite3.Error as exc:
            return {
                "index_id": index_id,
                "resolved_index": resolved_key,
                "mounted": True,
                "read_only": True,
                "mode": "ro+immutable",
                "engine": "error",
                "error": str(exc),
                "query": query,
                "count": 0,
                "hits": [],
            }
        finally:
            if conn is not None:
                conn.close()

        return {
            "index_id": index_id,
            "resolved_index": resolved_key,
            "mounted": True,
            "read_only": True,
            "mode": "ro+immutable",
            "engine": engine_used,
            "query": query,
            "count": len(hits[:bounded_limit]),
            "hits": hits[:bounded_limit],
        }

    def search_all(
        self,
        query: str,
        limit: int = 10,
        *,
        index_ids: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Search across mounted read-only FTS5 indexes and aggregate ranked hits."""
        bounded_limit = max(1, min(int(limit), 100))
        mounted = self.list_mounted_indexes()

        target_ids: list[str]
        if index_ids is not None:
            target_ids = list(dict.fromkeys(str(i).strip() for i in index_ids if str(i).strip()))
        else:
            fts_ids = [str(item["index_id"]) for item in mounted if item.get("has_fts5")]
            target_ids = fts_ids if fts_ids else [str(item["index_id"]) for item in mounted]

        combined: list[dict[str, Any]] = []
        searched: list[str] = []
        mounted_searched = 0
        seen_resolved: set[str] = set()

        for idx_id in target_ids:
            resolved_key, _ = self.resolve_index_path(idx_id)
            if resolved_key and resolved_key in seen_resolved:
                continue
            if resolved_key:
                seen_resolved.add(resolved_key)
            res = self.search_index(idx_id, query, limit=bounded_limit)
            searched.append(idx_id)
            if res.get("mounted"):
                mounted_searched += 1
            for hit in res.get("hits", []):
                combined.append(hit)

        combined.sort(
            key=lambda item: (
                float(item.get("score", 0.0)),
                str(item.get("index_id", "")),
                str(item.get("table", "")),
            )
        )
        capped = combined[:bounded_limit]
        return {
            "query": query,
            "mounted": mounted_searched > 0,
            "mounted_count": mounted_searched,
            "indexes_searched": searched,
            "count": len(capped),
            "hits": capped,
        }


    def search(
        self,
        query: str,
        *,
        index_id: str | None = None,
        limit: int = 10,
        index_ids: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Search one index (`index_id`) or across all mounted indexes."""
        if isinstance(index_id, str) and index_id.strip():
            return self.search_index(index_id.strip(), query, limit=limit)
        return self.search_all(query, limit=limit, index_ids=index_ids)


__all__ = [
    "MountedIndex",
    "MountedVault",
    "VaultMountService",
    "build_readonly_sqlite_uri",
    "discover_fts5_tables",
    "sanitize_fts5_query",
]
