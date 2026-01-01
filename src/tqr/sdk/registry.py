"""Dynamic pack discovery and pluggy PluginManager registry with lock and profile guards."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import importlib.machinery
import importlib.metadata
import importlib.util
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tqr.config import TqrConfig, load_config
from tqr.sdk.hookspecs import (
    HOOKSPEC_NAMESPACE,
    PLUGGY_AVAILABLE,
    HarnessPackSpec,
)
from tqr.sdk.pack_manifest import VALID_PACK_STATES, PackInfo, load_pack_manifest
from tqr.sdk.pack_manifest import (
    read_packs_lock_entries as _read_packs_lock_entries,
)

ENTRYPOINT_GROUP_CORE = "harness.packs.v1"


def _normalize_pack_state(raw_state: Any) -> str:
    """Normalize a packs.lock lifecycle state to active | suspended | ignored."""
    candidate = str(raw_state or "active").strip().lower()
    return candidate if candidate in VALID_PACK_STATES else "active"


class _FallbackHookCaller:
    """Minimal hook caller fallback when pluggy is absent in bare stdlib mode."""

    def __init__(self, plugins: list[Any], method_name: str) -> None:
        self._plugins = plugins
        self._method_name = method_name

    def __call__(self, **kwargs: Any) -> list[Any]:
        results: list[Any] = []
        for plugin in reversed(self._plugins):
            method = getattr(plugin, self._method_name, None)
            if callable(method):
                value = method(**kwargs)
                if value is not None:
                    results.append(value)
        return results


class _FallbackHookRelay:
    def __init__(self, plugins: list[Any]) -> None:
        self._plugins = plugins

    def __getattr__(self, name: str) -> _FallbackHookCaller:
        return _FallbackHookCaller(self._plugins, name)


class _FallbackPluginManager:
    """Minimal PluginManager fallback preserving pluggy's register/hook interface."""

    def __init__(self, project_name: str) -> None:
        self.project_name = project_name
        self._plugins: list[Any] = []
        self._named: dict[str, Any] = {}
        self.hook = _FallbackHookRelay(self._plugins)

    def add_hookspecs(self, _spec_cls: type[Any]) -> None:
        return None

    def register(self, plugin: Any, name: str | None = None) -> str:
        plugin_name = name or f"{type(plugin).__name__}_{id(plugin)}"
        if plugin not in self._plugins:
            self._plugins.append(plugin)
        self._named[plugin_name] = plugin
        return plugin_name

    def get_plugins(self) -> set[Any]:
        return set(self._plugins)

    def is_registered(self, plugin: Any) -> bool:
        return plugin in self._plugins

    def get_plugin(self, name: str) -> Any | None:
        return self._named.get(name)


def create_plugin_manager() -> Any:
    """Create a pluggy PluginManager registered with HarnessPackSpec."""
    if PLUGGY_AVAILABLE:
        import pluggy

        pm: Any = pluggy.PluginManager(HOOKSPEC_NAMESPACE)
    else:  # pragma: no cover - stdlib-only bootstrap fallback
        pm = _FallbackPluginManager(HOOKSPEC_NAMESPACE)
    pm.add_hookspecs(HarnessPackSpec)
    return pm


def _instantiate_plugin(obj: Any) -> Any:
    """Instantiate a plugin class or factory if needed."""
    if isinstance(obj, type):
        return obj()
    return obj


def _extract_plugin_from_module(module: Any, plugin_class: str | None = None) -> Any | None:
    """Locate a plugin object or class inside an imported pack module."""
    if plugin_class:
        target = getattr(module, plugin_class, None)
        return _instantiate_plugin(target) if target is not None else None

    for attr_name in ("create_plugin", "PLUGIN", "plugin"):
        candidate = getattr(module, attr_name, None)
        if candidate is not None:
            return (
                candidate()
                if callable(candidate) and not isinstance(candidate, type)
                else _instantiate_plugin(candidate)
            )

    hook_names = {
        name for name in dir(HarnessPackSpec) if name.startswith("register_")
    }
    for attr_name in dir(module):
        if attr_name.startswith("_"):
            continue
        candidate = getattr(module, attr_name)
        if (
            isinstance(candidate, type)
            and candidate.__module__ == module.__name__
            and any(callable(getattr(candidate, h, None)) for h in hook_names)
        ):
            return candidate()
    return None


def _ensure_parent_package(
    pkg_name: str,
    pkg_dir: Path,
    created_modules: list[str],
) -> None:
    """Register a package in `sys.modules` with `submodule_search_locations` for relative imports."""
    existing = sys.modules.get(pkg_name)
    if existing is not None:
        pkg_path = getattr(existing, "__path__", None)
        if pkg_path is not None and str(pkg_dir) not in list(pkg_path):
            list_path = list(pkg_path)
            list_path.append(str(pkg_dir))
            existing.__path__ = list_path
        return

    init_file = pkg_dir / "__init__.py"
    if init_file.is_file():
        pkg_spec = importlib.util.spec_from_file_location(
            pkg_name,
            init_file,
            submodule_search_locations=[str(pkg_dir)],
        )
        if pkg_spec is not None and pkg_spec.loader is not None:
            pkg_mod = importlib.util.module_from_spec(pkg_spec)
            sys.modules[pkg_name] = pkg_mod
            created_modules.append(pkg_name)
            pkg_spec.loader.exec_module(pkg_mod)
            return

    ns_spec = importlib.machinery.ModuleSpec(pkg_name, loader=None, is_package=True)
    ns_spec.submodule_search_locations = [str(pkg_dir)]
    ns_mod = importlib.util.module_from_spec(ns_spec)
    ns_mod.__path__ = [str(pkg_dir)]
    sys.modules[pkg_name] = ns_mod
    created_modules.append(pkg_name)


def _load_local_entry_module(pack_info: PackInfo) -> Any | None:
    """Load a pack's entry_module with full package context (`submodule_search_locations`)."""
    if not pack_info.entry_module:
        return None

    spec_text = pack_info.entry_module
    module_name: str
    class_name = pack_info.plugin_class
    if ":" in spec_text:
        module_name, class_name = spec_text.split(":", 1)
    else:
        module_name = spec_text

    # Try standard import first (installed packages).
    try:
        mod = importlib.import_module(module_name)
        return _extract_plugin_from_module(mod, class_name)
    except ImportError:
        pass

    # Fallback: resolve module path relative to pack_info.path / "src" or pack_info.path.
    if pack_info.path is None:
        return None

    rel_parts = [part for part in module_name.split(".") if part]
    if not rel_parts:
        return None

    candidates: list[tuple[Path, Path, bool]] = []
    for root in (pack_info.path / "src", pack_info.path):
        file_cand = root.joinpath(*rel_parts).with_suffix(".py")
        init_cand = root.joinpath(*rel_parts, "__init__.py")
        candidates.append((root, file_cand, False))
        candidates.append((root, init_cand, True))

    safe_pack = pack_info.name.replace("-", "_")
    for root, file_path, is_pkg_init in candidates:
        if not file_path.is_file():
            continue

        created_modules: list[str] = []
        try:
            if len(rel_parts) >= 2:
                # Register ancestor packages under their real names when unoccupied so
                # both relative (`from .helper import ...`) and package-qualified imports work.
                top_pkg = rel_parts[0]
                top_dir = root / top_pkg
                existing_top = sys.modules.get(top_pkg)
                existing_top_paths = [
                    str(Path(p).resolve())
                    for p in (getattr(existing_top, "__path__", None) or [])
                ]
                use_real_pkg = existing_top is None or (
                    top_dir.is_dir() and str(top_dir.resolve()) in existing_top_paths
                )
                if use_real_pkg:
                    for depth in range(1, len(rel_parts)):
                        ancestor_name = ".".join(rel_parts[:depth])
                        ancestor_dir = root.joinpath(*rel_parts[:depth])
                        _ensure_parent_package(ancestor_name, ancestor_dir, created_modules)
                    target_mod_name = ".".join(rel_parts)
                else:
                    synth_root = f"tqr_dynamic_pack_{safe_pack}"
                    _ensure_parent_package(synth_root, root, created_modules)
                    for depth in range(1, len(rel_parts)):
                        ancestor_name = f"{synth_root}.{'.'.join(rel_parts[:depth])}"
                        ancestor_dir = root.joinpath(*rel_parts[:depth])
                        _ensure_parent_package(ancestor_name, ancestor_dir, created_modules)
                    target_mod_name = f"{synth_root}.{'.'.join(rel_parts)}"
            else:
                synth_pkg = f"tqr_dynamic_pack_{safe_pack}"
                _ensure_parent_package(synth_pkg, file_path.parent, created_modules)
                target_mod_name = f"{synth_pkg}.{rel_parts[0]}"

            sub_locs = [str(file_path.parent)] if is_pkg_init else None
            spec = importlib.util.spec_from_file_location(
                target_mod_name,
                file_path,
                submodule_search_locations=sub_locs,
            )
            if spec is not None and spec.loader is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules[target_mod_name] = mod
                created_modules.append(target_mod_name)
                spec.loader.exec_module(mod)
                return _extract_plugin_from_module(mod, class_name)
        except Exception:
            for mod_key in reversed(created_modules):
                sys.modules.pop(mod_key, None)
            raise
    return None


class PackRegistry:
    """Dynamic registry discovering PEP 621 entry points and pack.toml directories."""

    def __init__(
        self,
        config: TqrConfig | None = None,
        *,
        pm: Any | None = None,
        verify_lock: bool = True,
        include_disabled: bool = False,
    ) -> None:
        self.config: TqrConfig = config if config is not None else load_config()
        expanded_protocols: list[str] = []
        for proto in self.config.identity.accepted_protocols:
            if proto not in expanded_protocols:
                expanded_protocols.append(proto)
            if proto.endswith("/v1"):
                v1_1_compat = f"{proto}.1"
                if v1_1_compat not in expanded_protocols:
                    expanded_protocols.append(v1_1_compat)
        self.accepted_protocols: tuple[str, ...] = tuple(expanded_protocols)
        self.pm: Any = pm if pm is not None else create_plugin_manager()
        self.verify_lock: bool = verify_lock
        self.include_disabled: bool = include_disabled
        self._packs: dict[str, PackInfo] = {}
        self.pack_states: dict[str, str] = {}
        self.load_errors: list[str] = []
        self._dynamic_bridges: dict[str, Any] = {}

    @classmethod
    def discover(
        cls,
        config: TqrConfig | None = None,
        *,
        verify_lock: bool = True,
        include_disabled: bool = False,
    ) -> PackRegistry:
        """Discover packs from entry points and config.packs_search_paths."""
        registry = cls(
            config=config,
            verify_lock=verify_lock,
            include_disabled=include_disabled,
        )
        registry._discover_entry_points()
        registry._discover_search_paths()
        return registry

    def _is_pack_allowed(self, pack_info: PackInfo) -> bool:
        """Enforce battery enablement and active_profile filtering rules."""
        if self.include_disabled:
            return True
        if pack_info.tier == "battery" and pack_info.name not in set(self.config.enabled_batteries):
            return False
        return not (
            self.config.active_profile in {"minimal", "work-clean"}
            and (pack_info.tier == "private" or pack_info.private_quarantined)
        )

    def _entrypoint_groups(self) -> tuple[str, ...]:
        slug_group = f"{self.config.identity.slug}.packs.v1"
        groups = [ENTRYPOINT_GROUP_CORE]
        if slug_group != ENTRYPOINT_GROUP_CORE:
            groups.append(slug_group)
        return tuple(groups)

    def _discover_entry_points(self) -> None:
        lock_exists, lock_entries, _lock_errors = _read_packs_lock_entries(self.config)
        for group in self._entrypoint_groups():
            eps = importlib.metadata.entry_points(group=group)
            for ep in sorted(eps, key=lambda item: item.name):
                if ep.name in self._packs:
                    continue
                lock_record = lock_entries.get(ep.name) if lock_exists else None
                pack_state = (
                    _normalize_pack_state(lock_record.get("state"))
                    if isinstance(lock_record, dict)
                    else "active"
                )
                if not self.include_disabled and pack_state in {"suspended", "ignored"}:
                    self.pack_states[ep.name] = pack_state
                    continue
                try:
                    loaded = ep.load()
                    plugin = _instantiate_plugin(loaded)
                except Exception as exc:
                    self.load_errors.append(
                        f"entrypoint {group}:{ep.name} failed to load: {exc}"
                    )
                    continue

                info = getattr(plugin, "PACK_INFO", None) or getattr(plugin, "pack_info", None)
                if not isinstance(info, PackInfo):
                    dist_ver = "0.0.0"
                    if ep.dist is not None and ep.dist.version:
                        dist_ver = ep.dist.version
                    protocol = getattr(plugin, "pack_protocol", self.config.identity.pack_protocol)
                    tier = getattr(plugin, "tier", "public")
                    private_q = bool(getattr(plugin, "private_quarantined", tier == "private"))
                    allow_pub = (
                        False
                        if tier == "private"
                        else bool(getattr(plugin, "allow_public_release", not private_q))
                    )
                    try:
                        info = PackInfo(
                            name=ep.name,
                            version=str(dist_ver),
                            protocol=str(protocol),
                            tier=str(tier),
                            path=None,
                            private_quarantined=private_q,
                            allow_public_release=allow_pub,
                            entry_module=ep.value,
                            source="entrypoint",
                        )
                    except ValueError as exc:
                        self.load_errors.append(
                            f"entrypoint {group}:{ep.name} invalid metadata: {exc}"
                        )
                        continue

                if info.protocol not in set(self.accepted_protocols):
                    self.load_errors.append(
                        f"entrypoint {group}:{ep.name} rejected protocol {info.protocol!r}"
                    )
                    continue

                info_lock = lock_entries.get(info.name) if lock_exists else None
                resolved_state = (
                    _normalize_pack_state(info_lock.get("state"))
                    if isinstance(info_lock, dict)
                    else pack_state
                )
                self.pack_states[info.name] = resolved_state
                if not self.include_disabled and resolved_state in {"suspended", "ignored"}:
                    continue

                if not self._is_pack_allowed(info):
                    continue

                if resolved_state == "active":
                    self.register_plugin(plugin, pack_info=info)
                else:
                    self._packs[info.name] = info

    def _iter_manifest_files(
        self,
        search_root: Path,
        *,
        exclude_symlink_targets_under: Path | None = None,
    ) -> list[Path]:
        manifests: list[Path] = []
        if not search_root.is_dir():
            return manifests
        excluded_root: Path | None = None
        if exclude_symlink_targets_under is not None:
            try:
                excluded_root = exclude_symlink_targets_under.resolve()
            except OSError:
                excluded_root = None

        def _is_excluded_projected_symlink(entry: Path) -> bool:
            if excluded_root is None or not entry.is_symlink():
                return False
            try:
                return entry.resolve().is_relative_to(excluded_root)
            except OSError:
                return False

        direct = search_root / "pack.toml"
        if direct.is_file():
            manifests.append(direct)
        for child in sorted(search_root.iterdir(), key=lambda p: p.name):
            if _is_excluded_projected_symlink(child):
                continue
            if child.is_dir():
                nested = child / "pack.toml"
                if nested.is_file():
                    manifests.append(nested)
                elif child.name in {"batteries", "public", "private"}:
                    for grandchild in sorted(child.iterdir(), key=lambda p: p.name):
                        if _is_excluded_projected_symlink(grandchild):
                            continue
                        if grandchild.is_dir():
                            deep = grandchild / "pack.toml"
                            if deep.is_file():
                                manifests.append(deep)
        return manifests

    def _discover_search_paths(self) -> None:
        lock_exists, lock_entries, lock_errors = _read_packs_lock_entries(self.config)
        if self.verify_lock and lock_errors:
            self.load_errors.extend(lock_errors)

        scan_roots: list[tuple[Path, str]] = []
        installed_packs_root = self.config.data_dir / "installed-packs"
        if installed_packs_root.is_dir():
            for pkg_dir in sorted(installed_packs_root.iterdir(), key=lambda p: p.name):
                current_dir = pkg_dir / "current"
                if (current_dir / "pack.toml").is_file():
                    scan_roots.append((current_dir, "installed"))
        if lock_exists:
            for lock_item in lock_entries.values():
                raw_lock_path = str(lock_item.get("path") or "").strip()
                if not raw_lock_path:
                    continue
                lock_dir = Path(raw_lock_path).expanduser()
                if (lock_dir / "pack.toml").is_file():
                    mode = str(lock_item.get("install_mode") or "").strip().lower()
                    src_kind = mode if mode in {"installed", "linked", "managed"} else "lock"
                    scan_roots.append((lock_dir, src_kind))
        for root in self.config.packs_search_paths:
            scan_roots.append((root, "directory"))
        maintenance_root = (
            self.config.umbrella_src_dir / f"{self.config.identity.slug}-maintenance"
        )
        if (maintenance_root / "pack.toml").is_file():
            scan_roots.append((maintenance_root, "maintenance"))
        plugins_root = self.config.plugins_dir
        if plugins_root.is_dir():
            scan_roots.append((plugins_root, "plugin"))

        seen_manifests: set[Path] = set()
        for search_root, source_kind in scan_roots:
            exclude_root = self.config.packs_dir if source_kind == "plugin" else None
            for manifest_path in self._iter_manifest_files(
                search_root,
                exclude_symlink_targets_under=exclude_root,
            ):
                resolved_manifest = manifest_path.resolve()
                if resolved_manifest in seen_manifests:
                    continue
                seen_manifests.add(resolved_manifest)

                try:
                    pack_info = load_pack_manifest(
                        manifest_path,
                        accepted_protocols=self.accepted_protocols,
                        source=source_kind,
                    )
                except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
                    self.load_errors.append(f"manifest {manifest_path}: {exc}")
                    continue

                if pack_info.name in self._packs:
                    continue

                lock_record = lock_entries.get(pack_info.name) if lock_exists else None
                pack_state = (
                    _normalize_pack_state(lock_record.get("state"))
                    if isinstance(lock_record, dict)
                    else "active"
                )
                self.pack_states[pack_info.name] = pack_state

                if not self.include_disabled and pack_state in {"suspended", "ignored"}:
                    continue

                if not self._is_pack_allowed(pack_info):
                    continue

                if self.verify_lock and lock_exists and isinstance(lock_record, dict):
                    expected_sha = str(lock_record.get("manifest_sha256") or "").strip().lower()
                    if expected_sha:
                        actual_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                        if not hmac.compare_digest(actual_sha, expected_sha):
                            self.load_errors.append(
                                f"pack {pack_info.name} refused: pack.toml SHA-256 mismatch "
                                f"against packs.lock (expected {expected_sha[:12]}..., "
                                f"actual {actual_sha[:12]}...)"
                            )
                            continue

                if pack_state == "active" and pack_info.entry_module:
                    try:
                        plugin = _load_local_entry_module(pack_info)
                        if plugin is not None and not self.pm.is_registered(plugin):
                            self.pm.register(plugin, name=pack_info.name)
                    except Exception as exc:
                        self._packs.pop(pack_info.name, None)
                        self.load_errors.append(
                            f"pack {pack_info.name} entry_module {pack_info.entry_module!r} "
                            f"failed: {exc}"
                        )
                        continue

                self._packs[pack_info.name] = pack_info

    def register_plugin(
        self,
        plugin: Any,
        pack_info: PackInfo | None = None,
    ) -> PackInfo:
        """Register an in-memory or dynamically loaded plugin with the PluginManager."""
        if pack_info is None:
            info_attr = getattr(plugin, "PACK_INFO", None) or getattr(plugin, "pack_info", None)
            if isinstance(info_attr, PackInfo):
                pack_info = info_attr
            else:
                raw_name = getattr(plugin, "name", type(plugin).__name__.lower())
                tier = str(getattr(plugin, "tier", "public"))
                private_q = bool(getattr(plugin, "private_quarantined", tier == "private"))
                allow_pub = (
                    False
                    if tier == "private"
                    else bool(getattr(plugin, "allow_public_release", not private_q))
                )
                pack_info = PackInfo(
                    name=str(raw_name).replace("_", "-"),
                    version=str(getattr(plugin, "version", "0.1.0")),
                    protocol=str(
                        getattr(plugin, "pack_protocol", self.config.identity.pack_protocol)
                    ),
                    tier=tier,
                    path=None,
                    private_quarantined=private_q,
                    allow_public_release=allow_pub,
                    source="manual",
                )

        if pack_info.protocol not in set(self.accepted_protocols):
            raise ValueError(
                f"Pack {pack_info.name!r} uses unsupported protocol {pack_info.protocol!r}; "
                f"accepted: {list(self.accepted_protocols)}"
            )

        self._packs[pack_info.name] = pack_info
        self.pack_states.setdefault(pack_info.name, "active")
        if not self.pm.is_registered(plugin):
            existing = self.pm.get_plugin(pack_info.name)
            if existing is None:
                self.pm.register(plugin, name=pack_info.name)
            else:
                self.pm.register(plugin)
        return pack_info

    def list_packs(self) -> list[PackInfo]:
        """Return all discovered packs sorted deterministically by (tier, name)."""
        tier_order = {"battery": 0, "public": 1, "private": 2}
        return sorted(
            self._packs.values(),
            key=lambda p: (tier_order.get(p.tier, 99), p.name),
        )

    def get_pack(self, name: str) -> PackInfo | None:
        """Look up a discovered pack by name."""
        return self._packs.get(name)

    def list_by_tier(self, tier: str) -> list[PackInfo]:
        """Return discovered packs matching a specific tier ('battery' | 'public' | 'private')."""
        return [pack for pack in self.list_packs() if pack.tier == tier]

    def list_pack_states(self) -> dict[str, str]:
        """Return deterministic map of discovered pack/plugin names to active|suspended|ignored."""
        return {name: self.pack_states[name] for name in sorted(self.pack_states)}

    def call_hook(self, hook_name: str, **kwargs: Any) -> list[Any]:
        """Invoke a named HarnessPackSpec hook across all registered plugins."""
        hook_fn: Callable[..., list[Any]] = getattr(self.pm.hook, hook_name)
        return list(hook_fn(**kwargs))


class LazyPackRegistry(PackRegistry):
    """PackRegistry subclass that defers entry-point and directory pack discovery until first use."""

    def __init__(
        self,
        config: TqrConfig | None = None,
        *,
        verify_lock: bool = True,
        include_disabled: bool = False,
    ) -> None:
        self._lazy_ready: bool = False
        self._discovered: bool = False
        self._defer_cli_registration: bool = True
        self._lazy_pm: Any | None = None
        self._lazy_pack_states: dict[str, str] = {}
        self._lazy_load_errors: list[str] = []
        super().__init__(
            config=config,
            pm=object(),
            verify_lock=verify_lock,
            include_disabled=include_disabled,
        )
        self._lazy_pm = None
        self._lazy_ready = True

    def _ensure_discovered(self) -> None:
        if self._discovered:
            return
        self._discovered = True
        self._defer_cli_registration = False
        if self._lazy_pm is None:
            self._lazy_pm = create_plugin_manager()
        self._discover_entry_points()
        self._discover_search_paths()

    @property
    def pm(self) -> Any:
        if self._lazy_ready:
            self._ensure_discovered()
        if self._lazy_pm is None:
            self._lazy_pm = create_plugin_manager()
        return self._lazy_pm

    @pm.setter
    def pm(self, value: Any) -> None:
        self._lazy_pm = value

    @property
    def pack_states(self) -> dict[str, str]:
        if self._lazy_ready:
            self._ensure_discovered()
        return self._lazy_pack_states

    @pack_states.setter
    def pack_states(self, value: dict[str, str]) -> None:
        self._lazy_pack_states = value

    @property
    def load_errors(self) -> list[str]:
        if self._lazy_ready:
            self._ensure_discovered()
        return self._lazy_load_errors

    @load_errors.setter
    def load_errors(self, value: list[str]) -> None:
        self._lazy_load_errors = value

    def register_plugin(
        self,
        plugin: Any,
        pack_info: PackInfo | None = None,
    ) -> PackInfo:
        self._ensure_discovered()
        return super().register_plugin(plugin, pack_info=pack_info)

    def list_packs(self) -> list[PackInfo]:
        self._ensure_discovered()
        return super().list_packs()

    def get_pack(self, name: str) -> PackInfo | None:
        self._ensure_discovered()
        return super().get_pack(name)

    def list_by_tier(self, tier: str) -> list[PackInfo]:
        self._ensure_discovered()
        return super().list_by_tier(tier)

    def list_pack_states(self) -> dict[str, str]:
        self._ensure_discovered()
        return super().list_pack_states()

    def call_hook(self, hook_name: str, **kwargs: Any) -> list[Any]:
        self._ensure_discovered()
        return super().call_hook(hook_name, **kwargs)
