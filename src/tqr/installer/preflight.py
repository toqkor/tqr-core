"""Cross-platform OS detection and pre-flight guards for Linux, WSL2, and macOS."""

from __future__ import annotations

import platform as py_platform
import re
import shutil
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from tqr.installer.presets import SLUG_RE
from tqr.kernel import is_rust_available

DRVFS_RE = re.compile(r"^/mnt/[a-zA-Z](?:/|$)")

HOT_STATE_PATH_KEYS: tuple[str, ...] = (
    "umbrella_src_dir",
    "core_dir",
    "genesis_dir",
    "packs_dir",
    "packs_root_dir",
    "config_dir",
    "profiles_dir",
    "data_dir",
    "plugins_dir",
    "skills_dir",
    "rules_dir",
    "workflows_dir",
    "indexes_dir",
    "state_dir",
    "logs_dir",
    "cache_dir",
    "default_pack_install_dir",
)

COLD_ARCHIVE_KEYS: tuple[str, ...] = (
    "vaults_dir",
    "data_vault_dir",
)

SUPPORTED_OS = frozenset({"linux", "wsl2", "macos"})


@dataclass(frozen=True)
class PlatformInfo:
    """Detected host platform metadata driving pre-flight guards and defaults."""

    os_name: str
    arch: str
    python_version: tuple[int, int, int]
    has_git: bool
    has_cargo: bool
    kernel_mode: Literal["rust", "python-fallback"]
    secrets_backend: Literal["env_file_0600", "macos_keychain", "libsecret"]
    case_insensitive_fs: bool
    systemd_available: bool
    raw_system: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize platform info into a JSON-safe dictionary."""
        return {
            "os_name": self.os_name,
            "arch": self.arch,
            "python_version": ".".join(str(part) for part in self.python_version),
            "has_git": self.has_git,
            "has_cargo": self.has_cargo,
            "kernel_mode": self.kernel_mode,
            "secrets_backend": self.secrets_backend,
            "case_insensitive_fs": self.case_insensitive_fs,
            "systemd_available": self.systemd_available,
            "raw_system": self.raw_system,
        }


def _normalize_arch(raw_machine: str) -> str:
    lowered = raw_machine.strip().lower()
    if lowered in ("amd64", "x86_64"):
        return "x86_64"
    if lowered in ("arm64", "aarch64"):
        return "aarch64"
    return lowered or "unknown"


def detect_platform(
    *,
    proc_version_path: Path | None = None,
    system_override: str | None = None,
    machine_override: str | None = None,
    python_version_override: tuple[int, int, int] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    rust_available_override: bool | None = None,
) -> PlatformInfo:
    """Detect Linux, WSL2, or macOS along with toolchain and secrets capabilities."""
    raw_system = system_override if system_override is not None else py_platform.system()
    machine = machine_override if machine_override is not None else py_platform.machine()
    which = which_fn or shutil.which
    py_ver = (
        python_version_override
        if python_version_override is not None
        else (sys.version_info.major, sys.version_info.minor, sys.version_info.micro)
    )

    sys_lower = raw_system.strip().lower()
    if sys_lower == "darwin":
        os_name = "macos"
    elif sys_lower == "linux":
        pv_path = proc_version_path if proc_version_path is not None else Path("/proc/version")
        is_wsl = False
        if pv_path.exists():
            try:
                is_wsl = "microsoft" in pv_path.read_text(encoding="utf-8", errors="ignore").lower()
            except OSError:
                is_wsl = False
        os_name = "wsl2" if is_wsl else "linux"
    else:
        os_name = sys_lower or "unknown"

    has_git = which("git") is not None
    has_cargo = which("cargo") is not None
    if rust_available_override is not None:
        rust_ready = bool(rust_available_override)
    else:
        rust_ready = is_rust_available() and (which_fn is None or has_cargo)
    kernel_mode: Literal["rust", "python-fallback"] = "rust" if rust_ready else "python-fallback"

    if os_name == "macos":
        secrets_backend: Literal["env_file_0600", "macos_keychain", "libsecret"] = (
            "macos_keychain" if which("security") is not None else "env_file_0600"
        )
        case_insensitive = True
        systemd_available = False
    elif os_name == "wsl2":
        secrets_backend = "env_file_0600"
        case_insensitive = False
        systemd_available = which("systemctl") is not None and Path("/run/systemd/system").exists()
    else:
        secrets_backend = "env_file_0600"
        case_insensitive = False
        systemd_available = which("systemctl") is not None and Path("/run/systemd/system").exists()

    return PlatformInfo(
        os_name=os_name,
        arch=_normalize_arch(machine),
        python_version=py_ver,
        has_git=has_git,
        has_cargo=has_cargo,
        kernel_mode=kernel_mode,
        secrets_backend=secrets_backend,
        case_insensitive_fs=case_insensitive,
        systemd_available=systemd_available,
        raw_system=raw_system,
    )


def is_drvfs_path(path: str | Path) -> bool:
    """Return True if path resides on a WSL2 Windows DrvFS mount (/mnt/<drive>/...)."""
    return bool(DRVFS_RE.match(str(path)))


def validate_wsl2_paths(paths: Mapping[str, Any]) -> list[str]:
    """Block hot-state paths targeting WSL2 /mnt/<drive>/ while permitting cold vaults."""
    errors: list[str] = []
    for key in HOT_STATE_PATH_KEYS:
        val = paths.get(key)
        if isinstance(val, (str, Path)) and is_drvfs_path(val):
            errors.append(
                f"WSL2 hot-state guard blocked DrvFS path for '{key}': {val}. "
                "Keep hot state on native Linux ext4; /mnt/<drive> is allowed only for cold vaults."
            )
    search_paths = paths.get("packs_search_paths", [])
    if isinstance(search_paths, (list, tuple)):
        for item in search_paths:
            if isinstance(item, (str, Path)) and is_drvfs_path(item):
                errors.append(
                    f"WSL2 hot-state guard blocked DrvFS path in packs_search_paths: {item}."
                )
    return errors


def validate_no_double_nesting(slug: str, paths: Mapping[str, Any]) -> list[str]:
    """Ensure flat single-level XDG paths contain zero /<slug>/<slug> double nesting."""
    errors: list[str] = []
    double_re = re.compile(rf"/{re.escape(slug)}/{re.escape(slug)}(?:/|$)")
    for key in ("config_dir", "data_dir", "state_dir", "cache_dir"):
        val = paths.get(key)
        if isinstance(val, (str, Path)) and double_re.search(str(val)):
            errors.append(
                f"Flat-XDG violation: '{key}' has redundant double nesting ({val})."
            )
    return errors


def validate_macos_apfs(
    slug: str | None,
    paths: Mapping[str, Any],
    *,
    existing_entries: Iterable[str] | None = None,
) -> list[str]:
    """Enforce macOS flat-XDG rules, no /etc mutations, and APFS case-collision checks."""
    errors: list[str] = []
    if slug is not None:
        if slug != slug.lower():
            errors.append(
                f"macOS APFS guard requires canonical lowercase slug; got '{slug}'."
            )
        if existing_entries is not None:
            for entry in existing_entries:
                if entry != slug and entry.lower() == slug.lower():
                    errors.append(
                        f"macOS APFS case-insensitive collision detected: '{entry}' vs '{slug}'."
                    )

    for key, val in paths.items():
        items = val if isinstance(val, (list, tuple)) else [val]
        for item in items:
            if not isinstance(item, (str, Path)):
                continue
            item_str = str(item)
            if item_str == "/etc" or item_str.startswith("/etc/"):
                errors.append(
                    f"macOS guard prohibits mutating /etc for '{key}': {item_str}."
                )
            p = Path(item_str)
            parent = p.parent
            if slug and p.name.lower() == slug.lower() and parent.exists() and parent.is_dir():
                try:
                    for sibling in parent.iterdir():
                        if sibling.name != p.name and sibling.name.lower() == p.name.lower():
                            errors.append(
                                f"macOS APFS collision in {parent}: "
                                f"existing '{sibling.name}' conflicts with '{p.name}'."
                            )
                except OSError:
                    pass
    return errors


def preflight_check(
    platform: PlatformInfo,
    paths: Mapping[str, Any],
    *,
    slug: str | None = None,
    existing_entries: Iterable[str] | None = None,
) -> list[str]:
    """Run all platform and path pre-flight guards, returning a list of blocking errors."""
    errors: list[str] = []

    if platform.os_name not in SUPPORTED_OS:
        errors.append(
            f"Unsupported platform '{platform.os_name}'. Supported platforms: linux, wsl2, macos."
        )

    if platform.python_version < (3, 11, 0):
        ver_str = ".".join(str(x) for x in platform.python_version)
        errors.append(f"Python >= 3.11 is required; detected {ver_str}.")

    if slug is not None:
        if not SLUG_RE.match(slug):
            errors.append(
                f"Invalid slug '{slug}'. Must match lowercase ^[a-z][a-z0-9-]{{1,23}}$."
            )
        else:
            errors.extend(validate_no_double_nesting(slug, paths))

    for key, val in paths.items():
        if key == "packs_search_paths" and isinstance(val, (list, tuple)):
            for entry in val:
                if not str(entry).startswith("/"):
                    errors.append(f"Path in packs_search_paths must be absolute: {entry}")
        elif isinstance(val, (str, Path)) and str(val) and not str(val).startswith("/"):
            errors.append(f"Configured path '{key}' must be absolute: {val}")

    if platform.os_name == "wsl2":
        errors.extend(validate_wsl2_paths(paths))

    if platform.os_name == "macos" or platform.case_insensitive_fs:
        errors.extend(validate_macos_apfs(slug, paths, existing_entries=existing_entries))

    return errors
