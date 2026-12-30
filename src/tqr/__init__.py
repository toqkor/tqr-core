"""TQR Core: White-label zero-domain AI agent harness microkernel."""

from __future__ import annotations

import importlib
from typing import Any

__version__ = "2.5.1"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "BrandProfile": ("tqr.identity", "BrandProfile"),
    "load_brand_profile": ("tqr.identity", "load_brand_profile"),
    "validate_slug": ("tqr.identity", "validate_slug"),
    "TqrConfig": ("tqr.config", "TqrConfig"),
    "load_config": ("tqr.config", "load_config"),
    "validate_config_dir": ("tqr.config", "validate_config_dir"),
    "HarnessPackSpec": ("tqr.sdk.hookspecs", "HarnessPackSpec"),
    "PackInfo": ("tqr.sdk.pack_manifest", "PackInfo"),
    "PackRegistry": ("tqr.sdk.registry", "PackRegistry"),
    "get_kernel": ("tqr.kernel", "get_kernel"),
}

__all__ = [
    "BrandProfile",
    "HarnessPackSpec",
    "PackInfo",
    "PackRegistry",
    "TqrConfig",
    "__version__",
    "get_kernel",
    "load_brand_profile",
    "load_config",
    "validate_config_dir",
    "validate_slug",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = importlib.import_module(module_name)
    return getattr(module, attr_name)
