"""Domain-agnostic CLI microkernel package (`tqr`)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tqr.cli.main import CORE_COMMANDS, build_parser, main

__all__ = [
    "CORE_COMMANDS",
    "build_parser",
    "main",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from tqr.cli import main as _main_mod

        return getattr(_main_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
