#!/usr/bin/env python3
"""Standalone Python 3.11+ zero-dependency bootstrap entrypoint for TQR.

Runs identically on Linux, WSL2, and macOS in interactive TUI mode or headless
`--non-interactive --preset <file.toml>` mode, honoring `--dry-run` and
`--no-modify-path` / `<SLUG>_NO_MODIFY_PATH=1`.
"""

from __future__ import annotations

import sys
from pathlib import Path


def _bootstrap_src_path() -> None:
    repo_root = Path(__file__).resolve().parent
    src_dir = repo_root / "src"
    if src_dir.is_dir():
        src_str = str(src_dir)
        if src_str not in sys.path:
            sys.path.insert(0, src_str)


def main(argv: list[str] | None = None) -> int:
    """Execute the 7-step white-label installer using pure Python 3.11+ stdlib."""
    _bootstrap_src_path()
    from tqr.installer.wizard import run_installer

    return run_installer(argv)


if __name__ == "__main__":
    raise SystemExit(main())
