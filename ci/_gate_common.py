#!/usr/bin/env python3
"""Shared pure-stdlib helpers for umbrella CI gates in `ci/`."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


def umbrella_root() -> Path:
    """Resolve the umbrella workspace root relative to `ci/_gate_common.py`."""
    return Path(__file__).resolve().parents[1]


def default_tqr_bin() -> Path:
    """Locate the installed `tqr` CLI executable without hardcoding personal paths."""
    local_candidate = Path.home() / ".local" / "bin" / "tqr"
    if local_candidate.is_file():
        return local_candidate
    discovered = shutil.which("tqr")
    if discovered:
        return Path(discovered)
    return local_candidate


def clean_env(
    extra_pythonpath: Sequence[Path] | None = None,
    *,
    extra_vars: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a deterministic sanitized subprocess environment."""
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_vars:
        env.update(extra_vars)
    if extra_pythonpath:
        joined = ":".join(str(p) for p in extra_pythonpath if p.is_dir())
        if joined:
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{joined}:{existing}" if existing else joined
    return env


def run_json_subprocess(
    cmd: list[str],
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    timeout: float = 180.0,
    label: str = "",
) -> dict[str, Any]:
    """Run a subprocess safely (`shell=False`, `stdin=DEVNULL`) and parse JSON stdout."""
    t0 = time.perf_counter()
    resolved_env = dict(env) if env is not None else clean_env(extra_vars={"PYTHONUNBUFFERED": "1"})
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=resolved_env,
            cwd=str(cwd) if cwd is not None else None,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "step": label,
            "ok": False,
            "returncode": -9,
            "elapsed_ms": elapsed_ms,
            "parsed": None,
            "report": {},
            "stderr": f"Timed out after {timeout}s: {exc}",
            "stderr_tail": f"Timed out after {timeout}s: {exc}",
            "stdout_tail": "",
        }
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    parsed: dict[str, Any] | None = None
    out = proc.stdout.strip()
    if out:
        try:
            loaded = json.loads(out)
            if isinstance(loaded, dict):
                parsed = loaded
        except json.JSONDecodeError:
            parsed = None
    return {
        "step": label,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "parsed": parsed,
        "report": parsed if parsed is not None else ({"raw_stdout": out[-600:]} if out else {}),
        "stderr": proc.stderr.strip()[:500],
        "stderr_tail": proc.stderr.strip()[-600:] if proc.returncode != 0 else "",
        "stdout_tail": out[-600:] if parsed is None else "",
    }


def parse_fleet_repos(fleet_yaml: Path) -> list[str]:
    """Parse `metadata.repos` items from an OFS fleet YAML file using pure stdlib."""
    if not fleet_yaml.is_file():
        return []
    repos: list[str] = []
    in_repos = False
    repos_indent = -1
    for raw_line in fleet_yaml.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if re.match(r"^repos\s*:\s*$", stripped):
            in_repos = True
            repos_indent = indent
            continue
        if in_repos:
            if indent <= repos_indent:
                in_repos = False
                continue
            if stripped.startswith("- "):
                item = stripped[2:].strip().strip("\"'")
                if item:
                    repos.append(item)
    return repos


def collect_ecosystem_repos(
    root: Path,
) -> tuple[list[tuple[str, str, Path]], list[tuple[str, str, Path]]]:
    """Enumerate all 27 public repositories and 10 private repositories deterministically."""
    packs_root = root / "tqr-packs"
    public_repos: list[tuple[str, str, Path]] = [
        ("core", "tqr-core", root / "tqr-core"),
        ("genesis", "tqr-genesis", root / "tqr-genesis"),
        ("maintenance", "tqr-maintenance", root / "tqr-maintenance"),
    ]
    for tier in ("batteries", "public"):
        tier_dir = packs_root / tier
        if tier_dir.is_dir():
            for child in sorted(tier_dir.iterdir()):
                if child.is_dir():
                    public_repos.append((tier, child.name, child))

    private_repos: list[tuple[str, str, Path]] = []
    private_dir = packs_root / "private"
    if private_dir.is_dir():
        for child in sorted(private_dir.iterdir()):
            if child.is_dir():
                private_repos.append(("private", child.name, child))

    return public_repos, private_repos
