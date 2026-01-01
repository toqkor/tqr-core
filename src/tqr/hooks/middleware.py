"""Zero-domain lifecycle hook v2 middleware pipeline (18 capabilities + pack extensions)."""

from __future__ import annotations

import ast
import contextlib
import fnmatch
import importlib
import json
import os
import posixpath
import re
import shlex
import tempfile
import time
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from tqr.config import TqrConfig
from tqr.config import utc_now_z as _utc_now_z
from tqr.protocols.gate0 import Gate0Violation, scan_text
from tqr.sdk.bridges import (
    collect_command_advisor,
    collect_gate0_rules,
    collect_palace_wings,
    collect_posttool_verifiers,
    collect_pretool_middleware,
    collect_security_profiles,
    collect_skill_chains,
)
from tqr.sdk.registry import PackRegistry
from tqr.sdk.schemas import (
    CommandAdvisorEntry,
    PostToolVerifierSpec,
    PreToolMiddlewareSpec,
)

_fcntl: Any
try:
    import fcntl as _fcntl_mod

    _fcntl = _fcntl_mod
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

HOOK_V2_CAPABILITIES: tuple[str, ...] = (
    "jit_siglum_router",
    "skill_chain_planner",
    "quota_compute_advisor",
    "exec_compact_hint",
    "inline_python_c_guard",
    "read_file_window_guard",
    "flash_subagent_downshift",
    "bernstein_write_lock",
    "sandbox_colab_guard",
    "gate0_and_pack_rules",
    "polyglot_posttool_verifiers",
    "failure_streak_5whys",
    "kaizen_recovery_hint",
    "task_completed_gate",
    "teammate_idle_gate",
    "subagent_depth_guard",
    "precompact_checkpoint",
    "stop_unverified_latch",
)

DEFAULT_BERNSTEIN_TTL_SECONDS: float = 15.0
READ_FILE_WINDOW_THRESHOLD_BYTES: int = 48 * 1024
MAX_SUBAGENT_DEPTH: int = 2
FAILURE_STREAK_THRESHOLD: int = 3

_PROMPT_PROSE_EVENTS: frozenset[str] = frozenset({"UserPromptSubmit", "PreInvocation"})
_HARD_LEAK_RULE_IDS: frozenset[str] = frozenset(
    {"RULE_07_SECRET_LEAK", "CWE_1333_TROJAN_BIDI"}
)
_CODE_ONLY_RULE_FRAGMENTS: tuple[str, ...] = (
    "CWE_78",
    "CWE_79",
    "SHELL_INJECTION",
    "SHELL_TRUE",
    "SHELL_MODE",
    "DOM_XSS",
    "RULE_13_NO_LOCALHOST",
)
_AGY_HOST_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {
        "hookEventName",
        "hook_event_name",
        "event",
        "conversationId",
        "sessionId",
        "session_id",
        "timestamp",
        "cwd",
        "workspacePaths",
        "transcriptPath",
        "artifactDirectoryPath",
        "modelName",
        "stepIdx",
        "invocationNum",
        "initialNumSteps",
        "executionNum",
        "terminationReason",
        "fullyIdle",
        "continuationActive",
        "lastUserInput",
    }
)
_FILE_LOCATION_KEYS: frozenset[str] = frozenset(
    {
        "Path",
        "path",
        "file_path",
        "TargetFile",
        "AbsolutePath",
        "target",
        "filename",
        "write_paths",
        "write_set",
        "paths",
        "files",
    }
)
_NON_PUBLIC_ASSET_EXTS: tuple[str, ...] = (
    ".md",
    ".py",
    ".pyi",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
    ".txt",
    ".rst",
    ".lock",
    ".rs",
    ".sh",
    ".env",
)
_WEB_DEPLOY_ASSET_EXTS: tuple[str, ...] = (
    ".html",
    ".htm",
    ".css",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".tsx",
    ".svg",
    ".php",
)
_WEB_DEPLOY_DIR_MARKERS: tuple[str, ...] = (
    "/public/",
    "/static/",
    "/www/",
    "/site/",
    "/dist/",
    "public/",
    "static/",
    "www/",
    "site/",
    "dist/",
)
_DOC_OR_TEST_EXTS: frozenset[str] = frozenset(
    {".md", ".txt", ".rst", ".json", ".toml", ".yaml", ".yml"}
)
_DOC_OR_TEST_BASENAME_MARKERS: tuple[str, ...] = (
    "gate0",
    "opsec",
    "sanitizer",
    "publish_audit",
)
_DOC_OR_TEST_DIR_SEGMENTS: frozenset[str] = frozenset({"tests", "test", "__tests__", "brain"})
_PLUGIN_MD_DIR_SEGMENTS: frozenset[str] = frozenset({"skills", "rules", "agents"})
_MUTATING_TOOLS: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "edit",
        "multiedit",
        "delete_file",
        "move_file",
        "notebookedit",
    }
)
_READ_TOOLS: frozenset[str] = frozenset({"read_file", "view_file", "read", "get_file"})
_ORCHESTRATION_TOOLS: frozenset[str] = frozenset(
    {
        "swarm",
        "invoke_subagent",
        "subagent",
        "agent",
        "task",
        "send_message",
        "update_steps",
        "manage_task",
        "manage_subagents",
        "post_message",
        "read_board",
        "swarm_wait",
        "schedule",
    }
)
_COMMAND_TOOLS: frozenset[str] = frozenset({"run_command", "bash", "shell", "exec", "terminal"})
_SUBAGENT_TOOLS: frozenset[str] = frozenset(
    {"invoke_subagent", "subagent", "agent", "task", "swarm"}
)
_RULE_SCOPING_KEYS: frozenset[str] = frozenset(
    {
        "applies_to_tools",
        "mcp_tool_prefixes",
        "command_patterns",
        "target_path_globs",
        "exclude_path_globs",
    }
)
_FAST_MODEL_HINTS: tuple[str, ...] = ("flash", "haiku", "mini", "fast", "lite", "small")
_SIGLUM_RE = re.compile(r"(?:^|\s)(?:(?:domain|pack|siglum):|@|#)([a-z][a-z0-9_-]{1,31})\b")
_PYTHON_C_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:[\w./-]*python(?:3(?:\.\d+)?)?)\s+(?:-[A-Za-z]*\s+)*-c\s+(?P<code>.+)",
    re.DOTALL,
)
_INLINE_RE_FRAG_RE = re.compile(r"\b(?:import\s+re|re\.(?:compile|sub|search|match|findall))\b")
_LOCAL_SAFE_CMD_RE = re.compile(
    r"^\s*(?:ls|pwd|echo|cat|head|tail|wc|rg|grep|git\s+(?:status|diff|log|branch))\b"
)
_REMOTE_COMPUTE_RE = re.compile(r"\b(?:colab|remote[_-]?gpu|tpu[_-]?vm|notebook[_-]?upload)\b", re.IGNORECASE)
_PRIVATE_UPLOAD_RE = re.compile(r"(?:secrets/|credentials\.env|\.env\b|private/|id_rsa|\.pem\b)", re.IGNORECASE)
_VERBOSE_CMD_RULES: tuple[tuple[re.Pattern[str], re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bpytest\b"),
        re.compile(r"(?:\s-q\b|\s--quiet\b|\s--tb=)"),
        "Add `-q --tb=short` to pytest to keep test output compact.",
    ),
    (
        re.compile(r"\bgit\s+log\b"),
        re.compile(r"(?:\s-n\s*\d+|\s-\d+\b|\s--max-count|\s--oneline)"),
        "Bound `git log` with `-n 20 --oneline` to avoid flooding context.",
    ),
    (
        re.compile(r"\bfind\s+/"),
        re.compile(r"\s-maxdepth\s+\d+"),
        "Add `-maxdepth` or prefer bounded `rg --files` over unbounded root `find`.",
    ),
)
_RECOVERY_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"ModuleNotFoundError|ImportError", re.IGNORECASE),
        "Verify active virtual environment, editable install, or PYTHONPATH.",
    ),
    (
        re.compile(r"PermissionError|EACCES|Operation not permitted", re.IGNORECASE),
        "Check file permissions, sandbox boundaries, or read-only directory guards.",
    ),
    (
        re.compile(r"FileNotFoundError|No such file or directory", re.IGNORECASE),
        "Verify exact path existence before retrying; avoid guessing nested paths.",
    ),
    (
        re.compile(r"SyntaxError|IndentationError|JSONDecodeError|TOMLDecodeError", re.IGNORECASE),
        "Inspect the reported line number and validate syntax before re-running.",
    ),
    (
        re.compile(r"TimeoutError|timed out|403\b|ConnectionRefused", re.IGNORECASE),
        "Confirm explicit timeout, loopback host availability, or browser-style HTTP headers.",
    ),
)


@dataclass(slots=True)
class MiddlewareContext:
    """Shared read/write context flowing across the hook v2 capability pipeline."""

    event_name: str
    payload: dict[str, Any]
    config: TqrConfig
    registry: PackRegistry
    fail_closed: bool = False
    now_ts: float = field(default_factory=time.time)
    violations: list[dict[str, Any]] = field(default_factory=list)
    advisories: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    triggered: list[str] = field(default_factory=list)
    dynamic_rules_count: int = 0

    def add_violation(
        self,
        *,
        capability: str,
        rule_id: str,
        message: str,
        line: int | None = None,
        severity: str = "HIGH",
    ) -> None:
        self.violations.append(
            {
                "rule_id": rule_id,
                "message": message,
                "line": line,
                "severity": severity,
                "capability": capability,
            }
        )
        self._mark_triggered(capability)

    def add_advisory(
        self,
        *,
        capability: str,
        message: str,
        severity: str = "info",
    ) -> None:
        self.advisories.append(
            {
                "capability": capability,
                "message": message,
                "severity": severity,
            }
        )
        self._mark_triggered(capability)

    def _mark_triggered(self, capability: str) -> None:
        if capability not in self.triggered:
            self.triggered.append(capability)


@dataclass(slots=True)
class MiddlewareResult:
    """Aggregated outcome emitted by `run_middleware_pipeline`."""

    violations: list[dict[str, Any]]
    advisories: list[dict[str, Any]]
    warnings: list[str]
    capabilities_triggered: list[str]
    dynamic_rules_count: int


# ---------------------------------------------------------------------------
# Pure Helpers
# ---------------------------------------------------------------------------


_PYTHON_CMD_RE = re.compile(r"\bpython(?:3(?:\.\d+)?)?\b")


@lru_cache(maxsize=256)
def _compile_cmd_pattern(raw_pat: str) -> re.Pattern[str] | None:
    try:
        return re.compile(raw_pat, re.IGNORECASE)
    except re.error:
        return None


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        raw = json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _is_readonly_search_command(cmd: str) -> bool:
    """Return True strictly for simple unchained read-only grep/rg search invocations."""
    stripped = cmd.strip()
    if not stripped:
        return False

    in_single = False
    in_double = False
    escaped = False
    n = len(stripped)
    i = 0
    while i < n:
        ch = stripped[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and (
            ch == "`" or (ch == "$" and i + 1 < n and stripped[i + 1] == "(")
        ):
            return False
        if not in_single and not in_double and ch in {";", "|", "&", ">", "<", "\n", "\r"}:
            return False
        i += 1

    if in_single or in_double or escaped:
        return False

    try:
        argv = shlex.split(stripped, posix=True)
    except ValueError:
        return False
    if not argv:
        return False

    exe = posixpath.basename(argv[0])
    if exe not in {"grep", "egrep", "fgrep", "rg", "ripgrep"}:
        return False

    return all(not (arg == "--pre" or arg.startswith("--pre=")) for arg in argv[1:])


def normalize_lock_path(raw_path: str) -> str:
    """Normalize a file or directory path into canonical POSIX form for overlap checks."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    if norm == ".":
        return ""
    if norm.startswith("./"):
        norm = norm[2:]
    return norm.rstrip("/") if norm != "/" else "/"


def paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True when two paths are identical OR one is an ancestor directory of the other."""
    na = normalize_lock_path(path_a)
    nb = normalize_lock_path(path_b)
    if not na or not nb:
        return False
    if na == nb or na == "/" or nb == "/":
        return True
    return na.startswith(f"{nb}/") or nb.startswith(f"{na}/")


def _tool_name(payload: Mapping[str, Any]) -> str:
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, Mapping):
        tc_name = tool_call.get("name")
        if isinstance(tc_name, str) and tc_name.strip():
            return tc_name.strip().lower()
    return str(
        payload.get("toolName") or payload.get("tool_name") or payload.get("tool") or ""
    ).strip().lower()


def _tool_input(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, Mapping):
        tc_args = tool_call.get("args")
        if isinstance(tc_args, Mapping):
            return tc_args
    raw_camel = payload.get("toolInput")
    if isinstance(raw_camel, Mapping):
        return raw_camel
    raw = payload.get("tool_input")
    return raw if isinstance(raw, Mapping) else {}


def _extract_command_text(payload: Mapping[str, Any]) -> str:
    t_in = _tool_input(payload)
    for source in (t_in, payload):
        for key in ("command", "CommandLine", "cmd"):
            val = source.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _extract_prompt_text(payload: Mapping[str, Any]) -> str:
    for key in ("lastUserInput", "prompt", "user_prompt", "query", "message", "text"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_target_paths(payload: Mapping[str, Any]) -> list[str]:
    t_in = _tool_input(payload)
    paths: list[str] = []
    for source in (t_in, payload):
        for list_key in ("write_paths", "write_set", "paths", "files"):
            raw_list = source.get(list_key)
            if isinstance(raw_list, (list, tuple)):
                for item in raw_list:
                    if isinstance(item, str) and item.strip():
                        paths.append(item.strip())
        for single_key in (
            "path",
            "Path",
            "AbsolutePath",
            "file_path",
            "TargetFile",
            "target",
            "filename",
        ):
            val = source.get(single_key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
    return list(dict.fromkeys(paths))


def _has_nested_tool_input(payload: Mapping[str, Any]) -> bool:
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, Mapping) and isinstance(tool_call.get("args"), Mapping):
        return True
    return isinstance(payload.get("toolInput"), Mapping) or isinstance(
        payload.get("tool_input"), Mapping
    )


def _extract_mcp_tool_name(payload: Mapping[str, Any]) -> str:
    t_name = _tool_name(payload)
    if t_name.startswith("mcp__"):
        return t_name.split("__")[-1].strip().lower()
    t_in = _tool_input(payload)
    for src in (t_in, payload):
        for key in ("ToolName", "tool_name", "toolName", "tool", "name"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                cand = val.strip().lower()
                if cand != "call_mcp_tool":
                    return cand
    return ""


def _extract_inspectable_text(
    payload: Mapping[str, Any],
    *,
    event_name: str = "",
) -> str:
    """Extract content text while strictly isolating agy host envelope & file-location keys."""
    resolved_ev = (
        event_name
        or str(
            payload.get("hookEventName")
            or payload.get("hook_event_name")
            or payload.get("event")
            or ""
        )
    )
    is_tool_event = resolved_ev in {"PreToolUse", "PostToolUse", "PostToolUseFailure"} or (
        _has_nested_tool_input(payload) or bool(_tool_name(payload))
    )

    chunks: list[str] = []
    skip_keys = set(_AGY_HOST_ENVELOPE_FIELDS)
    if is_tool_event:
        skip_keys.update(_FILE_LOCATION_KEYS)
        skip_keys.update({"toolName", "tool_name", "tool", "ServerName", "ToolName", "agent_id", "worker_id"})

    def _walk(value: Any, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(value, str):
            if value:
                chunks.append(value)
        elif isinstance(value, Mapping):
            for key, item in value.items():
                if str(key) in skip_keys:
                    continue
                _walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _walk(item, depth + 1)

    if is_tool_event and _has_nested_tool_input(payload):
        _walk(_tool_input(payload))
    else:
        _walk(payload)
    return "\n".join(chunks)


def _matches_any_glob(paths: Iterable[str], globs: Iterable[str]) -> bool:
    patterns = [str(g).strip().lower() for g in globs if str(g).strip()]
    if not patterns:
        return False
    for raw_path in paths:
        norm = str(raw_path).strip().replace("\\", "/")
        if not norm:
            continue
        low_norm = norm.lower()
        rooted = low_norm if low_norm.startswith("/") else f"/{low_norm}"
        base = posixpath.basename(low_norm)
        for pat in patterns:
            if (
                fnmatch.fnmatchcase(low_norm, pat)
                or fnmatch.fnmatchcase(rooted, pat)
                or fnmatch.fnmatchcase(base, pat)
            ):
                return True
    return False


def _is_doc_or_test_target(target_paths: Iterable[str]) -> bool:
    paths = [p for p in target_paths if p]
    if not paths:
        return False
    for raw_path in paths:
        norm = raw_path.strip().replace("\\", "/").lower()
        if any(norm.endswith(ext) for ext in _DOC_OR_TEST_EXTS):
            continue
        base = posixpath.basename(norm)
        parts = [seg for seg in norm.split("/") if seg]
        if base.startswith("test_") or base.endswith("_test.py"):
            continue
        if any(marker in base for marker in _DOC_OR_TEST_BASENAME_MARKERS):
            continue
        if any(seg in _DOC_OR_TEST_DIR_SEGMENTS for seg in parts[:-1]):
            continue
        return False
    return True


def _targets_public_publish_asset(payload: Mapping[str, Any]) -> bool:
    """Return True ONLY for genuine public web-deploy targets, never docs/code/brain artifacts."""
    t_in = _tool_input(payload)
    for src in (payload, t_in):
        if src.get("public_asset") is True or src.get("allow_loopback") is False:
            return True

    candidate_paths: list[str] = list(_extract_target_paths(payload))
    for src in (t_in, payload):
        for key in ("publish_target", "asset"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                candidate_paths.append(val.strip())

    for raw_path in candidate_paths:
        lowered = raw_path.strip().lower().replace("\\", "/")
        if not lowered:
            continue
        if "/brain/" in lowered or "/.gemini/" in lowered or "/tests/" in lowered:
            continue
        if lowered.endswith(_NON_PUBLIC_ASSET_EXTS):
            continue
        if lowered.endswith(".wp.html"):
            return True
        if lowered.endswith(_WEB_DEPLOY_ASSET_EXTS) and any(
            marker in lowered for marker in _WEB_DEPLOY_DIR_MARKERS
        ):
            return True
    return False


def _matches_cmd_patterns(command_text: str, cmd_patterns: Any) -> bool:
    for raw_pat in cmd_patterns:
        compiled = _compile_cmd_pattern(str(raw_pat))
        if compiled is not None and compiled.search(command_text):
            return True
    return False


def _rule_applies_to_hook_context(
    rule: Any,
    *,
    event_name: str,
    tool_name: str,
    target_paths: list[str],
    command_text: str,
    mcp_tool_name: str,
) -> bool:
    """Evaluate optional declarative rule scoping keys during lifecycle hooks."""
    if not isinstance(rule, Mapping):
        return True
    if not any(k in rule and rule.get(k) for k in _RULE_SCOPING_KEYS):
        return True
    if event_name in _PROMPT_PROSE_EVENTS:
        return False

    applies_tools = rule.get("applies_to_tools")
    if applies_tools:
        allowed_tools = {str(t).strip().lower() for t in applies_tools if str(t).strip()}
        eff_tool = "call_mcp_tool" if tool_name.startswith("mcp__") else tool_name
        if not eff_tool or eff_tool not in allowed_tools:
            return False

    exclude_globs = rule.get("exclude_path_globs")
    if exclude_globs and target_paths and _matches_any_glob(target_paths, exclude_globs):
        return False

    mcp_prefixes = rule.get("mcp_tool_prefixes")
    cmd_patterns = rule.get("command_patterns")
    path_globs = rule.get("target_path_globs")

    if tool_name == "call_mcp_tool" or tool_name.startswith("mcp__"):
        if mcp_prefixes:
            prefixes = [str(p).strip().lower() for p in mcp_prefixes if str(p).strip()]
            return bool(mcp_tool_name and any(mcp_tool_name.startswith(p) for p in prefixes))
        return bool(applies_tools or not (cmd_patterns or path_globs))

    if tool_name in _COMMAND_TOOLS:
        if cmd_patterns:
            return _matches_cmd_patterns(command_text, cmd_patterns)
        return bool(applies_tools or not (mcp_prefixes or path_globs))

    if tool_name in _MUTATING_TOOLS or tool_name in _READ_TOOLS:
        if path_globs:
            return bool(target_paths and _matches_any_glob(target_paths, path_globs))
        return bool(applies_tools or not (mcp_prefixes or cmd_patterns))

    return not (mcp_prefixes or cmd_patterns or path_globs)


def _is_code_or_command_payload(payload: Mapping[str, Any]) -> bool:
    code_keys = {
        "toolCall",
        "toolName",
        "toolInput",
        "tool_name",
        "tool_input",
        "command",
        "file_path",
        "code",
        "code_diff",
    }
    return any(key in payload and payload[key] for key in code_keys)


def _is_code_only_violation(violation: Mapping[str, Any]) -> bool:
    rule_id = str(violation.get("rule_id", "")).upper()
    return any(frag in rule_id for frag in _CODE_ONLY_RULE_FRAGMENTS)


def _normalize_violation(item: Any, *, capability: str = "gate0_and_pack_rules") -> dict[str, Any]:
    if isinstance(item, Gate0Violation):
        return {
            "rule_id": item.rule_id,
            "message": item.message,
            "line": item.line,
            "severity": item.severity,
            "capability": capability,
        }
    if isinstance(item, Mapping):
        return {
            "rule_id": str(item.get("rule_id", "DYNAMIC_RULE")),
            "message": str(item.get("message", "Policy violation detected.")),
            "line": item.get("line"),
            "severity": str(item.get("severity", "HIGH")),
            "capability": str(item.get("capability", capability)),
        }
    return {
        "rule_id": str(getattr(item, "rule_id", "DYNAMIC_RULE")),
        "message": str(getattr(item, "message", str(item))),
        "line": getattr(item, "line", None),
        "severity": str(getattr(item, "severity", "HIGH")),
        "capability": capability,
    }


def _check_yaml_syntax(text: str) -> str | None:
    """Validate YAML syntax via PyYAML when available or a strict pure-stdlib fallback."""
    try:
        yaml_mod: Any = importlib.import_module("yaml")
        yaml_mod.safe_load(text)
        return None
    except ImportError:
        pass
    except Exception as exc:
        return str(exc)

    # Pure-stdlib structural syntax checks (python -S compatible).
    bracket_stack: list[str] = []
    pairs = {"[": "]", "{": "}"}
    closing = {"]", "}"}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
            continue
        if raw_line.startswith("\t") or "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip())]:
            return f"Tab character forbidden in YAML indentation at line {lineno}"
        in_single = False
        in_double = False
        escaped = False
        for ch in stripped:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_double:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                continue
            if in_single or in_double:
                continue
            if ch == "#":
                break
            if ch in pairs:
                bracket_stack.append(pairs[ch])
            elif ch in closing:
                if not bracket_stack or bracket_stack[-1] != ch:
                    return f"Unmatched closing bracket {ch!r} at line {lineno}"
                bracket_stack.pop()
        if in_single or in_double:
            return f"Unclosed quote in YAML at line {lineno}"
        if (
            not bracket_stack
            and not stripped.startswith("-")
            and ":" not in stripped
            and not raw_line.startswith(" ")
        ):
            return f"Invalid top-level YAML mapping syntax at line {lineno}: {stripped!r}"
    if bracket_stack:
        return f"Unclosed YAML flow collection (expected {bracket_stack[-1]!r})"
    return None


# ---------------------------------------------------------------------------
# 18 Built-in Zero-Domain Hook Capabilities
# ---------------------------------------------------------------------------


def _cap_jit_siglum_router(ctx: MiddlewareContext) -> None:
    """(1) Route explicit siglums (`@pack`, `domain:x`, `#wing`) to registered packs/wings."""
    if ctx.event_name not in {"PreInvocation", "UserPromptSubmit"}:
        return
    prompt = _extract_prompt_text(ctx.payload)
    if not prompt:
        return
    matches = [m.group(1).lower() for m in _SIGLUM_RE.finditer(prompt)]
    if not matches:
        return

    pack_names = {p.name.lower(): p.name for p in ctx.registry.list_packs()}
    wings = collect_palace_wings(ctx.registry)
    wing_ids = {
        str(w.get("id") or w.get("wing_id") or "").lower(): str(w.get("id") or w.get("wing_id") or "")
        for w in wings
        if isinstance(w, Mapping)
    }
    routed: list[str] = []
    for token in dict.fromkeys(matches):
        if token in pack_names:
            routed.append(f"pack:{pack_names[token]}")
        elif token in wing_ids:
            routed.append(f"wing:{wing_ids[token]}")
        else:
            routed.append(f"siglum:{token}")

    if routed:
        ctx.add_advisory(
            capability="jit_siglum_router",
            message=f"JIT siglum route resolved: {', '.join(routed[:8])}.",
        )


def _cap_skill_chain_planner(ctx: MiddlewareContext) -> None:
    """(2) Match prompt/request against pack-registered SkillChainSpec chains."""
    if ctx.event_name not in {"PreInvocation", "UserPromptSubmit"}:
        return
    prompt = _extract_prompt_text(ctx.payload).lower()
    requested = ctx.payload.get("requested_skills")
    chains = collect_skill_chains(ctx.registry)
    if not chains and not requested:
        return

    matched: list[str] = []
    for chain in chains:
        if any(kw.lower() in prompt for kw in chain.trigger_keywords if kw):
            steps = " -> ".join(chain.skills) if chain.skills else chain.chain_id
            matched.append(f"{chain.chain_id} [{chain.modality}]: {steps}")
    if not matched and isinstance(requested, list) and requested:
        matched.append("requested: " + " -> ".join(str(s) for s in requested))

    if matched:
        ctx.add_advisory(
            capability="skill_chain_planner",
            message="Planned skill chain(s): " + "; ".join(matched[:4]),
        )


def _cap_quota_compute_advisor(ctx: MiddlewareContext) -> None:
    """(3) Emit effort/compute tier advisories when quota, context, or VRAM is tight."""
    if ctx.event_name not in {"PreInvocation", "UserPromptSubmit", "PreToolUse"}:
        return
    hints: list[str] = []
    quota_pct = ctx.payload.get("remaining_quota_pct")
    if isinstance(quota_pct, (int, float)) and quota_pct <= 20.0:
        hints.append(f"Low quota ({quota_pct:.1f}% remaining): prefer fast/compact model tier.")

    ctx_pct = ctx.payload.get("context_usage_pct")
    if isinstance(ctx_pct, (int, float)) and ctx_pct >= 80.0:
        hints.append(f"High context usage ({ctx_pct:.1f}%): compact or delegate recon.")

    tok_rem = ctx.payload.get("token_budget_remaining")
    if isinstance(tok_rem, int) and tok_rem <= 4000:
        hints.append(f"Tight token budget ({tok_rem} left): keep tool responses minimal.")

    vram_gb = ctx.payload.get("local_vram_gb")
    workload = str(ctx.payload.get("compute_workload") or "").lower()
    if isinstance(vram_gb, (int, float)) and vram_gb <= 2.0 and workload in {"train", "llm", "heavy"}:
        hints.append(f"Local VRAM ({vram_gb}GB) insufficient for {workload!r}: route to remote GPU.")

    if hints:
        ctx.add_advisory(
            capability="quota_compute_advisor",
            message=" ".join(hints),
            severity="warning",
        )


def _cap_exec_compact_hint(ctx: MiddlewareContext) -> None:
    """(4) Advise compact flags or pack command-advisor replacements for noisy commands."""
    if ctx.event_name != "PreToolUse":
        return
    cmd = _extract_command_text(ctx.payload)
    if not cmd:
        return
    t_name = _tool_name(ctx.payload)
    if t_name and t_name not in _COMMAND_TOOLS:
        return

    hints: list[str] = []
    for cmd_re, compact_re, hint_msg in _VERBOSE_CMD_RULES:
        if cmd_re.search(cmd) and not compact_re.search(cmd):
            hints.append(hint_msg)

    advisors: list[CommandAdvisorEntry] = collect_command_advisor(ctx.registry)
    for entry in advisors:
        if entry.quarantined and entry.command and entry.command in cmd:
            repl = f" Use `{entry.replacement}` instead." if entry.replacement else ""
            hints.append(f"Quarantined command pattern `{entry.command_id}` detected.{repl}")

    if hints:
        ctx.add_advisory(
            capability="exec_compact_hint",
            message=" ".join(hints[:3]),
        )


def _cap_inline_python_c_guard(ctx: MiddlewareContext) -> None:
    """(5) Gate-0 Rule 10: block multiline/regex inline `python -c` invocations."""
    if ctx.event_name != "PreToolUse":
        return
    cmd = _extract_command_text(ctx.payload)
    if not cmd:
        return
    match = _PYTHON_C_RE.search(cmd)
    if match is None:
        return
    code_arg = match.group("code").strip()
    is_multiline = "\n" in code_arg or "\\n" in code_arg
    has_regex = bool(_INLINE_RE_FRAG_RE.search(code_arg))
    is_complex_chained = len(code_arg) > 160 and (";" in code_arg or "import " in code_arg)
    if is_multiline or has_regex or is_complex_chained:
        ctx.add_violation(
            capability="inline_python_c_guard",
            rule_id="RULE_10_INLINE_PYTHON_C",
            message=(
                "Inline multiline/regex `python -c` blocked by Gate-0 Rule 10; "
                "write a deterministic script under scratch/ and execute it instead."
            ),
            severity="HIGH",
        )


def _cap_read_file_window_guard(ctx: MiddlewareContext) -> None:
    """(6) Advise bounded line windows when reading files larger than 48KB."""
    if ctx.event_name != "PreToolUse":
        return
    t_name = _tool_name(ctx.payload)
    if t_name not in _READ_TOOLS:
        return
    t_in = _tool_input(ctx.payload)
    has_window = any(
        src.get(k) is not None
        for src in (t_in, ctx.payload)
        for k in ("start_line", "end_line", "StartLine", "EndLine", "offset", "limit")
    )
    if has_window:
        return

    size_bytes: int | None = None
    raw_size = t_in.get("file_size_bytes", ctx.payload.get("file_size_bytes"))
    if isinstance(raw_size, int):
        size_bytes = raw_size
    else:
        paths = _extract_target_paths(ctx.payload)
        if paths:
            cand = Path(paths[0])
            with contextlib.suppress(OSError):
                if cand.is_file():
                    size_bytes = cand.stat().st_size

    if size_bytes is not None and size_bytes > READ_FILE_WINDOW_THRESHOLD_BYTES:
        kb = round(size_bytes / 1024.0, 1)
        ctx.add_advisory(
            capability="read_file_window_guard",
            message=(
                f"Target file is {kb}KB (>48KB) without line bounds; "
                "specify StartLine/EndLine or run bounded search first."
            ),
            severity="warning",
        )


def _cap_flash_subagent_downshift(ctx: MiddlewareContext) -> None:
    """(7) Recommend fast/flash model tier for >3-file recon subagents."""
    if ctx.event_name not in {"PreToolUse", "SubagentStart"}:
        return
    t_name = _tool_name(ctx.payload)
    if ctx.event_name == "PreToolUse" and t_name not in _SUBAGENT_TOOLS:
        return
    t_in = _tool_input(ctx.payload)
    model = str(t_in.get("model") or t_in.get("Model") or ctx.payload.get("model") or "").lower()
    if any(hint in model for hint in _FAST_MODEL_HINTS):
        return

    file_count_raw = t_in.get("file_count", ctx.payload.get("file_count"))
    files_list = t_in.get("files", ctx.payload.get("files"))
    file_count = (
        int(file_count_raw)
        if isinstance(file_count_raw, int)
        else (len(files_list) if isinstance(files_list, (list, tuple)) else 0)
    )
    task_type = str(t_in.get("task_type") or ctx.payload.get("task_type") or "").lower()
    is_recon = file_count > 3 or task_type in {"recon", "scout", "explore", "search"}
    if is_recon:
        ctx.add_advisory(
            capability="flash_subagent_downshift",
            message=(
                "Multi-file recon (>3 files) detected on non-flash model; "
                "downshift subagent to fast/flash tier with <=2000-char fact sheet."
            ),
        )


def _bernstein_locks_path(config: TqrConfig) -> Path:
    return config.state_dir / "locks" / "bernstein_locks.json"


def _load_bernstein_locks(lock_path: Path, now_ts: float) -> list[dict[str, Any]]:
    if not lock_path.is_file():
        return []
    try:
        raw = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entries = raw.get("locks", []) if isinstance(raw, dict) else []
    active: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        acquired = float(item.get("acquired_at", 0.0))
        ttl = float(item.get("ttl", DEFAULT_BERNSTEIN_TTL_SECONDS))
        if (now_ts - acquired) < ttl:
            active.append(item)
    return active


def _cap_bernstein_write_lock(ctx: MiddlewareContext) -> None:
    """(8) 15s TTL Bernstein write lock detecting exact-file AND parent-dir/child-file overlaps."""
    if ctx.event_name not in {"PreToolUse", "PostToolUse", "PostToolUseFailure"}:
        return
    t_name = _tool_name(ctx.payload)
    has_explicit_writes = bool(
        ctx.payload.get("write_paths")
        or ctx.payload.get("write_set")
        or _tool_input(ctx.payload).get("write_paths")
        or _tool_input(ctx.payload).get("write_set")
    )
    if t_name not in _MUTATING_TOOLS and not has_explicit_writes:
        return

    raw_paths = _extract_target_paths(ctx.payload)
    norm_paths = [p for p in (normalize_lock_path(item) for item in raw_paths) if p]
    if not norm_paths:
        return

    owner = str(
        ctx.payload.get("agent_id")
        or ctx.payload.get("worker_id")
        or ctx.payload.get("session_id")
        or ctx.payload.get("conversationId")
        or ctx.payload.get("sessionId")
        or "default-agent"
    ).strip()
    ttl_raw = ctx.payload.get("lock_ttl_seconds", DEFAULT_BERNSTEIN_TTL_SECONDS)
    ttl = max(0.1, float(ttl_raw)) if isinstance(ttl_raw, (int, float)) else DEFAULT_BERNSTEIN_TTL_SECONDS

    lock_file = _bernstein_locks_path(ctx.config)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    flock_file = lock_file.parent / ".bernstein.flock"
    fd = os.open(str(flock_file), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)

        active = _load_bernstein_locks(lock_file, ctx.now_ts)

        if ctx.event_name == "PreToolUse":
            conflicts: list[str] = []
            for target in norm_paths:
                for entry in active:
                    entry_owner = str(entry.get("owner", ""))
                    entry_path = str(entry.get("path", ""))
                    if entry_owner != owner and paths_overlap(target, entry_path):
                        conflicts.append(
                            f"{target!r} overlaps active lock {entry_path!r} held by {entry_owner!r}"
                        )
            if conflicts:
                ctx.add_violation(
                    capability="bernstein_write_lock",
                    rule_id="BERNSTEIN_WRITE_LOCK_CONFLICT",
                    message="Bernstein write-lock conflict: " + "; ".join(conflicts[:4]),
                    severity="HIGH",
                )
                return

            # Acquire / refresh locks for owner atomically (silent on clean acquire).
            retained = [
                entry
                for entry in active
                if not (str(entry.get("owner")) == owner and str(entry.get("path")) in set(norm_paths))
            ]
            for target in norm_paths:
                retained.append(
                    {
                        "owner": owner,
                        "path": target,
                        "acquired_at": ctx.now_ts,
                        "ttl": ttl,
                    }
                )
            _atomic_write_json(lock_file, {"schema_version": "1.0", "locks": retained})
            return

        # PostToolUse / PostToolUseFailure: release owner's completed paths.
        target_set = set(norm_paths)
        remaining = [
            entry
            for entry in active
            if not (str(entry.get("owner")) == owner and str(entry.get("path")) in target_set)
        ]
        if len(remaining) != len(active) or lock_file.is_file():
            _atomic_write_json(lock_file, {"schema_version": "1.0", "locks": remaining})
    finally:
        if _fcntl is not None:
            with contextlib.suppress(OSError):
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)


def _cap_sandbox_colab_guard(ctx: MiddlewareContext) -> None:
    """(9) Guard unnecessary sandbox bypasses and remote GPU/Colab sovereignty & CU limits."""
    if ctx.event_name != "PreToolUse":
        return
    t_in = _tool_input(ctx.payload)
    cmd = _extract_command_text(ctx.payload)
    bypass = bool(t_in.get("BypassSandbox") or t_in.get("bypass_sandbox") or ctx.payload.get("bypass_sandbox"))
    if bypass and cmd and _LOCAL_SAFE_CMD_RE.match(cmd):
        ctx.add_advisory(
            capability="sandbox_colab_guard",
            message="Local read-only command requested sandbox bypass; run sandboxed first.",
            severity="warning",
        )

    is_remote_compute = bool(
        ctx.payload.get("remote_compute")
        or t_in.get("remote_compute")
        or (cmd and _REMOTE_COMPUTE_RE.search(cmd))
    )
    if not is_remote_compute:
        return

    cu_rem = ctx.payload.get("cu_remaining", t_in.get("cu_remaining"))
    if (isinstance(cu_rem, (int, float)) and cu_rem <= 0) or ctx.payload.get("budget_exceeded") is True:
        ctx.add_violation(
            capability="sandbox_colab_guard",
            rule_id="SANDBOX_COMPUTE_BUDGET_EXCEEDED",
            message="Remote compute unit (CU) budget exhausted; halting remote dispatch.",
            severity="HIGH",
        )

    inspect_blob = cmd + " " + " ".join(_extract_target_paths(ctx.payload))
    if _PRIVATE_UPLOAD_RE.search(inspect_blob):
        ctx.add_violation(
            capability="sandbox_colab_guard",
            rule_id="SANDBOX_REMOTE_SOVEREIGNTY_VIOLATION",
            message="Blocked upload of private/secret assets to remote compute environment.",
            severity="CRITICAL",
        )


def _run_callable_rules(
    callable_rules: Iterable[Callable[..., Any]],
    text: str,
    event_name: str,
    payload: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    violations: list[dict[str, Any]] = []
    warnings: list[str] = []
    for rule_fn in callable_rules:
        try:
            res = rule_fn(text, event_name, payload)
        except TypeError:
            try:
                res = rule_fn(text)
            except Exception as exc:
                warnings.append(f"Dynamic callable rule failed: {exc}")
                continue
        except Exception as exc:
            warnings.append(f"Dynamic callable rule failed: {exc}")
            continue
        if not res:
            continue
        if isinstance(res, (list, tuple)):
            violations.extend(_normalize_violation(v) for v in res)
        else:
            violations.append(_normalize_violation(res))
    return violations, warnings


def _cap_gate0_and_pack_rules(ctx: MiddlewareContext) -> None:
    """(10) Core Gate-0 scanner + scoped dynamic pack Gate-0 rules (envelope & tool isolated)."""
    dynamic_rules = collect_gate0_rules(ctx.registry)
    profiles = collect_security_profiles(ctx.registry)
    ctx.dynamic_rules_count = len(dynamic_rules) + len(profiles)

    t_name = _tool_name(ctx.payload)
    is_tool_hook = ctx.event_name in {"PreToolUse", "PostToolUse", "PostToolUseFailure"}

    # Read-only file reads are handled by _cap_read_file_window_guard; never block read_file here.
    if is_tool_hook and t_name in _READ_TOOLS:
        return

    # Orchestration tools (swarm, invoke_subagent, send_message, etc.) check ONLY hard credential/BiDi leaks.
    if is_tool_hook and t_name in _ORCHESTRATION_TOOLS:
        orch_text = _extract_inspectable_text(ctx.payload, event_name=ctx.event_name)
        if orch_text:
            base_hits = scan_text(orch_text, allow_loopback=True, extra_rules=None)
            hard_hits = [
                _normalize_violation(v)
                for v in base_hits
                if v.rule_id in _HARD_LEAK_RULE_IDS
            ]
            if hard_hits:
                ctx.violations.extend(hard_hits)
                ctx._mark_triggered("gate0_and_pack_rules")
        return

    target_paths = _extract_target_paths(ctx.payload)
    command_text = _extract_command_text(ctx.payload)
    mcp_tool_name = _extract_mcp_tool_name(ctx.payload)

    callable_rules: list[Callable[..., Any]] = []
    declarative_rules: list[Any] = []
    for rule in dynamic_rules:
        if callable(rule):
            callable_rules.append(rule)
        elif _rule_applies_to_hook_context(
            rule,
            event_name=ctx.event_name,
            tool_name=t_name,
            target_paths=target_paths,
            command_text=command_text,
            mcp_tool_name=mcp_tool_name,
        ):
            declarative_rules.append(rule)

    if ctx.event_name in _PROMPT_PROSE_EVENTS:
        prompt_text = _extract_prompt_text(ctx.payload)
        extra_text = _extract_inspectable_text(ctx.payload, event_name=ctx.event_name)
        parts: list[str] = []
        if prompt_text:
            parts.append(prompt_text)
        if extra_text and extra_text not in prompt_text:
            parts.append(extra_text)
        inspectable_text = "\n".join(parts)
    else:
        inspectable_text = _extract_inspectable_text(ctx.payload, event_name=ctx.event_name)

    allow_loopback = not _targets_public_publish_asset(ctx.payload)
    is_prose_prompt = (
        ctx.event_name in _PROMPT_PROSE_EVENTS and not _is_code_or_command_payload(ctx.payload)
    )
    is_doc_or_test_edit = (
        is_tool_hook
        and t_name in _MUTATING_TOOLS
        and _is_doc_or_test_target(target_paths)
    )
    is_readonly_search_cmd = (
        is_tool_hook
        and t_name in _COMMAND_TOOLS
        and bool(command_text)
        and _is_readonly_search_command(command_text)
    )
    is_non_python_shell_cmd = (
        is_tool_hook
        and t_name in _COMMAND_TOOLS
        and bool(command_text)
        and not _PYTHON_CMD_RE.search(command_text)
    )

    found: list[dict[str, Any]] = []
    if inspectable_text:
        try:
            base_hits = scan_text(
                inspectable_text,
                allow_loopback=allow_loopback,
                extra_rules=declarative_rules or None,
            )
            found.extend(_normalize_violation(v) for v in base_hits)
        except Exception as exc:
            ctx.warnings.append(f"Gate-0 text scan raised an exception: {exc}")
            if ctx.fail_closed:
                found.append(
                    {
                        "rule_id": "HOOK_FAIL_CLOSED_ERROR",
                        "message": f"Fail-closed scan error: {exc}",
                        "line": None,
                        "severity": "CRITICAL",
                        "capability": "gate0_and_pack_rules",
                    }
                )

    if callable_rules and not is_prose_prompt:
        dyn_v, dyn_w = _run_callable_rules(
            callable_rules, inspectable_text, ctx.event_name, ctx.payload
        )
        found.extend(dyn_v)
        ctx.warnings.extend(dyn_w)

    if is_prose_prompt and found:
        found = [v for v in found if not _is_code_only_violation(v)]
    elif is_doc_or_test_edit and found:
        found = [
            v
            for v in found
            if not (
                _is_code_only_violation(v)
                and (allow_loopback or str(v.get("rule_id", "")).upper() != "RULE_13_NO_LOCALHOST")
            )
        ]
    elif is_readonly_search_cmd and found:
        found = [
            v
            for v in found
            if str(v.get("rule_id", "")).upper() in _HARD_LEAK_RULE_IDS
        ]
    elif is_non_python_shell_cmd and found:
        found = [
            v
            for v in found
            if str(v.get("rule_id", "")).upper() != "CWE_78_SHELL_INJECTION"
        ]

    if found:
        ctx.violations.extend(found)
        ctx._mark_triggered("gate0_and_pack_rules")


def _is_host_plugin_md_asset(raw_path: str) -> bool:
    """Return True strictly for host-plugin Markdown assets under skills/, rules/, or agents/."""
    norm = raw_path.strip().replace("\\", "/").lower()
    if not norm.endswith(".md"):
        return False
    parts = [seg for seg in norm.split("/") if seg]
    if not parts:
        return False
    if parts[-1] == "skill.md":
        return True
    return any(seg in _PLUGIN_MD_DIR_SEGMENTS for seg in parts[:-1])


def _cap_polyglot_posttool_verifiers(ctx: MiddlewareContext) -> None:
    """(11) Syntax verification for .py, .json, .toml, .yaml/.yml plus pack verifiers."""
    if ctx.event_name != "PostToolUse":
        return
    t_name = _tool_name(ctx.payload)
    if t_name not in _MUTATING_TOOLS:
        return
    t_in = _tool_input(ctx.payload)
    paths = _extract_target_paths(ctx.payload)
    if not paths:
        return

    content_override = t_in.get("content", t_in.get("Content", ctx.payload.get("content")))
    verifiers: list[PostToolVerifierSpec] = collect_posttool_verifiers(ctx.registry)

    for raw_path in paths:
        file_p = Path(raw_path)
        ext = file_p.suffix.lower()
        text: str | None = None
        if isinstance(content_override, str):
            text = content_override
        elif file_p.is_file():
            with contextlib.suppress(OSError, UnicodeDecodeError):
                text = file_p.read_text(encoding="utf-8")

        if text is not None:
            if ext == ".py":
                try:
                    ast.parse(text, filename=raw_path)
                except SyntaxError as exc:
                    ctx.add_violation(
                        capability="polyglot_posttool_verifiers",
                        rule_id="POLYGLOT_PY_SYNTAX",
                        message=f"Python syntax error in {raw_path}: {exc.msg}",
                        line=exc.lineno,
                    )
            elif ext == ".json":
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    ctx.add_violation(
                        capability="polyglot_posttool_verifiers",
                        rule_id="POLYGLOT_JSON_SYNTAX",
                        message=f"JSON syntax error in {raw_path}: {exc.msg}",
                        line=exc.lineno,
                    )
            elif ext == ".toml":
                try:
                    tomllib.loads(text)
                except tomllib.TOMLDecodeError as exc:
                    ctx.add_violation(
                        capability="polyglot_posttool_verifiers",
                        rule_id="POLYGLOT_TOML_SYNTAX",
                        message=f"TOML syntax error in {raw_path}: {exc}",
                    )
            elif ext in {".yaml", ".yml"}:
                yaml_err = _check_yaml_syntax(text)
                if yaml_err is not None:
                    ctx.add_violation(
                        capability="polyglot_posttool_verifiers",
                        rule_id="POLYGLOT_YAML_SYNTAX",
                        message=f"YAML syntax error in {raw_path}: {yaml_err}",
                    )
            elif ext == ".md":
                md_bytes = len(text.encode("utf-8"))
                if md_bytes > 24000 and _is_host_plugin_md_asset(raw_path):
                    ctx.add_violation(
                        capability="polyglot_posttool_verifiers",
                        rule_id="POLYGLOT_MD_SIZE_CAP",
                        message=(
                            f"Markdown plugin asset {raw_path} exceeds 24,000-byte cap "
                            f"({md_bytes} bytes)."
                        ),
                    )
                md_lines = text.replace("\r\n", "\n").splitlines()
                if md_lines and md_lines[0].strip() == "---":
                    has_close = any(ln.strip() == "---" for ln in md_lines[1:])
                    if not has_close:
                        ctx.add_violation(
                            capability="polyglot_posttool_verifiers",
                            rule_id="POLYGLOT_MD_FRONTMATTER",
                            message=f"Unclosed YAML frontmatter delimiter in {raw_path}.",
                            line=1,
                        )

        # Invoke pack-registered PostToolUse verifiers matching extension (or wildcard).
        for spec in verifiers:
            if spec.handler is None:
                continue
            if spec.extensions and ext not in spec.extensions:
                continue
            try:
                res = spec.handler(raw_path, text or "", ctx.payload)
            except TypeError:
                try:
                    res = spec.handler(raw_path, text or "")
                except Exception as exc:
                    ctx.warnings.append(f"Pack verifier {spec.verifier_id} failed: {exc}")
                    continue
            except Exception as exc:
                ctx.warnings.append(f"Pack verifier {spec.verifier_id} failed: {exc}")
                continue
            _ingest_extension_result(ctx, res, capability="polyglot_posttool_verifiers")


def _cap_failure_streak_5whys(ctx: MiddlewareContext) -> None:
    """(12) Persistent 3-strike failure loop breaker in state_dir/hooks_failure_streak.json."""
    if ctx.event_name not in {"PostToolUseFailure", "PostToolUse", "PostInvocation"}:
        return

    exit_code = ctx.payload.get("exit_code")
    is_explicit_failure = (
        (
            ctx.event_name == "PostToolUseFailure"
            and bool(ctx.payload)
            and (
                "error" in ctx.payload
                or "failed" in ctx.payload
                or "tool_name" in ctx.payload
                or "exit_code" in ctx.payload
                or "command" in ctx.payload
            )
        )
        or ctx.payload.get("failed") is True
        or ctx.payload.get("is_error") is True
        or (isinstance(exit_code, int) and exit_code != 0)
    )
    is_explicit_success = (
        ctx.event_name in {"PostToolUse", "PostInvocation"}
        and not is_explicit_failure
        and (ctx.payload.get("success") is True or exit_code == 0)
    )

    streak_path = ctx.config.state_dir / "hooks_failure_streak.json"
    key = str(
        ctx.payload.get("session_id")
        or ctx.payload.get("conversationId")
        or ctx.payload.get("sessionId")
        or ctx.payload.get("worker_id")
        or "default"
    )

    streak_path.parent.mkdir(parents=True, exist_ok=True)
    streak_lock = streak_path.parent / ".hooks_failure_streak.flock"
    lock_fd = os.open(str(streak_lock), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(lock_fd, _fcntl.LOCK_EX)

        if not is_explicit_failure:
            if is_explicit_success and streak_path.is_file():
                try:
                    existing_doc = json.loads(streak_path.read_text(encoding="utf-8"))
                    if (
                        isinstance(existing_doc, dict)
                        and existing_doc.get("streaks", {}).get(key, 0) > 0
                    ):
                        existing_doc["streaks"][key] = 0
                        existing_doc["updated_at"] = _utc_now_z()
                        _atomic_write_json(streak_path, existing_doc)
                except (OSError, json.JSONDecodeError):
                    pass
            return

        # Empty/benign PostToolUseFailure probe without error/failed/tool_name doesn't trip breaker.
        if ctx.event_name == "PostToolUseFailure" and not any(
            k in ctx.payload
            for k in ("error", "stderr", "failed", "is_error", "exit_code", "tool_name")
        ):
            return

        doc: dict[str, Any] = {"schema_version": "1.0", "streaks": {}, "updated_at": _utc_now_z()}
        if streak_path.is_file():
            with contextlib.suppress(OSError, json.JSONDecodeError):
                loaded = json.loads(streak_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("streaks"), dict):
                    doc = loaded
        raw_streaks = doc.get("streaks")
        streaks: dict[str, Any] = raw_streaks if isinstance(raw_streaks, dict) else {}
        doc["streaks"] = streaks
        count = int(streaks.get(key, 0)) + 1
        streaks[key] = count
        doc["updated_at"] = _utc_now_z()
        _atomic_write_json(streak_path, doc)
    finally:
        if _fcntl is not None:
            with contextlib.suppress(OSError):
                _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
        os.close(lock_fd)

    if count >= FAILURE_STREAK_THRESHOLD:
        ctx.add_advisory(
            capability="failure_streak_5whys",
            message=(
                f"HARD STOP (5-Whys breaker): {count} consecutive failures for {key!r}; "
                "pause retries, perform 5-Whys root-cause analysis, and pivot."
            ),
            severity="warning",
        )


def _cap_kaizen_recovery_hint(ctx: MiddlewareContext) -> None:
    """(13) Map failure messages to deterministic recovery actions."""
    if ctx.event_name not in {"PostToolUseFailure", "PostInvocation"}:
        return
    error_text = " ".join(
        str(ctx.payload.get(k) or "")
        for k in ("error", "stderr", "error_message")
        if ctx.payload.get(k)
    ).strip()
    if not error_text:
        return

    hints: list[str] = []
    for regex, advice in _RECOVERY_HINTS:
        if regex.search(error_text):
            hints.append(advice)
    if hints:
        ctx.add_advisory(
            capability="kaizen_recovery_hint",
            message="Recovery hint: " + " ".join(hints[:2]),
        )


def _cap_task_completed_gate(ctx: MiddlewareContext) -> None:
    """(14) Enforce TaskCompleted quality gates (tests passing, author != verifier, no blockers)."""
    if ctx.event_name != "TaskCompleted":
        return
    if ctx.payload.get("tests_passed") is False:
        ctx.add_violation(
            capability="task_completed_gate",
            rule_id="TASK_TESTS_NOT_PASSING",
            message="TaskCompleted blocked: automated tests did not pass.",
        )
    author = str(ctx.payload.get("author") or "").strip()
    verifier = str(ctx.payload.get("verifier") or "").strip()
    if author and verifier and author == verifier:
        ctx.add_violation(
            capability="task_completed_gate",
            rule_id="TASK_AUTHOR_EQUALS_VERIFIER",
            message=f"TaskCompleted blocked: author != verifier violated ({author!r}).",
        )
    blockers = ctx.payload.get("unresolved_blockers")
    if isinstance(blockers, list) and blockers:
        ctx.add_violation(
            capability="task_completed_gate",
            rule_id="TASK_UNRESOLVED_BLOCKERS",
            message=f"TaskCompleted blocked: {len(blockers)} unresolved blocker(s) remain.",
        )


def _cap_teammate_idle_gate(ctx: MiddlewareContext) -> None:
    """(15) Flag or gate TeammateIdle when owned tasks or verification remain pending."""
    if ctx.event_name != "TeammateIdle":
        return
    reasons: list[str] = []
    pending = ctx.payload.get("pending_tasks", 0)
    if isinstance(pending, int) and pending > 0:
        reasons.append(f"{pending} pending task(s)")
    if ctx.payload.get("uncommitted_changes") is True:
        reasons.append("uncommitted changes")
    if ctx.payload.get("verification_pending") is True:
        reasons.append("verification pending")
    if not reasons:
        return
    msg = "TeammateIdle gate: unfinished work remaining (" + ", ".join(reasons) + ")."
    if ctx.payload.get("block_on_pending") is True or ctx.fail_closed:
        ctx.add_violation(
            capability="teammate_idle_gate",
            rule_id="TEAMMATE_IDLE_PENDING_WORK",
            message=msg,
        )
    else:
        ctx.add_advisory(
            capability="teammate_idle_gate",
            message=msg,
            severity="warning",
        )


def _cap_subagent_depth_guard(ctx: MiddlewareContext) -> None:
    """(16) Enforce nested subagent depth <= 2."""
    if ctx.event_name not in {"SubagentStart", "PreToolUse"}:
        return
    t_in = _tool_input(ctx.payload)
    depth_raw = None
    for src in (t_in, ctx.payload):
        for key in ("subagent_depth", "nesting_depth", "depth"):
            if key in src and isinstance(src[key], int) and not isinstance(src[key], bool):
                depth_raw = src[key]
                break
        if depth_raw is not None:
            break
    if depth_raw is not None and depth_raw > MAX_SUBAGENT_DEPTH:
        ctx.add_violation(
            capability="subagent_depth_guard",
            rule_id="SUBAGENT_DEPTH_EXCEEDED",
            message=(
                f"Subagent nesting depth {depth_raw} exceeds maximum allowed depth "
                f"{MAX_SUBAGENT_DEPTH}."
            ),
            severity="HIGH",
        )


def _cap_precompact_checkpoint(ctx: MiddlewareContext) -> None:
    """(17) Persist compact PreCompact checkpoints and SessionStart/SessionEnd telemetry."""
    if ctx.event_name == "PreCompact":
        has_state = any(
            ctx.payload.get(k)
            for k in ("session_id", "summary", "active_tasks", "modified_files", "context_tokens")
        )
        if not has_state:
            return
        ckpt_path = ctx.config.state_dir / "checkpoints" / "precompact_latest.json"
        record = {
            "schema_version": "1.0",
            "timestamp": _utc_now_z(),
            "session_id": str(ctx.payload.get("session_id") or "default"),
            "summary": str(ctx.payload.get("summary") or "")[:1000],
            "active_tasks": list(ctx.payload.get("active_tasks") or [])[:25],
            "modified_files": list(ctx.payload.get("modified_files") or [])[:50],
            "context_tokens": ctx.payload.get("context_tokens"),
        }
        _atomic_write_json(ckpt_path, record)
        ctx.add_advisory(
            capability="precompact_checkpoint",
            message=f"PreCompact checkpoint persisted to {ckpt_path.name}.",
        )
        return

    if ctx.event_name in {"SessionStart", "SessionEnd"}:
        has_tel = any(
            k in ctx.payload
            for k in ("session_id", "tokens_in", "tokens_out", "duration_ms", "tasks_completed")
        )
        if not has_tel:
            return
        tel_path = ctx.config.state_dir / "session_telemetry.jsonl"
        tel_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "event": ctx.event_name,
            "timestamp": _utc_now_z(),
            "session_id": str(ctx.payload.get("session_id") or "default"),
            "tokens_in": ctx.payload.get("tokens_in"),
            "tokens_out": ctx.payload.get("tokens_out"),
            "duration_ms": ctx.payload.get("duration_ms"),
            "tasks_completed": ctx.payload.get("tasks_completed"),
        }
        fd = os.open(
            str(tel_path),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(entry, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            if _fcntl is not None:
                with contextlib.suppress(OSError):
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
            os.close(fd)
        if ctx.payload.get("emit_telemetry_advisory") is True:
            ctx.add_advisory(
                capability="precompact_checkpoint",
                message=f"Session telemetry recorded ({ctx.event_name}).",
            )


def _cap_stop_unverified_latch(ctx: MiddlewareContext) -> None:
    """(18) Refuse premature Stop when code/files were edited without verification."""
    if ctx.event_name != "Stop":
        return
    unverified_edits = ctx.payload.get("unverified_edits") is True
    mod_files = ctx.payload.get("modified_files")
    has_unverified_files = (
        isinstance(mod_files, list)
        and len(mod_files) > 0
        and ctx.payload.get("verification_passed") is not True
    )
    files_mod_count = ctx.payload.get("files_modified", 0)
    tests_skipped = (
        isinstance(files_mod_count, int)
        and files_mod_count > 0
        and ctx.payload.get("tests_run") is False
    )
    if unverified_edits or has_unverified_files or tests_skipped:
        ctx.add_violation(
            capability="stop_unverified_latch",
            rule_id="STOP_UNVERIFIED_LATCH",
            message=(
                "Stop latch engaged: modified files have not passed verification; "
                "run tests/linters before concluding."
            ),
            severity="HIGH",
        )


def _ingest_extension_result(
    ctx: MiddlewareContext,
    result: Any,
    *,
    capability: str,
) -> None:
    """Normalize return values from pack middleware or verifier callables."""
    if not result:
        return
    if isinstance(result, Mapping):
        if result.get("decision") == "deny" or result.get("blocked") is True:
            ctx.add_violation(
                capability=capability,
                rule_id=str(result.get("rule_id") or "PACK_MIDDLEWARE_DENY"),
                message=str(result.get("message") or "Blocked by pack middleware."),
                line=result.get("line"),
                severity=str(result.get("severity") or "HIGH"),
            )
        raw_v = result.get("violations")
        if isinstance(raw_v, list):
            for item in raw_v:
                ctx.violations.append(_normalize_violation(item, capability=capability))
                ctx._mark_triggered(capability)
        raw_a = result.get("advisories")
        if isinstance(raw_a, list):
            for item in raw_a:
                if isinstance(item, Mapping) and item.get("message"):
                    ctx.add_advisory(
                        capability=str(item.get("capability") or capability),
                        message=str(item["message"]),
                        severity=str(item.get("severity") or "info"),
                    )
                elif isinstance(item, str) and item.strip():
                    ctx.add_advisory(capability=capability, message=item.strip())
        if isinstance(result.get("advisory"), str) and result["advisory"].strip():
            ctx.add_advisory(capability=capability, message=result["advisory"].strip())
        return
    if isinstance(result, (list, tuple)):
        for item in result:
            if (
                isinstance(item, Mapping) and ("rule_id" in item or "message" in item)
            ) or isinstance(item, Gate0Violation):
                ctx.violations.append(_normalize_violation(item, capability=capability))
                ctx._mark_triggered(capability)


def _run_pack_pretool_middleware(ctx: MiddlewareContext) -> None:
    """Execute pack-registered `register_pretool_middleware()` handlers matching event/tool."""
    middlewares: list[PreToolMiddlewareSpec] = collect_pretool_middleware(ctx.registry)
    t_name = _tool_name(ctx.payload)
    for spec in middlewares:
        if spec.handler is None:
            continue
        if spec.events and ctx.event_name not in spec.events:
            continue
        if spec.tools and t_name not in {t.lower() for t in spec.tools}:
            continue
        try:
            res = spec.handler(ctx.event_name, ctx.payload, ctx)
        except TypeError:
            try:
                res = spec.handler(ctx.payload)
            except Exception as exc:
                ctx.warnings.append(f"Pack middleware {spec.middleware_id} failed: {exc}")
                continue
        except Exception as exc:
            ctx.warnings.append(f"Pack middleware {spec.middleware_id} failed: {exc}")
            continue
        _ingest_extension_result(ctx, res, capability=f"pack:{spec.middleware_id}")


_CAPABILITY_PIPELINE: tuple[Callable[[MiddlewareContext], None], ...] = (
    _cap_jit_siglum_router,
    _cap_skill_chain_planner,
    _cap_quota_compute_advisor,
    _cap_exec_compact_hint,
    _cap_inline_python_c_guard,
    _cap_read_file_window_guard,
    _cap_flash_subagent_downshift,
    _cap_bernstein_write_lock,
    _cap_sandbox_colab_guard,
    _cap_gate0_and_pack_rules,
    _cap_polyglot_posttool_verifiers,
    _cap_failure_streak_5whys,
    _cap_kaizen_recovery_hint,
    _cap_task_completed_gate,
    _cap_teammate_idle_gate,
    _cap_subagent_depth_guard,
    _cap_precompact_checkpoint,
    _cap_stop_unverified_latch,
)


def run_middleware_pipeline(
    event_name: str,
    payload: dict[str, Any],
    *,
    config: TqrConfig,
    registry: PackRegistry,
    fail_closed: bool = False,
    now_ts: float | None = None,
) -> MiddlewareResult:
    """Run all 18 built-in hook v2 capabilities plus pack middleware/verifier extensions."""
    ctx = MiddlewareContext(
        event_name=event_name,
        payload=payload,
        config=config,
        registry=registry,
        fail_closed=fail_closed,
        now_ts=now_ts if now_ts is not None else time.time(),
    )
    for step in _CAPABILITY_PIPELINE:
        step(ctx)
    _run_pack_pretool_middleware(ctx)
    return MiddlewareResult(
        violations=ctx.violations,
        advisories=ctx.advisories,
        warnings=ctx.warnings,
        capabilities_triggered=ctx.triggered,
        dynamic_rules_count=ctx.dynamic_rules_count,
    )


__all__ = [
    "DEFAULT_BERNSTEIN_TTL_SECONDS",
    "FAILURE_STREAK_THRESHOLD",
    "HOOK_V2_CAPABILITIES",
    "MAX_SUBAGENT_DEPTH",
    "READ_FILE_WINDOW_THRESHOLD_BYTES",
    "MiddlewareContext",
    "MiddlewareResult",
    "normalize_lock_path",
    "paths_overlap",
    "run_middleware_pipeline",
]
