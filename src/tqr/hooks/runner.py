"""Composable lifecycle hook v2 runner with strict agy 1.6.4 protojson and legacy parity."""

from __future__ import annotations

import json
import os
import sys
import time

_PREREAD_STDIN_TEXT: str | None = None


def _sanitize_conv_key_fast(raw_val: object) -> str:
    raw = str(raw_val or "default").strip()
    chars: list[str] = []
    for ch in raw:
        o = ord(ch)
        if (48 <= o <= 57) or (65 <= o <= 90) or (97 <= o <= 122) or ch in "._-":
            chars.append(ch)
        else:
            chars.append("_")
    cleaned = "".join(chars).strip("_.")
    return (cleaned or "default")[:64]


def _append_telemetry_fast(
    hook_state_dir: str,
    event_name: str,
    tool_name: str,
    elapsed_ms: float,
    output_chars: int,
) -> None:
    tel_path = os.path.join(hook_state_dir, "telemetry.jsonl")
    line = (
        json.dumps(
            {
                "ts": round(time.time(), 3),
                "event": event_name,
                "tool": tool_name,
                "blocked": False,
                "elapsed_ms": round(elapsed_ms, 3),
                "output_chars": output_chars,
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    try:
        os.makedirs(hook_state_dir, exist_ok=True)
        fd = os.open(tel_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            try:
                import fcntl as _fc

                _fc.flock(fd, _fc.LOCK_EX)
            except ImportError:
                _fc = None  # type: ignore[assignment]
            try:  # noqa: SIM105
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            os.write(fd, line)
        finally:
            if _fc is not None:
                try:  # noqa: SIM105
                    _fc.flock(fd, _fc.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)
    except OSError:
        pass


def _parse_fast_cli_args(argv: list[str]) -> tuple[str, str, str, str] | None:
    """Parse hook runner CLI args for the C-builtin fast path; return None to fall back."""
    arg_event = ""
    event_pos = ""
    arg_cfg_dir = ""
    fmt = "auto"
    idx = 0
    n = len(argv)
    while idx < n:
        tok = argv[idx]
        if tok in ("--list-events", "--verbose", "--json", "-h", "--help"):
            return None
        if tok == "--fail-closed":
            idx += 1
            continue
        if tok in ("--event", "--config-dir", "--format") and idx + 1 < n:
            val = argv[idx + 1]
            if tok == "--event":
                arg_event = val
            elif tok == "--config-dir":
                arg_cfg_dir = val
            else:
                fmt = val
            idx += 2
            continue
        if tok == "--max-chars" and idx + 1 < n:
            try:
                if int(argv[idx + 1]) < 512:
                    return None
            except ValueError:
                return None
            idx += 2
            continue
        if not tok.startswith("-") and not event_pos:
            event_pos = tok
            idx += 1
            continue
        return None
    if fmt == "legacy":
        return None
    return arg_event, event_pos, arg_cfg_dir, fmt


def _locate_fast_cache_path(arg_cfg_dir: str) -> tuple[str, str]:
    """Resolve effective config_dir and hook_manifest_cache.json honoring <SLUG>_STATE_DIR."""
    env_cfg_dir = arg_cfg_dir
    if not env_cfg_dir:
        for k, v in os.environ.items():
            if k.endswith("_CONFIG_DIR") and v:
                env_cfg_dir = v
                break

    candidates: list[str] = []
    hint = os.environ.get("TQR_HOOK_CACHE_HINT", "")
    if hint:
        candidates.append(hint)

    slug_guess = os.path.basename(env_cfg_dir.rstrip("/")) if env_cfg_dir else "tqr"
    slug_guess = slug_guess or "tqr"
    env_prefix = slug_guess.upper().replace("-", "_")
    state_override = os.environ.get(f"{env_prefix}_STATE_DIR", "")
    if state_override:
        candidates.append(os.path.join(state_override, "hooks", "hook_manifest_cache.json"))

    if env_cfg_dir:
        home_guess = os.path.dirname(os.path.dirname(env_cfg_dir.rstrip("/")))
        candidates.append(
            os.path.join(
                home_guess, ".local", "state", slug_guess, "hooks", "hook_manifest_cache.json"
            )
        )
    xdg_st = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.environ.get("HOME", "/tmp"), ".local", "state"
    )
    candidates.append(os.path.join(xdg_st, slug_guess, "hooks", "hook_manifest_cache.json"))

    for cand in candidates:
        if cand and os.path.isfile(cand):
            return env_cfg_dir, cand
    return env_cfg_dir, ""


def _validate_fast_meta(fmeta: dict[str, object], env_cfg_dir: str) -> bool:
    """Validate fast_meta config_dir, current generation symlink, dir counts, and file mtimes."""
    if env_cfg_dir and os.path.realpath(env_cfg_dir) != fmeta.get("config_dir_real"):
        return False

    cur_link = str(fmeta.get("current_link") or "")
    exp_cur = str(fmeta.get("current_target") or "")
    act_cur = ""
    if cur_link and (os.path.exists(cur_link) or os.path.islink(cur_link)):
        try:
            act_cur = os.path.basename(os.path.realpath(cur_link))
        except OSError:
            return False
    if act_cur != exp_cur:
        return False

    dir_counts = fmeta.get("dir_counts")
    if not isinstance(dir_counts, list):
        return False
    for item in dir_counts:
        if not isinstance(item, list) or len(item) != 2:
            return False
        dpath, exp_cnt = item
        try:
            cnt = len(os.listdir(dpath)) if os.path.isdir(dpath) else -1
        except OSError:
            cnt = -1
        if cnt != exp_cnt:
            return False

    meta_mtimes = fmeta.get("meta_mtimes")
    if not isinstance(meta_mtimes, list):
        return False
    for entry in meta_mtimes:
        if not isinstance(entry, list) or len(entry) != 3:
            return False
        fpath, exp_ns, exp_sz = entry
        try:
            st = os.stat(fpath)
            act_ns, act_sz = st.st_mtime_ns, st.st_size
        except OSError:
            act_ns, act_sz = -1, -1
        if act_ns != exp_ns or act_sz != exp_sz:
            return False
    return True


def _eval_fast_proto_out(
    ev: str,
    tname: str,
    targs: dict[str, object],
    payload: dict[str, object],
    snap: dict[str, object],
    hook_state_dir: str,
    conv_key: str,
) -> str | None:
    """Evaluate zero-import fast-path decisions for clean read/post/stop/session events."""
    if ev == "PostToolUse":
        mut_or_cmd = (
            "write_file",
            "edit_file",
            "multi_edit",
            "replace_file_content",
            "multi_replace_file_content",
            "run_command",
            "bash",
            "execute_command",
            "shell",
        )
        return "{}" if tname not in mut_or_cmd else None
    if ev == "PreToolUse":
        pre_tools = snap.get("callable_pretool_tools") or ()
        if (
            tname not in ("read_file", "view_file", "list_dir", "find_by_name")
            or bool(snap.get("has_callable_gate0"))
            or bool(snap.get("has_wildcard_callable_pretool"))
            or (isinstance(pre_tools, (list, tuple)) and tname in pre_tools)
        ):
            return None
        has_win = any(
            src.get(k) is not None
            for src in (targs, payload)
            for k in ("StartLine", "EndLine", "start_line", "end_line", "offset", "limit")
        )
        if has_win:
            return "{}"
        sz_val: int | None = None
        raw_sz = targs.get("file_size_bytes", payload.get("file_size_bytes"))
        if isinstance(raw_sz, int) and not isinstance(raw_sz, bool):
            sz_val = raw_sz
        else:
            for pk in ("Path", "path", "file_path", "TargetFile", "DirectoryPath"):
                pv = targs.get(pk) or payload.get(pk)
                if isinstance(pv, str) and pv:
                    try:
                        if os.path.isfile(pv):
                            sz_val = os.stat(pv).st_size
                            break
                    except OSError:
                        pass
        if sz_val is not None and sz_val > 49152:
            return '{"decision":"allow","overwrite":{"EndLine":120,"StartLine":1}}'
        return "{}"
    if ev == "PostInvocation":
        return "{}" if not os.path.isfile(os.path.join(hook_state_dir, f"recovery_{conv_key}.json")) else None
    if ev == "Stop":
        no_pending = (
            payload.get("continuationActive") is True
            or (
                payload.get("terminationReason") is not None
                and str(payload.get("terminationReason")) != "NO_TOOL_CALL"
            )
            or payload.get("fullyIdle") is False
            or (
                payload.get("unverified_edits") is not True
                and not isinstance(payload.get("modified_files"), list)
                and not isinstance(payload.get("files_modified"), int)
                and not os.path.isfile(os.path.join(hook_state_dir, f"writes_{conv_key}.json"))
            )
        )
        return "{}" if no_pending else None
    if ev == "SessionStart":
        seen_file = os.path.join(hook_state_dir, "session_start_seen.json")
        if os.path.isfile(seen_file):
            try:
                with open(seen_file, "rb") as sfh:
                    sdoc = json.loads(sfh.read())
                if isinstance(sdoc, dict) and conv_key in (sdoc.get("conversations") or ()):
                    return "{}"
            except (OSError, ValueError):
                pass
    return None


def _try_cli_c_fast_path() -> None:
    """Sub-30ms C-builtin CLI fast path when hook_manifest_cache.json is valid and coherent."""
    global _PREREAD_STDIN_TEXT
    t0 = time.perf_counter()
    parsed_args = _parse_fast_cli_args(sys.argv[1:])
    if parsed_args is None:
        return
    arg_event, event_pos, arg_cfg_dir, fmt = parsed_args

    env_cfg_dir, cache_path = _locate_fast_cache_path(arg_cfg_dir)
    if not cache_path:
        return

    try:
        with open(cache_path, "rb") as fh:
            snap = json.loads(fh.read())
    except (OSError, ValueError):
        return
    if not isinstance(snap, dict):
        return
    fmeta = snap.get("fast_meta")
    if not isinstance(fmeta, dict) or not _validate_fast_meta(fmeta, env_cfg_dir):
        return

    env_pre = os.environ.pop("_TQR_HOOK_STDIN", None)
    raw_stdin = env_pre if env_pre is not None else sys.stdin.read()
    _PREREAD_STDIN_TEXT = raw_stdin
    stripped = raw_stdin.strip()
    if stripped:
        try:
            payload = json.loads(stripped)
        except ValueError:
            return
        if not isinstance(payload, dict):
            return
    else:
        payload = {}

    ev = (
        arg_event
        or event_pos
        or str(
            payload.get("hookEventName")
            or payload.get("hook_event_name")
            or payload.get("event")
            or "PreToolUse"
        )
    )
    if ev not in ("SessionStart", "PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
        return
    if fmt != "agy":
        has_legacy_ctx = bool(payload.get("additionalContext") or payload.get("context"))
        has_agy_k = any(
            k in payload
            for k in ("hookEventName", "conversationId", "toolCall", "workspacePaths", "stepIdx", "invocationNum")
        )
        if has_legacy_ctx and not has_agy_k:
            return

    tc = payload.get("toolCall")
    if isinstance(tc, dict):
        tname = str(tc.get("name") or "").strip().lower()
        raw_targs = tc.get("args")
        targs = raw_targs if isinstance(raw_targs, dict) else {}
    else:
        tname = str(
            payload.get("toolName") or payload.get("tool_name") or payload.get("tool") or ""
        ).strip().lower()
        raw_tin = payload.get("toolInput") or payload.get("tool_input")
        targs = raw_tin if isinstance(raw_tin, dict) else {}

    conv_key = _sanitize_conv_key_fast(
        payload.get("conversationId")
        or payload.get("sessionId")
        or payload.get("session_id")
        or payload.get("worker_id")
    )
    hook_state_dir = str(fmeta.get("hook_state_dir") or os.path.dirname(cache_path))
    proto_out = _eval_fast_proto_out(ev, tname, targs, payload, snap, hook_state_dir, conv_key)
    if proto_out is None:
        return

    if str(sys.path[0]).endswith("/tqr/hooks"):
        src_root = os.path.dirname(os.path.dirname(sys.path[0]))
        if src_root not in sys.path:
            sys.path.insert(0, src_root)

    elapsed = (time.perf_counter() - t0) * 1000.0
    _append_telemetry_fast(hook_state_dir, ev, tname, elapsed, len(proto_out))
    sys.stdout.write(proto_out + "\n")
    sys.stdout.flush()
    raise SystemExit(0)


if __name__ == "__main__":
    _try_cli_c_fast_path()
    if sys.path and str(sys.path[0]).replace("\\", "/").endswith("/tqr/hooks"):
        _src_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if _src_parent not in sys.path:
            sys.path.insert(0, _src_parent)

import argparse  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import re  # noqa: E402
import tempfile  # noqa: E402
from collections.abc import Iterable, Iterator, Mapping  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import TYPE_CHECKING, Any, TextIO  # noqa: E402

from tqr import __version__  # noqa: E402
from tqr.config import TqrConfig, load_config  # noqa: E402

if TYPE_CHECKING:
    from tqr.sdk.registry import PackRegistry

FAILURE_STREAK_THRESHOLD: int = 3
READ_FILE_WINDOW_THRESHOLD_BYTES: int = 49152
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
    "session_telemetry",
    "stop_unverified_latch",
)


def _enforce_budget_fast(payload: str, *, max_chars: int = 8000) -> str:
    if len(payload) <= max_chars:
        return payload
    from tqr.protocols.gate0 import enforce_hook_budget

    return enforce_hook_budget(payload, max_chars=max_chars)

_fcntl: Any
try:
    import fcntl as _fcntl_mod

    _fcntl = _fcntl_mod
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

MAX_HOOK_OUTPUT_CHARS: int = 8000
MAX_SESSION_START_CHARS: int = 600
MAX_PREINVOCATION_ADVISORY_CHARS: int = 1200
MAX_MODE_BRIEF_CHARS: int = 1800
MAX_POSTINVOCATION_ADVISORY_CHARS: int = 1200
MAX_RECOVERY_CARD_CHARS: int = 1000
MAX_TRACKED_SESSIONS: int = 128

_CANONICAL_MODES: tuple[str, ...] = (
    "plan",
    "implement",
    "research",
    "review",
    "release",
    "auto",
)
_MODE_ALIASES: dict[str, str] = {
    "plan": "plan",
    "planning": "plan",
    "architect": "plan",
    "design": "plan",
    "spec": "plan",
    "implement": "implement",
    "impl": "implement",
    "build": "implement",
    "code": "implement",
    "tdd": "implement",
    "research": "research",
    "recon": "research",
    "explore": "research",
    "investigate": "research",
    "review": "review",
    "audit": "review",
    "security": "review",
    "verify": "review",
    "critique": "review",
    "release": "release",
    "publish": "release",
    "ship": "release",
    "conveyor": "release",
    "export": "release",
    "auto": "auto",
}
_MODE_POSTURES: dict[str, str] = {
    "plan": "read_only_workspace",
    "implement": "workspace_write_guarded",
    "research": "strict_read_only",
    "review": "strict_read_only",
    "release": "workspace_write_guarded",
}
_MODE_FSM_STATES: dict[str, tuple[str, ...]] = {
    "plan": (
        "STATE_REASONING",
        "STATE_DOC_RESOLUTION",
        "STATE_SANDBOX_COMPUTE",
        "STATE_CRITIQUE_GATE",
        "STATE_SYNTHESIS",
    ),
    "implement": (
        "STATE_REASONING",
        "STATE_SANDBOX_COMPUTE",
        "STATE_CRITIQUE_GATE",
        "STATE_MUTATION_PREPARE",
        "STATE_CRITIQUE_GATE",
        "STATE_MEMORY_PERSIST",
        "STATE_SYNTHESIS",
    ),
    "research": (
        "STATE_DOC_RESOLUTION",
        "STATE_SANDBOX_COMPUTE",
        "STATE_REASONING",
        "STATE_CRITIQUE_GATE",
        "STATE_SYNTHESIS",
    ),
    "review": (
        "STATE_DOC_RESOLUTION",
        "STATE_SANDBOX_COMPUTE",
        "STATE_CRITIQUE_GATE",
        "STATE_SYNTHESIS",
    ),
    "release": (
        "STATE_REASONING",
        "STATE_SANDBOX_COMPUTE",
        "STATE_CRITIQUE_GATE",
        "STATE_MUTATION_PREPARE",
        "STATE_CRITIQUE_GATE",
        "STATE_SYNTHESIS",
    ),
}
_MODE_CLASSIFY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "plan": (
        "plan",
        "design",
        "architect",
        "spec",
        "roadmap",
        "proposal",
        "blueprint",
        "strategy",
        "schema",
    ),
    "implement": (
        "implement",
        "build",
        "code",
        "fix",
        "patch",
        "refactor",
        "create",
        "add",
        "edit",
        "write",
        "test",
    ),
    "research": (
        "research",
        "explore",
        "investigate",
        "find",
        "search",
        "trace",
        "explain",
        "survey",
        "compare",
        "read",
    ),
    "review": (
        "review",
        "audit",
        "security",
        "check",
        "verify",
        "inspect",
        "critique",
        "redteam",
        "owasp",
        "vulnerability",
    ),
    "release": (
        "release",
        "publish",
        "ship",
        "deploy",
        "tag",
        "changelog",
        "semver",
        "export",
        "conveyor",
    ),
}
_MODE_DIRECTIVE_RE = re.compile(
    r"^\s*(?:@mode:|#mode:|@)"
    r"(plan|planning|architect|design|spec|implement|impl|build|code|tdd|"
    r"research|recon|explore|investigate|review|audit|security|verify|critique|"
    r"release|publish|ship|conveyor|export|auto)\b[:\s,-]*",
    re.IGNORECASE,
)
_PRECOMPILED_BRIEF_MARKER: str = "[TQR Task Brief |"
_PRECOMPILED_MODE_RE = re.compile(r"\bmode=([a-z]+)\b", re.IGNORECASE)
_MUTATING_CMD_RE = re.compile(
    r"\b(?:git\s+(?:commit|push|merge|rebase|reset|checkout\s+-b|tag\s+-a|clean)|"
    r"rm\s+|mv\s+|chmod\s+|chown\s+|sed\s+-i|pip\s+install|npm\s+install)\b",
    re.IGNORECASE,
)
_SCOPE_MAX_BYTES: int = 262_144

AGY_LIFECYCLE_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "PreInvocation",
    "PreToolUse",
    "PostToolUse",
    "PostInvocation",
    "Stop",
)

LIFECYCLE_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "PreInvocation",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PostInvocation",
    "Notification",
    "PreCompact",
    "SubagentStart",
    "SubagentStop",
    "TaskCompleted",
    "TeammateIdle",
    "Stop",
    "SessionEnd",
)

FLASH_SUBAGENTS: frozenset[str] = frozenset(
    {
        "scout-researcher",
        "research",
        "junior-patcher",
        "tdd-tester",
        "prestage-quartermaster",
    }
)

_GATED_BLOCKING_EVENTS: frozenset[str] = frozenset(
    {
        "UserPromptSubmit",
        "PreInvocation",
        "PreToolUse",
        "SubagentStart",
        "TaskCompleted",
        "Stop",
    }
)

_AGY_CAMEL_KEYS: frozenset[str] = frozenset(
    {
        "conversationId",
        "hookEventName",
        "invocationNum",
        "initialNumSteps",
        "toolCall",
        "stepIdx",
        "continuationActive",
        "terminationReason",
        "fullyIdle",
        "lastUserInput",
        "workspacePaths",
        "transcriptPath",
        "artifactDirectoryPath",
    }
)

_READ_TOOLS: frozenset[str] = frozenset({"read_file", "view_file", "read", "get_file"})
_MUTATING_TOOLS: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "edit",
        "multiedit",
    }
)
_COMMAND_TOOLS: frozenset[str] = frozenset({"run_command", "bash", "shell", "exec", "terminal"})
_SUBAGENT_TOOLS: frozenset[str] = frozenset({"invoke_subagent", "subagent", "agent", "task"})
_TRACKED_CODE_EXTS: frozenset[str] = frozenset(
    {".py", ".rs", ".toml", ".json", ".yaml", ".yml", ".md", ".ts", ".js"}
)
_SAFE_CONV_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_COMPLEX_PROMPT_CUE_RE = re.compile(
    r"\b(?:migrate|refactor|architect|implement|audit|deploy|release|benchmark|security|"
    r"debate|review|workflow|pipeline|cutover|plugin|upgrade|verify|rollback|conformance|"
    r"parallel|swarm|orchestrat\w*|schema|spec|plan)\b",
    re.IGNORECASE,
)
_VERIFY_CMD_RE = re.compile(
    r"\b(?:pytest|ruff|mypy|cargo\s+test|go\s+test|npm\s+test|agy\s+plugin\s+validate|"
    r"publish-audit|verify_conformance|[a-z][a-z0-9-]*-maintenance\s+(?:drift|agy\s+audit))\b",
    re.IGNORECASE,
)
_WORD_TOK_RE = re.compile(r"[a-z0-9][a-z0-9_-]{2,}")
_BUILTIN_RECOVERY_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"ModuleNotFoundError|ImportError", re.IGNORECASE),
        "Verify active virtual environment, site-packages .pth file, or PYTHONPATH.",
    ),
    (
        re.compile(r"PermissionError|EACCES|Operation not permitted", re.IGNORECASE),
        "Check file permissions, sandbox boundaries, or read-only directory guards.",
    ),
    (
        re.compile(r"FileNotFoundError|No such file or directory|127\b", re.IGNORECASE),
        "Confirm exact binary/file path inside the active execution environment before retrying.",
    ),
    (
        re.compile(r"SyntaxError|IndentationError|JSONDecodeError|TOMLDecodeError", re.IGNORECASE),
        "Inspect the reported line number and validate syntax before re-running.",
    ),
    (
        re.compile(r"TimeoutError|timed out|403\b|ConnectionRefused", re.IGNORECASE),
        "Verify explicit timeout, loopback service health, or browser-style HTTP headers.",
    ),
)


@dataclass(slots=True)
class HookResult:
    """Structured result emitted by the legacy lifecycle hook v2 evaluator."""

    hook_event_name: str
    continue_execution: bool = True
    decision: str = "allow"
    blocked: bool = False
    fail_mode: str = "fail-open"
    known_event: bool = True
    violations: list[dict[str, Any]] = field(default_factory=list)
    advisories: list[dict[str, Any]] = field(default_factory=list)
    capabilities_triggered: list[str] = field(default_factory=list)
    dynamic_rules_count: int = 0
    max_chars: int = MAX_HOOK_OUTPUT_CHARS
    truncated: bool = False
    additional_context: str = ""
    warning: str = ""

    def to_protocol_dict(self) -> dict[str, Any]:
        """Convert to legacy structured JSON hook payload."""
        data: dict[str, Any] = {
            "hookEventName": self.hook_event_name,
            "continue": self.continue_execution,
            "decision": self.decision,
            "blocked": self.blocked,
            "fail_mode": self.fail_mode,
            "known_event": self.known_event,
            "violations": self.violations,
            "advisories": self.advisories,
            "capabilities_triggered": self.capabilities_triggered,
            "dynamic_rules_count": self.dynamic_rules_count,
            "max_chars": self.max_chars,
            "truncated": self.truncated,
            "hookSpecificOutput": {
                "hookEventName": self.hook_event_name,
                "additionalContext": self.additional_context,
            },
        }
        if self.warning:
            data["warning"] = self.warning
        return data


def _flatten_hook_items(results: Iterable[Any]) -> list[Any]:
    """Flatten list-of-lists returned by pluggy hooks while dropping None."""
    items: list[Any] = []
    for entry in results:
        if entry is None:
            continue
        if isinstance(entry, (list, tuple)):
            items.extend(sub for sub in entry if sub is not None)
        else:
            items.append(entry)
    return items


def collect_dynamic_gate0_rules(registry: PackRegistry) -> list[Any]:
    """Collect extra Gate-0 rules registered dynamically by installed packs."""
    raw_results = registry.pm.hook.register_gate0_rules()
    return _flatten_hook_items(raw_results)


def _hook_state_dir(config: TqrConfig) -> Path:
    """Resolve writable ephemeral hook state directory under state_dir (with /tmp fallback)."""
    primary = config.state_dir / "hooks"
    try:
        primary.mkdir(parents=True, exist_ok=True)
        return primary
    except OSError:
        fallback = Path(tempfile.gettempdir()) / f"{config.identity.slug}_hooks"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


@contextlib.contextmanager
def _flock_path(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
        yield
    finally:
        if _fcntl is not None:
            with contextlib.suppress(OSError):
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)


def _atomic_write_json_0600(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        raw = json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n"
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def invalidate_hook_manifest_cache(config_or_state_dir: TqrConfig | Path | str) -> bool:
    """Atomically unlink hook_manifest_cache.{json,meta} under lock on config/pack mutation."""
    if isinstance(config_or_state_dir, TqrConfig):
        state_dir = _hook_state_dir(config_or_state_dir)
    else:
        raw_path = Path(config_or_state_dir).expanduser()
        state_dir = raw_path if raw_path.name == "hooks" else (raw_path / "hooks")
    removed = False
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / ".hook_manifest_cache.flock"),
    ):
        for fname in ("hook_manifest_cache.json", "hook_manifest_cache.meta", "capability_index.json"):
            target = state_dir / fname
            if target.exists() or target.is_symlink():
                target.unlink(missing_ok=True)
                removed = True
    return removed


def _collect_hook_manifest_watch_targets(config: TqrConfig) -> tuple[list[Path], list[Path]]:
    """Collect directories and manifest/hook files tracked by hook manifest cache coherency."""
    watch_files: list[Path] = [
        config.config_dir / "config.toml",
        config.config_dir / "identity.toml",
        config.config_dir / "packs.lock",
        config.state_dir / "packs.lock",
        config.config_dir / "profiles" / f"{config.active_profile}.toml",
        config.maintenance_dir / "pack.toml",
        Path(__file__),
        Path(__file__).with_name("middleware.py"),
    ]
    watch_dirs: list[Path] = []

    conf_d = config.config_dir / "conf.d"
    watch_dirs.append(conf_d)
    if conf_d.is_dir():
        with contextlib.suppress(OSError):
            watch_files.extend(sorted(conf_d.glob("*.toml"), key=lambda p: p.name))

    installed_packs_dir = config.data_dir / "installed-packs"
    watch_dirs.append(installed_packs_dir)
    if installed_packs_dir.is_dir():
        with contextlib.suppress(OSError):
            for child in sorted(installed_packs_dir.iterdir(), key=lambda p: p.name):
                cur_manifest = child / "current" / "pack.toml"
                if cur_manifest.is_file():
                    watch_files.append(cur_manifest)

    pack_roots: list[Path] = [*config.packs_search_paths, config.plugins_dir]
    seen_roots: set[Path] = set()
    for root in pack_roots:
        if root in seen_roots:
            continue
        seen_roots.add(root)
        watch_dirs.append(root)
        if not root.is_dir():
            continue
        with contextlib.suppress(OSError):
            for child in sorted(root.iterdir(), key=lambda p: p.name):
                manifest = child / "pack.toml"
                if manifest.is_file():
                    watch_files.append(manifest)
                    src_dir = child / "src"
                    if src_dir.is_dir():
                        for mod_name in ("plugin.py", "hooks.py"):
                            watch_files.extend(sorted(src_dir.glob(f"*/{mod_name}")))

    maint_src = config.maintenance_dir / "src"
    if maint_src.is_dir():
        with contextlib.suppress(OSError):
            for mod_name in ("plugin.py", "hooks.py"):
                watch_files.extend(sorted(maint_src.glob(f"*/{mod_name}")))

    dedup_files: list[Path] = list(dict.fromkeys(watch_files))
    dedup_dirs: list[Path] = list(dict.fromkeys(watch_dirs))
    return dedup_dirs, dedup_files


def _compute_hook_manifest_fingerprint(config: TqrConfig) -> str:
    """Compute <0.5ms generation + manifest mtime/size fingerprint for fast-path hook caching."""
    hasher = hashlib.sha256()
    hasher.update(f"v={__version__}|profile={config.active_profile}|".encode())
    hasher.update(f"allow_priv={int(config.allow_private_packs)}|".encode())
    hasher.update(",".join(config.enabled_batteries).encode("utf-8"))
    hasher.update(b"|")

    current_link = config.state_dir / "current"
    if current_link.exists() or current_link.is_symlink():
        with contextlib.suppress(OSError):
            hasher.update(f"gen={current_link.resolve().name}|".encode())

    watch_dirs, watch_files = _collect_hook_manifest_watch_targets(config)
    for wd in watch_dirs:
        hasher.update(f"dir={wd}|".encode())
    for mf in watch_files:
        try:
            st = mf.stat()
            hasher.update(f"{mf}:{st.st_mtime_ns}:{st.st_size}|".encode())
        except OSError:
            hasher.update(f"{mf}:absent|".encode())

    return hasher.hexdigest()


def _serialize_declarative_gate0_rule(rule: Any) -> dict[str, Any] | None:
    if not isinstance(rule, Mapping):
        return None
    out: dict[str, Any] = {}
    for k, v in rule.items():
        k_str = str(k)
        if k_str == "pattern":
            if isinstance(v, re.Pattern):
                out["pattern"] = v.pattern
                out["flags"] = int(v.flags & ~re.UNICODE)
            elif isinstance(v, str):
                out["pattern"] = v
            else:
                return None
        elif isinstance(v, (str, int, float, bool)) or v is None:
            out[k_str] = v
        elif isinstance(v, (list, tuple, set, frozenset)):
            out[k_str] = [str(x) for x in v]
    return out if "pattern" in out else None


class _CachedHookCaller:
    """Lightweight pluggy-compatible `.pm.hook` proxy backed by cached declarative manifests."""

    def __init__(self, snap: Mapping[str, Any]) -> None:
        self._snap = snap

    def register_gate0_rules(self) -> list[list[dict[str, Any]]]:
        rules = self._snap.get("gate0_rules")
        return [list(rules)] if isinstance(rules, list) and rules else []

    def register_command_advisor(self) -> list[list[dict[str, Any]]]:
        items = self._snap.get("command_advisor")
        return [list(items)] if isinstance(items, list) and items else []

    def register_skill_chains(self) -> list[list[dict[str, Any]]]:
        items = self._snap.get("skill_chains")
        return [list(items)] if isinstance(items, list) and items else []

    def register_palace_wings(self) -> list[list[dict[str, Any]]]:
        items = self._snap.get("palace_wings")
        return [list(items)] if isinstance(items, list) and items else []

    def register_security_profiles(self) -> list[list[dict[str, Any]]]:
        items = self._snap.get("security_profiles")
        return [list(items)] if isinstance(items, list) and items else []

    def register_pretool_middleware(self) -> list[Any]:
        return []

    def register_posttool_verifiers(self) -> list[Any]:
        return []


class _CachedPluginManagerProxy:
    def __init__(self, snap: Mapping[str, Any]) -> None:
        self.hook = _CachedHookCaller(snap)


@dataclass(frozen=True, slots=True)
class _CachedPackEntry:
    name: str
    version: str
    protocol: str
    tier: str
    path: Path | None
    private_quarantined: bool
    allow_public_release: bool
    entry_module: str | None
    plugin_class: str | None
    description: str
    source: str

    def to_dict(self) -> dict[str, Any]:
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
            "description": self.description,
            "source": self.source,
        }


class _CachedHookRegistryProxy:
    """Zero-import fast-path PackRegistry proxy for declarative lifecycle hooks."""

    is_cached_proxy: bool = True

    def __init__(self, config: TqrConfig, snap: Mapping[str, Any]) -> None:
        self.config = config
        self.snap = snap
        self.pm = _CachedPluginManagerProxy(snap)
        self.load_errors: list[str] = []
        raw_packs = snap.get("packs")
        self._packs: list[_CachedPackEntry] = []
        if isinstance(raw_packs, list):
            for item in raw_packs:
                if not isinstance(item, Mapping):
                    continue
                raw_path_val = item.get("path")
                self._packs.append(
                    _CachedPackEntry(
                        name=str(item.get("name") or "pack"),
                        version=str(item.get("version") or "0.0.0"),
                        protocol=str(
                            item.get("protocol")
                            or item.get("pack_protocol")
                            or "harness-pack/v1"
                        ),
                        tier=str(item.get("tier") or "public"),
                        path=Path(str(raw_path_val)) if raw_path_val else None,
                        private_quarantined=bool(item.get("private_quarantined", False)),
                        allow_public_release=bool(item.get("allow_public_release", True)),
                        entry_module=(
                            str(item["entry_module"])
                            if item.get("entry_module")
                            else None
                        ),
                        plugin_class=(
                            str(item["plugin_class"])
                            if item.get("plugin_class")
                            else None
                        ),
                        description=str(item.get("description") or ""),
                        source=str(item.get("source") or "cached"),
                    )
                )

    def list_packs(self) -> list[_CachedPackEntry]:
        return list(self._packs)


def _build_fast_meta(config: TqrConfig, state_dir: Path) -> dict[str, Any]:
    """Capture exact stat mtime_ns/size + directory entry counts for C-builtin fast-path coherency."""
    current_link = config.state_dir / "current"
    current_target = ""
    if current_link.exists() or current_link.is_symlink():
        with contextlib.suppress(OSError):
            current_target = current_link.resolve().name

    watch_dirs, meta_files = _collect_hook_manifest_watch_targets(config)
    dir_counts: list[list[Any]] = []
    for wd in watch_dirs:
        if wd.is_dir():
            try:
                dir_counts.append([str(wd), len(os.listdir(wd))])
            except OSError:
                dir_counts.append([str(wd), -1])
        else:
            dir_counts.append([str(wd), -1])

    meta_mtimes: list[list[Any]] = []
    for mf in meta_files:
        try:
            st = mf.stat()
            meta_mtimes.append([str(mf), st.st_mtime_ns, st.st_size])
        except OSError:
            meta_mtimes.append([str(mf), -1, -1])

    try:
        cfg_st = os.stat(config.config_dir)
        cfg_dev_ino = f"{cfg_st.st_dev}:{cfg_st.st_ino}"
    except OSError:
        cfg_dev_ino = ""

    cur_dev_ino = ""
    if current_link.exists():
        with contextlib.suppress(OSError):
            cst = os.stat(current_link)
            cur_dev_ino = f"{cst.st_dev}:{cst.st_ino}"

    return {
        "config_dir_real": os.path.realpath(str(config.config_dir)),
        "config_dev_ino": cfg_dev_ino,
        "hook_state_dir": str(state_dir),
        "obs_logs_db": str(config.state_dir / "observability" / "logs.sqlite3"),
        "current_link": str(current_link),
        "current_target": current_target,
        "current_dev_ino": cur_dev_ino,
        "dir_counts": dir_counts,
        "meta_mtimes": meta_mtimes,
    }


def _render_fast_meta_tsv(snap: Mapping[str, Any]) -> str:
    """Render zero-JSON TSV sidecar for <25ms pure-C `posix` + `_json` hook fast path."""
    fmeta = snap.get("fast_meta")
    if not isinstance(fmeta, Mapping):
        return ""
    pre_tools = ",".join(str(x) for x in (snap.get("callable_pretool_tools") or ()))
    rows: list[str] = [
        f"CFG\t{fmeta.get('config_dev_ino', '')}",
        f"HDIR\t{fmeta.get('hook_state_dir', '')}",
        f"OBS\t{fmeta.get('obs_logs_db', '')}",
        f"CUR\t{fmeta.get('current_link', '')}\t{fmeta.get('current_dev_ino', '')}",
        (
            f"FLG\t{int(bool(snap.get('has_callable_gate0')))}"
            f"\t{int(bool(snap.get('has_wildcard_callable_pretool')))}"
            f"\t{int(bool(snap.get('has_callable_posttool')))}"
            f"\t{pre_tools}"
        ),
    ]
    for dp, cnt in fmeta.get("dir_counts") or ():
        rows.append(f"DIR\t{dp}\t{cnt}")
    for fp, ns, sz in fmeta.get("meta_mtimes") or ():
        rows.append(f"ST\t{fp}\t{ns}\t{sz}")
    return "\n".join(rows) + "\n"


def _build_hook_manifest_snapshot(
    fingerprint: str,
    registry: PackRegistry,
    *,
    config: TqrConfig | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    from tqr.sdk.bridges import (
        collect_command_advisor,
        collect_gate0_rules,
        collect_palace_wings,
        collect_posttool_verifiers,
        collect_pretool_middleware,
        collect_security_profiles,
        collect_skill_chains,
    )

    raw_gate0 = collect_gate0_rules(registry)
    declarative_gate0: list[dict[str, Any]] = []
    has_callable_gate0 = False
    for rule in raw_gate0:
        if callable(rule):
            has_callable_gate0 = True
            continue
        ser = _serialize_declarative_gate0_rule(rule)
        if ser is not None:
            declarative_gate0.append(ser)
        else:
            has_callable_gate0 = True

    pretool_specs = collect_pretool_middleware(registry)
    has_callable_pretool = False
    has_wildcard_callable_pretool = False
    callable_pretool_tools: set[str] = set()
    for pre_spec in pretool_specs:
        if pre_spec.handler is not None:
            has_callable_pretool = True
            tools_norm = [str(t).strip().lower() for t in pre_spec.tools if str(t).strip()]
            if not tools_norm or "*" in tools_norm:
                has_wildcard_callable_pretool = True
            else:
                callable_pretool_tools.update(tools_norm)

    posttool_specs = collect_posttool_verifiers(registry)
    has_callable_posttool = any(post_spec.handler is not None for post_spec in posttool_specs)

    advisors = [entry.to_dict() for entry in collect_command_advisor(registry)]
    chains = [chain.to_dict() for chain in collect_skill_chains(registry)]
    sec_profiles = [prof.to_dict() for prof in collect_security_profiles(registry)]
    wings_compact = [
        {
            "id": str(w.get("id") or w.get("wing_id") or ""),
            "name": str(w.get("name") or ""),
            "pack": str(w.get("pack") or ""),
            "tier": str(w.get("tier") or "public"),
        }
        for w in collect_palace_wings(registry)
        if isinstance(w, Mapping) and (w.get("id") or w.get("wing_id"))
    ]
    packs_compact = [p.to_dict() for p in registry.list_packs()]

    snap_out: dict[str, Any] = {
        "schema_version": "1.1",
        "fingerprint": fingerprint,
        "has_callable_gate0": has_callable_gate0,
        "has_callable_pretool": has_callable_pretool,
        "has_wildcard_callable_pretool": has_wildcard_callable_pretool,
        "callable_pretool_tools": sorted(callable_pretool_tools),
        "has_callable_posttool": has_callable_posttool,
        "packs": packs_compact,
        "gate0_rules": declarative_gate0,
        "command_advisor": advisors,
        "skill_chains": chains,
        "palace_wings": wings_compact,
        "security_profiles": sec_profiles,
    }
    if config is not None and state_dir is not None:
        snap_out["fast_meta"] = _build_fast_meta(config, state_dir)
    return snap_out


def _resolve_fast_hook_registry(
    config: TqrConfig,
    *,
    event_name: str,
    tool_name: str = "",
) -> Any:
    """Return a <2ms cached declarative registry proxy on cache hit, or discover & populate cache."""
    state_dir = _hook_state_dir(config)
    cache_path = state_dir / "hook_manifest_cache.json"
    fingerprint = _compute_hook_manifest_fingerprint(config)

    cached = _read_json_dict(cache_path)
    if cached.get("fingerprint") == fingerprint and isinstance(cached.get("packs"), list):
        needs_full = False
        norm_tool = tool_name.strip().lower()
        if event_name == "PostToolUse":
            if bool(cached.get("has_callable_posttool")) and (
                not norm_tool or norm_tool in _MUTATING_TOOLS
            ):
                needs_full = True
        elif event_name not in {
            "SessionStart",
            "PostInvocation",
            "Stop",
            "PreCompact",
            "SessionEnd",
            "Notification",
        }:
            if bool(cached.get("has_callable_gate0")):
                needs_full = True
            elif event_name == "PreToolUse":
                pre_tools = cached.get("callable_pretool_tools")
                if bool(cached.get("has_wildcard_callable_pretool")):
                    needs_full = True
                elif isinstance(pre_tools, list):
                    if norm_tool and norm_tool in pre_tools:
                        needs_full = True
                elif bool(cached.get("has_callable_pretool")):
                    needs_full = True
        if not needs_full:
            return _CachedHookRegistryProxy(config, cached)

    from tqr.sdk.registry import PackRegistry

    discovered = PackRegistry.discover(config)
    if not discovered.load_errors:
        snap = _build_hook_manifest_snapshot(
            fingerprint,
            discovered,
            config=config,
            state_dir=state_dir,
        )
        with (
            contextlib.suppress(OSError),
            _flock_path(state_dir / ".hook_manifest_cache.flock"),
        ):
            _atomic_write_json_0600(cache_path, snap)
            meta_tsv = _render_fast_meta_tsv(snap)
            if meta_tsv:
                meta_path = state_dir / "hook_manifest_cache.meta"
                fd_m, tmp_m = tempfile.mkstemp(prefix=".hook_meta.tmp.", dir=str(state_dir))
                try:
                    with contextlib.suppress(OSError):
                        os.fchmod(fd_m, 0o600)
                    with os.fdopen(fd_m, "w", encoding="utf-8") as mfh:
                        mfh.write(meta_tsv)
                        mfh.flush()
                        os.fsync(mfh.fileno())
                    os.replace(tmp_m, meta_path)
                    with contextlib.suppress(OSError):
                        os.chmod(meta_path, 0o600)
                except BaseException:
                    Path(tmp_m).unlink(missing_ok=True)
                    raise
    return discovered


def _read_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _conversation_key(payload: Mapping[str, Any]) -> str:
    raw = str(
        payload.get("conversationId")
        or payload.get("sessionId")
        or payload.get("session_id")
        or payload.get("worker_id")
        or "default"
    ).strip()
    cleaned = _SAFE_CONV_RE.sub("_", raw).strip("_.")
    return (cleaned or "default")[:64]


def _extract_tool_call(payload: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Extract normalized (tool_name, args_dict) supporting agy 1.6.4 toolCall and legacy shapes."""
    tc = payload.get("toolCall")
    if isinstance(tc, Mapping):
        name = str(tc.get("name") or "").strip().lower()
        raw_args = tc.get("args")
        args = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        return name, args
    name = str(
        payload.get("toolName") or payload.get("tool_name") or payload.get("tool") or ""
    ).strip().lower()
    raw_in = payload.get("toolInput") or payload.get("tool_input")
    args = dict(raw_in) if isinstance(raw_in, Mapping) else {}
    return name, args


def _extract_prompt(payload: Mapping[str, Any]) -> str:
    for key in ("lastUserInput", "prompt", "user_prompt", "query", "message", "text"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_command(payload: Mapping[str, Any], args: Mapping[str, Any]) -> str:
    for src in (args, payload):
        for key in ("CommandLine", "command", "cmd"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _extract_paths(payload: Mapping[str, Any], args: Mapping[str, Any]) -> list[str]:
    paths: list[str] = []
    for src in (args, payload):
        for key in ("Path", "AbsolutePath", "TargetFile", "path", "file_path", "target", "filename"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
    return list(dict.fromkeys(paths))


def _trim_text(text: str, limit: int) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    if limit <= 3:
        return cleaned[:limit]
    return cleaned[: limit - 3].rstrip() + "..."


def _is_complex_initial_prompt(prompt: str, payload: Mapping[str, Any]) -> bool:
    if isinstance(payload.get("requested_skills"), list) and payload["requested_skills"]:
        return True
    if any(marker in prompt for marker in ("domain:", "pack:", "@")):
        return True
    score = 0
    if len(prompt) >= 120:
        score += 1
    if len(prompt) >= 240:
        score += 1
    if "\n" in prompt or len(prompt.split(";")) >= 2:
        score += 1
    cues = _COMPLEX_PROMPT_CUE_RE.findall(prompt)
    if len(cues) >= 2:
        score += 2
    elif len(cues) == 1 and len(prompt) >= 60:
        score += 1
    return score >= 2


def _build_preinvocation_advisory(
    prompt: str,
    config: TqrConfig,
    registry: PackRegistry,
    mw_advisories: list[dict[str, Any]],
) -> str:
    """Query CommandAdvisor and SkillChainSpec to emit a compact <= 1,200-char advisory."""
    from tqr.sdk.bridges import PackBridgeHub

    prompt_low = prompt.lower()
    prompt_tokens = set(_WORD_TOK_RE.findall(prompt_low))
    hub = PackBridgeHub(registry)

    matched_chains: list[str] = []
    for chain in hub.skill_chains():
        hit = any(kw.lower() in prompt_low for kw in chain.trigger_keywords if kw)
        if not hit and chain.chain_id.lower() in prompt_low:
            hit = True
        if hit:
            steps = " -> ".join(chain.skills[:6]) if chain.skills else chain.chain_id
            matched_chains.append(f"{chain.chain_id}: {steps}")
        if len(matched_chains) >= 3:
            break

    matched_cmds: list[str] = []
    for entry in hub.command_advisor():
        if entry.quarantined:
            continue
        tags = {t.lower() for t in entry.tags if t}
        overlap = tags & prompt_tokens
        if overlap or (entry.category and entry.category.lower() in prompt_tokens):
            matched_cmds.append(f"`{entry.command}`")
        if len(matched_cmds) >= 3:
            break

    extra_notes: list[str] = []
    for adv in mw_advisories[:3]:
        msg = str(adv.get("message") or "").strip()
        if msg and msg not in extra_notes:
            extra_notes.append(msg)

    if not matched_chains and not matched_cmds and not extra_notes:
        return ""

    parts: list[str] = [f"[{config.identity.display_name} JIT Advisory]"]
    if matched_chains:
        parts.append("Skill chains: " + "; ".join(matched_chains))
    if matched_cmds:
        parts.append("Recommended commands: " + ", ".join(matched_cmds))
    for note in extra_notes:
        parts.append(note)
    return _trim_text(" | ".join(parts), MAX_PREINVOCATION_ADVISORY_CHARS)


def _lookup_kaizen_experiences(
    config: TqrConfig,
    query_tokens: set[str],
) -> list[str]:
    """Read-only lookup of <data_dir>/vaults/kaizen/experiences/index.json for recovery hints."""
    index_path = config.vaults_dir / "kaizen" / "experiences" / "index.json"
    if not index_path.is_file():
        return []
    try:
        raw = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    records: list[dict[str, Any]] = []
    if isinstance(raw, list):
        records = [item for item in raw if isinstance(item, dict)]
    elif isinstance(raw, dict):
        for key in ("experiences", "entries", "items"):
            val = raw.get(key)
            if isinstance(val, list):
                records = [item for item in val if isinstance(item, dict)]
                break

    hints: list[str] = []
    for rec in records:
        haystack = " ".join(
            str(rec.get(k) or "")
            for k in ("id", "title", "symptom", "error", "pattern", "tags", "fix", "resolution")
        ).lower()
        if query_tokens and any(tok in haystack for tok in query_tokens):
            fix = str(
                rec.get("resolution")
                or rec.get("fix")
                or rec.get("remediation")
                or rec.get("summary")
                or rec.get("title")
                or ""
            ).strip()
            if fix:
                hints.append(f"Kaizen: {fix}")
            if len(hints) >= 2:
                break
    return hints


def _build_deduplicated_recovery_card(
    cmd: str,
    err_text: str,
    cwd: str,
    config: TqrConfig,
    registry: PackRegistry,
) -> str:
    """Build a single deduplicated <= 1,000-char recovery card from Advisor, git_cortex, and Kaizen."""
    combined = f"{cmd} {err_text}".strip()
    tokens = {t for t in _WORD_TOK_RE.findall(combined.lower()) if len(t) >= 3}
    hints: list[str] = []

    # 1. CommandAdvisor (quarantined replacements or matching command tags)
    from tqr.sdk.bridges import PackBridgeHub

    hub = PackBridgeHub(registry)
    for entry in hub.command_advisor():
        if entry.quarantined and entry.command and entry.command in cmd:
            repl = f" Use `{entry.replacement}`." if entry.replacement else ""
            hints.append(f"Advisor: `{entry.command_id}` quarantined.{repl}")
        elif not entry.quarantined and entry.tags and ({t.lower() for t in entry.tags} & tokens):
            hints.append(f"Advisor: try `{entry.command}` ({entry.description[:80]}).")
        if len(hints) >= 2:
            break

    # 2. Optional git_cortex sibling bridge (fail-open, single deduplicated hint)
    with contextlib.suppress(Exception):
        from tqr.bridges.siblings import bridge_cortex_status

        cortex_root = Path(cwd) if cwd and Path(cwd).is_dir() else None
        cortex_info = bridge_cortex_status(root_path=cortex_root)
        if cortex_info.get("backend") == "sibling:git_cortex" and cortex_info.get("is_git_repo"):
            hints.append(
                f"Cortex: git_cortex ready on {cortex_info.get('root_path')}; "
                "inspect recent diffs/history before retrying."
            )

    # 3. Kaizen experience vault index (<data_dir>/vaults/kaizen/experiences/index.json)
    hints.extend(_lookup_kaizen_experiences(config, tokens))

    # 4. Built-in deterministic error patterns
    for regex, advice in _BUILTIN_RECOVERY_HINTS:
        if regex.search(combined):
            hints.append(advice)

    if not hints:
        hints.append(
            "Inspect stderr, verify command arguments and environment, and avoid repeating the same failing call."
        )

    # Deduplicate case-insensitively while preserving order.
    deduped: list[str] = []
    seen_norm: set[str] = set()
    for item in hints:
        norm = " ".join(item.lower().split())
        if norm and norm not in seen_norm:
            seen_norm.add(norm)
            deduped.append(item.strip())

    header = f"[{config.identity.display_name} Recovery] Command failed"
    if cmd:
        header += f" (`{_trim_text(cmd, 80)}`)"
    body = "; ".join(deduped[:4])
    return _trim_text(f"{header}: {body}", MAX_RECOVERY_CARD_CHARS)


def _increment_command_strike(config: TqrConfig, conv_key: str) -> int:
    """Increment and return per-conversation command failure streak."""
    streak_path = config.state_dir / "hooks_failure_streak.json"
    with (
        contextlib.suppress(OSError),
        _flock_path(config.state_dir / ".hooks_failure_streak.flock"),
    ):
        doc = _read_json_dict(streak_path)
        streaks_raw = doc.get("streaks")
        streaks: dict[str, int] = (
            {str(k): int(v) for k, v in streaks_raw.items() if isinstance(v, int)}
            if isinstance(streaks_raw, dict)
            else {}
        )
        count = streaks.get(conv_key, 0) + 1
        streaks[conv_key] = count
        doc["schema_version"] = "1.0"
        doc["streaks"] = streaks
        _atomic_write_json_0600(streak_path, doc)
        return count
    return 1


def _read_command_strike(config: TqrConfig, conv_key: str) -> int:
    streak_path = config.state_dir / "hooks_failure_streak.json"
    doc = _read_json_dict(streak_path)
    streaks = doc.get("streaks")
    if isinstance(streaks, dict) and isinstance(streaks.get(conv_key), int):
        return int(streaks[conv_key])
    return 0


def _reset_command_strike(config: TqrConfig, conv_key: str) -> None:
    streak_path = config.state_dir / "hooks_failure_streak.json"
    if not streak_path.is_file():
        return
    with (
        contextlib.suppress(OSError),
        _flock_path(config.state_dir / ".hooks_failure_streak.flock"),
    ):
        doc = _read_json_dict(streak_path)
        streaks = doc.get("streaks")
        if isinstance(streaks, dict) and streaks.get(conv_key, 0) != 0:
            streaks[conv_key] = 0
            _atomic_write_json_0600(streak_path, doc)


def _record_agy_hook_telemetry(
    state_dir: Path,
    *,
    event_name: str,
    tool_name: str,
    blocked: bool,
    elapsed_ms: float,
    output_chars: int,
) -> None:
    """Append compact 0600 JSONL hook telemetry for /api/v1/agy/hooks-telemetry (fail-open)."""
    tel_path = state_dir / "telemetry.jsonl"
    record = {
        "ts": round(time.time(), 3),
        "event": event_name,
        "tool": tool_name,
        "blocked": blocked,
        "elapsed_ms": round(elapsed_ms, 3),
        "output_chars": output_chars,
    }
    line_bytes = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )
    with contextlib.suppress(OSError):
        tel_path.parent.mkdir(parents=True, exist_ok=True)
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
            os.write(fd, line_bytes)
        finally:
            if _fcntl is not None:
                with contextlib.suppress(OSError):
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
            os.close(fd)


def evaluate_agy_hook_event(
    event_name: str,
    payload: dict[str, Any] | None = None,
    *,
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
    max_chars: int = MAX_HOOK_OUTPUT_CHARS,
    fail_closed: bool = False,
    now_ts: float | None = None,
) -> tuple[dict[str, Any], bool]:
    """Evaluate one of the 6 agy 1.6.4 lifecycle events and return (strict_protojson, blocked)."""
    t0 = time.perf_counter()
    resolved_config = config if config is not None else load_config()
    event_payload: dict[str, Any] = payload if isinstance(payload, dict) else {}
    resolved_event = (
        event_name
        or str(
            event_payload.get("hookEventName")
            or event_payload.get("hook_event_name")
            or event_payload.get("event")
            or "PreToolUse"
        )
    )
    proto_dict, blocked = _evaluate_agy_hook_event_core(
        resolved_event,
        event_payload,
        config=resolved_config,
        registry=registry,
        max_chars=max_chars,
        fail_closed=fail_closed,
        now_ts=now_ts,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    t_name, _ = _extract_tool_call(event_payload)
    out_chars = len(json.dumps(proto_dict, ensure_ascii=True, separators=(",", ":")))
    _record_agy_hook_telemetry(
        _hook_state_dir(resolved_config),
        event_name=resolved_event,
        tool_name=t_name,
        blocked=blocked,
        elapsed_ms=elapsed_ms,
        output_chars=out_chars,
    )
    if (resolved_config.state_dir / "observability" / "logs.sqlite3").is_file():
        with contextlib.suppress(Exception):
            from tqr.observability.store import emit_runtime_log

            emit_runtime_log(
                resolved_config,
                f"AGY hook {resolved_event} ({'blocked' if blocked else 'allowed'})",
                level="WARN" if blocked else "INFO",
                service="hook-runner",
                component=resolved_event,
                event_code="HOOK_AGY_EVAL",
                duration_ms=elapsed_ms,
                context={"tool": t_name, "blocked": blocked, "output_chars": out_chars},
                only_if_initialized=True,
            )
    return proto_dict, blocked


def _record_tracked_write_locked(state_dir: Path, conv_key: str, written: list[str]) -> None:
    writes_path = state_dir / f"writes_{conv_key}.json"
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".writes_{conv_key}.flock"),
    ):
        wdoc = _read_json_dict(writes_path)
        prev_files = wdoc.get("files")
        files_list = (
            [str(x) for x in prev_files if isinstance(x, str)]
            if isinstance(prev_files, list)
            else []
        )
        for p in written:
            if p not in files_list:
                files_list.append(p)
        _atomic_write_json_0600(
            writes_path,
            {"files": files_list[-50:], "verified": False, "prompted_once": False},
        )


def _mark_writes_verified_locked(state_dir: Path, conv_key: str) -> None:
    writes_path = state_dir / f"writes_{conv_key}.json"
    if not writes_path.is_file():
        return
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".writes_{conv_key}.flock"),
    ):
        if not writes_path.is_file():
            return
        wdoc = _read_json_dict(writes_path)
        wdoc["verified"] = True
        wdoc["prompted_once"] = False
        _atomic_write_json_0600(writes_path, wdoc)


def _consume_writes_latch_locked(state_dir: Path, conv_key: str) -> list[str]:
    writes_path = state_dir / f"writes_{conv_key}.json"
    if not writes_path.is_file():
        return []
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".writes_{conv_key}.flock"),
    ):
        if not writes_path.is_file():
            return []
        wdoc = _read_json_dict(writes_path)
        tracked_files = wdoc.get("files")
        if (
            isinstance(tracked_files, list)
            and len(tracked_files) > 0
            and wdoc.get("verified") is not True
            and wdoc.get("prompted_once") is not True
        ):
            wdoc["prompted_once"] = True
            _atomic_write_json_0600(writes_path, wdoc)
            return [str(f) for f in tracked_files]
    return []


def _write_recovery_card_locked(
    state_dir: Path,
    conv_key: str,
    *,
    card: str,
    cmd: str,
    err_text: str,
    strikes: int,
) -> None:
    recovery_path = state_dir / f"recovery_{conv_key}.json"
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".recovery_{conv_key}.flock"),
    ):
        _atomic_write_json_0600(
            recovery_path,
            {
                "card": card,
                "command": _trim_text(cmd, 160),
                "error": _trim_text(err_text, 240),
                "strikes": strikes,
            },
        )


def _clear_recovery_card_locked(state_dir: Path, conv_key: str) -> None:
    recovery_path = state_dir / f"recovery_{conv_key}.json"
    if not recovery_path.is_file():
        return
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".recovery_{conv_key}.flock"),
    ):
        recovery_path.unlink(missing_ok=True)


def _pop_recovery_card_locked(state_dir: Path, conv_key: str) -> dict[str, Any]:
    recovery_path = state_dir / f"recovery_{conv_key}.json"
    if not recovery_path.is_file():
        return {}
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".recovery_{conv_key}.flock"),
    ):
        if not recovery_path.is_file():
            return {}
        rec = _read_json_dict(recovery_path)
        recovery_path.unlink(missing_ok=True)
        return rec
    return {}


def _eval_agy_session_start(
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
    effective_cap: int,
    get_reg: Any,
    fail_closed: bool,
    now_ts: float | None,
) -> tuple[dict[str, Any], bool]:
    del fail_closed, now_ts
    has_session_marker = any(
        event_payload.get(k)
        for k in ("conversationId", "sessionId", "session_id", "cwd", "workspacePaths")
    )
    if not has_session_marker:
        return {}, False
    seen_path = state_dir / "session_start_seen.json"
    already_seen = False
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / ".session_start_seen.flock"),
    ):
        seen_doc = _read_json_dict(seen_path)
        raw_ids = seen_doc.get("conversations")
        seen_ids: list[str] = (
            [str(x) for x in raw_ids if isinstance(x, str)]
            if isinstance(raw_ids, list)
            else []
        )
        if conv_key in seen_ids:
            already_seen = True
        else:
            seen_ids.append(conv_key)
            seen_ids = seen_ids[-MAX_TRACKED_SESSIONS:]
            _atomic_write_json_0600(seen_path, {"conversations": seen_ids})
    if already_seen:
        return {}, False
    resolved_registry = get_reg()
    packs_count = len(resolved_registry.list_packs())
    summary = _trim_text(
        f"[{config.identity.display_name} Harness] Session active "
        f"(profile={config.active_profile}, packs={packs_count}). "
        "Orchestration: enforce Bernstein-disjoint parallel write sets, flash tier for >3-file "
        "recon, SDD spec->plan->test-locked build, author!=verifier separation, and Gate-0 "
        "security/budget ceilings.",
        min(MAX_SESSION_START_CHARS, effective_cap - 128),
    )
    return {"injectSteps": [{"systemMessage": {"systemMessage": summary}}]}, False


def _classify_mode_fast(prompt: str) -> str:
    """Classify an auto-mode task prompt into one of five concrete operating modes."""
    tokens = _WORD_TOK_RE.findall(prompt.lower())
    if not tokens:
        return "plan"
    scores: dict[str, int] = dict.fromkeys(_MODE_POSTURES, 0)
    for tok in tokens:
        for mode_name, keywords in _MODE_CLASSIFY_KEYWORDS.items():
            if tok in keywords:
                scores[mode_name] += 1
    best_mode = max(scores, key=lambda m: (scores[m], 1 if m == "plan" else 0))
    return best_mode if scores[best_mode] > 0 else "plan"


def _resolve_env_session_scope(config: TqrConfig) -> dict[str, Any] | None:
    """Read optional session scope JSON from <ENV_PREFIX>_SESSION_SCOPE or TQR_SESSION_SCOPE."""
    for env_key in dict.fromkeys((f"{config.identity.env_prefix}_SESSION_SCOPE", "TQR_SESSION_SCOPE")):
        raw_val = os.environ.get(env_key, "").strip()
        if not raw_val:
            continue
        scope_path = Path(raw_val).expanduser()
        if scope_path.suffix.lower() != ".json":
            continue
        with contextlib.suppress(OSError, json.JSONDecodeError, ValueError):
            if scope_path.is_file() and scope_path.stat().st_size <= _SCOPE_MAX_BYTES:
                parsed = json.loads(scope_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    return parsed
    return None


def _read_active_conv_scope(
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
) -> dict[str, Any] | None:
    """Read per-conversation scope state, falling back to env SESSION_SCOPE."""
    conv_path = state_dir / f"conv_scope_{conv_key}.json"
    if conv_path.is_file():
        with contextlib.suppress(OSError, json.JSONDecodeError, ValueError):
            if conv_path.stat().st_size <= _SCOPE_MAX_BYTES:
                parsed = json.loads(conv_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    return parsed
    return _resolve_env_session_scope(config)


def _write_active_conv_scope(
    state_dir: Path,
    conv_key: str,
    scope_doc: Mapping[str, Any],
) -> None:
    """Atomically persist per-conversation mode/posture scope with 0600 permissions."""
    conv_path = state_dir / f"conv_scope_{conv_key}.json"
    with (
        contextlib.suppress(OSError),
        _flock_path(state_dir / f".conv_scope_{conv_key}.flock"),
    ):
        _atomic_write_json_0600(conv_path, dict(scope_doc))


def _is_path_under_dir(raw_path: str, allowed_root: str) -> bool:
    if not raw_path or not allowed_root:
        return False
    norm_root = os.path.normpath(os.path.abspath(allowed_root))
    norm_target = os.path.normpath(os.path.abspath(raw_path))
    if norm_target == norm_root:
        return True
    prefix = norm_root if norm_root.endswith(os.sep) else (norm_root + os.sep)
    return norm_target.startswith(prefix)


def _is_allowed_mode_write_path(
    raw_path: str,
    *,
    posture: str,
    artifact_dir: str,
) -> bool:
    cleaned = raw_path.strip()
    if not cleaned or ".." in Path(cleaned).parts:
        return False
    norm = cleaned.replace("\\", "/")
    if _is_path_under_dir(cleaned, "/tmp"):
        return True
    if posture == "read_only_workspace":
        if artifact_dir and _is_path_under_dir(cleaned, artifact_dir):
            return True
        if "/.gemini/" in norm and "/brain/" in norm:
            return True
    return False


def _extract_mcp_tool_for_guard(
    tool_name: str,
    tool_args: Mapping[str, Any],
    event_payload: Mapping[str, Any],
) -> tuple[str, str]:
    server_name = str(
        tool_args.get("ServerName")
        or tool_args.get("server_name")
        or event_payload.get("ServerName")
        or ""
    ).strip()
    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        if len(parts) >= 3:
            return parts[1].strip(), parts[-1].strip().lower()
        return server_name, parts[-1].strip().lower()
    mcp_tool = ""
    for src in (tool_args, event_payload):
        for key in ("ToolName", "tool_name", "toolName", "name"):
            val = src.get(key)
            if isinstance(val, str) and val.strip() and val.strip().lower() != "call_mcp_tool":
                mcp_tool = val.strip().lower()
                break
        if mcp_tool:
            break
    return server_name, mcp_tool


def _build_mode_aware_brief(
    prompt: str,
    mode_name: str,
    posture: str,
    config: TqrConfig,
    registry: PackRegistry,
    state_dir: Path,
    mw_advisories: list[dict[str, Any]],
) -> str:
    """Build a compact <= 1,800-char mode-aware Task Brief for PreInvocation."""
    from tqr.sdk.bridges import PackBridgeHub

    prompt_low = prompt.lower()
    prompt_tokens = set(_WORD_TOK_RE.findall(prompt_low))
    hub = PackBridgeHub(registry)

    matched_chains: list[str] = []
    for chain in hub.skill_chains():
        hit = any(kw.lower() in prompt_low for kw in chain.trigger_keywords if kw)
        if not hit and chain.chain_id.lower() in prompt_low:
            hit = True
        if hit:
            steps = " -> ".join(chain.skills[:5]) if chain.skills else chain.chain_id
            matched_chains.append(f"{chain.chain_id}: {steps}")
        if len(matched_chains) >= 2:
            break

    matched_cmds: list[str] = []
    for entry in hub.command_advisor():
        if entry.quarantined:
            continue
        tags = {t.lower() for t in entry.tags if t}
        if (tags & prompt_tokens) or (entry.category and entry.category.lower() in prompt_tokens):
            matched_cmds.append(f"`{entry.command}`")
        if len(matched_cmds) >= 3:
            break

    cap_packs: list[str] = []
    idx_path = state_dir / "capability_index.json"
    if idx_path.is_file():
        idx_doc = _read_json_dict(idx_path)
        raw_packs = idx_doc.get("packs")
        if isinstance(raw_packs, list):
            for rec in raw_packs:
                if not isinstance(rec, Mapping):
                    continue
                rec_modes = rec.get("modes")
                if isinstance(rec_modes, list) and mode_name in rec_modes:
                    pname = str(rec.get("name") or "").strip()
                    if pname and pname not in cap_packs:
                        cap_packs.append(pname)
                if len(cap_packs) >= 8:
                    break

    fsm_seq = " -> ".join(_MODE_FSM_STATES.get(mode_name, _MODE_FSM_STATES["plan"]))
    parts: list[str] = [
        f"[{config.identity.display_name} Mode Brief | mode={mode_name} | posture={posture}]",
        f"FSM: {fsm_seq}",
    ]
    if cap_packs:
        parts.append("Packs: " + ", ".join(cap_packs))
    if matched_chains:
        parts.append("Skill chains: " + "; ".join(matched_chains))
    if matched_cmds:
        parts.append("Commands: " + ", ".join(matched_cmds))
    if mode_name == "plan":
        parts.append(
            "Mandate: Synthesize skill-chaining + StateFuzz transitions, verify constraints "
            "read-only, and proactively add high-value omitted safeguards / nice-to-have "
            "features to the plan."
        )
    elif mode_name == "research":
        parts.append("Mandate: Read-only reconnaissance; use flash tier for >3-file scans.")
    elif mode_name == "review":
        parts.append("Mandate: Independent read-only critique; verify Gate-0 and invariants.")
    elif mode_name == "release":
        parts.append("Mandate: Dry-run first, allowlist/receipt parity, and rollback readiness.")
    else:
        parts.append("Mandate: Test-locked build, Bernstein-disjoint edits, and Gate-0 checks.")
    for adv in mw_advisories[:2]:
        msg = str(adv.get("message") or "").strip()
        if msg:
            parts.append(msg)
    parts.append("Switch phase: @plan, @implement, @research, @review, or @release.")
    return _trim_text(" | ".join(parts), MAX_MODE_BRIEF_CHARS)


def _eval_agy_pre_invocation(
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
    effective_cap: int,
    get_reg: Any,
    fail_closed: bool,
    now_ts: float | None,
) -> tuple[dict[str, Any], bool]:
    inv_num = event_payload.get("invocationNum")
    if isinstance(inv_num, int) and not isinstance(inv_num, bool) and inv_num > 0:
        return {}, False
    prompt = _extract_prompt(event_payload)
    if not prompt:
        return {}, False
    from tqr.hooks.middleware import run_middleware_pipeline

    resolved_registry = get_reg()
    mw_res = run_middleware_pipeline(
        "PreInvocation",
        event_payload,
        config=config,
        registry=resolved_registry,
        fail_closed=fail_closed,
        now_ts=now_ts,
    )
    if mw_res.violations:
        reason_parts = [
            f"[{v.get('rule_id', 'GATE0')}] {v.get('message', 'Blocked by policy.')}"
            for v in mw_res.violations[:4]
        ]
        msg = _trim_text(
            f"{config.identity.display_name} Gate-0 blocked prompt: " + "; ".join(reason_parts),
            min(800, effective_cap - 128),
        )
        return {
            "injectSteps": [{"errorMessage": {"userMessage": msg}}],
            "terminationBehavior": "terminate",
        }, True

    if _PRECOMPILED_BRIEF_MARKER in prompt:
        m_mode = _PRECOMPILED_MODE_RE.search(prompt)
        parsed_mode = _MODE_ALIASES.get((m_mode.group(1) if m_mode else "").lower(), "plan")
        if parsed_mode == "auto":
            parsed_mode = _classify_mode_fast(prompt)
        env_scope = _resolve_env_session_scope(config) or {}
        scope_doc = dict(env_scope)
        scope_doc["mode"] = parsed_mode
        scope_doc["posture"] = str(
            env_scope.get("posture") or _MODE_POSTURES.get(parsed_mode, "workspace_write_guarded")
        )
        scope_doc["source"] = "precompiled"
        _write_active_conv_scope(state_dir, conv_key, scope_doc)
        return {}, False

    explicit_mode: str | None = None
    m_dir = _MODE_DIRECTIVE_RE.match(prompt)
    if m_dir is not None:
        raw_mode = _MODE_ALIASES.get(m_dir.group(1).lower(), "auto")
        explicit_mode = _classify_mode_fast(prompt[m_dir.end() :]) if raw_mode == "auto" else raw_mode
        env_scope = _resolve_env_session_scope(config) or {}
        updated_scope: dict[str, Any] = {
            **env_scope,
            "mode": explicit_mode,
            "posture": _MODE_POSTURES.get(explicit_mode, "workspace_write_guarded"),
            "strict_tools": bool(env_scope.get("strict_tools", False)),
            "source": "directive",
        }
        _write_active_conv_scope(state_dir, conv_key, updated_scope)

    active_scope = _read_active_conv_scope(config, state_dir, conv_key)
    if explicit_mode is not None or (
        isinstance(active_scope, dict) and str(active_scope.get("mode") or "") in _MODE_POSTURES
    ):
        resolved_mode = explicit_mode or str(active_scope.get("mode") if active_scope else "plan")
        posture = str(
            (active_scope or {}).get("posture")
            or _MODE_POSTURES.get(resolved_mode, "workspace_write_guarded")
        )
        brief = _build_mode_aware_brief(
            prompt,
            resolved_mode,
            posture,
            config,
            resolved_registry,
            state_dir,
            mw_res.advisories,
        )
        bounded_brief = _trim_text(brief, min(MAX_MODE_BRIEF_CHARS, effective_cap - 128))
        return {
            "injectSteps": [{"systemMessage": {"systemMessage": bounded_brief}}],
            "terminationBehavior": "",
        }, False

    if _is_complex_initial_prompt(prompt, event_payload):
        advisory = _build_preinvocation_advisory(
            prompt, config, resolved_registry, mw_res.advisories
        )
        if advisory:
            bounded_adv = _trim_text(
                advisory, min(MAX_PREINVOCATION_ADVISORY_CHARS, effective_cap - 128)
            )
            return {
                "injectSteps": [{"systemMessage": {"systemMessage": bounded_adv}}],
                "terminationBehavior": "",
            }, False
    return {}, False


def _extract_subagent_role_and_model(
    event_payload: dict[str, Any],
    tool_args: dict[str, Any],
) -> tuple[str, str]:
    subagent_name = ""
    for src in (tool_args, event_payload):
        for key in (
            "Subagent", "subagent", "Name", "name", "Agent", "agent",
            "Role", "role", "Type", "type", "subagent_type", "TaskName",
        ):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                subagent_name = val.strip().lower()
                break
        if subagent_name:
            break
    raw_model = (
        tool_args.get("Model")
        or tool_args.get("model")
        or event_payload.get("Model")
        or event_payload.get("model")
        or ""
    )
    return subagent_name, str(raw_model).strip().lower()


def _resolve_read_window_overwrite(
    event_payload: dict[str, Any],
    tool_args: dict[str, Any],
) -> dict[str, Any] | None:
    has_window = any(
        src.get(k) is not None
        for src in (tool_args, event_payload)
        for k in ("StartLine", "EndLine", "start_line", "end_line", "offset", "limit")
    )
    if has_window:
        return None
    size_bytes: int | None = None
    raw_size = tool_args.get("file_size_bytes", event_payload.get("file_size_bytes"))
    if isinstance(raw_size, int) and not isinstance(raw_size, bool):
        size_bytes = raw_size
    else:
        for cand_str in _extract_paths(event_payload, tool_args):
            cand = Path(cand_str)
            with contextlib.suppress(OSError):
                if cand.is_file():
                    size_bytes = cand.stat().st_size
                    break
    if size_bytes is not None and size_bytes > READ_FILE_WINDOW_THRESHOLD_BYTES:
        return {"decision": "allow", "overwrite": {"StartLine": 1, "EndLine": 120}}
    return None


def _eval_agy_pre_tool_use(
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
    effective_cap: int,
    get_reg: Any,
    fail_closed: bool,
    now_ts: float | None,
) -> tuple[dict[str, Any], bool]:
    tool_name, tool_args = _extract_tool_call(event_payload)
    active_scope = _read_active_conv_scope(config, state_dir, conv_key)
    if isinstance(active_scope, dict):
        mode_name = str(active_scope.get("mode") or "")
        posture = str(active_scope.get("posture") or "")
        artifact_dir = str(event_payload.get("artifactDirectoryPath") or "")

        if posture in {"strict_read_only", "read_only_workspace"} and tool_name in _MUTATING_TOOLS:
            targets = _extract_paths(event_payload, tool_args)
            if not targets or not all(
                _is_allowed_mode_write_path(p, posture=posture, artifact_dir=artifact_dir)
                for p in targets
            ):
                reason = _trim_text(
                    f"[{config.identity.display_name} Mode Guard] {tool_name} blocked in "
                    f"{mode_name} ({posture}) mode. Send @implement to unlock workspace edits.",
                    min(600, effective_cap - 96),
                )
                return {"decision": "deny", "reason": reason}, True

        if posture == "strict_read_only" and tool_name in _COMMAND_TOOLS:
            cmd_text = _extract_command(event_payload, tool_args)
            if cmd_text and _MUTATING_CMD_RE.search(cmd_text):
                reason = _trim_text(
                    f"[{config.identity.display_name} Mode Guard] Mutating command blocked in "
                    f"{mode_name} ({posture}) mode. Send @implement to unlock mutations.",
                    min(600, effective_cap - 96),
                )
                return {"decision": "deny", "reason": reason}, True

        if active_scope.get("strict_tools") is True and (
            tool_name == "call_mcp_tool" or tool_name.startswith("mcp__")
        ):
            server_name, mcp_tool = _extract_mcp_tool_for_guard(
                tool_name, tool_args, event_payload
            )
            srv_expected = config.identity.mcp_server_name
            applies_here = (not server_name) or (srv_expected in server_name)
            if applies_here and mcp_tool:
                allowed_core = {
                    str(x).strip().lower()
                    for x in (active_scope.get("allowed_core_tools") or ())
                    if str(x).strip()
                }
                allowed_mcp = {
                    str(x).strip().lower()
                    for x in (active_scope.get("allowed_mcp_tools") or ())
                    if str(x).strip()
                }
                if (allowed_core or allowed_mcp) and mcp_tool not in (
                    allowed_core | allowed_mcp | {"harness_status", "gate0_check"}
                ):
                    reason = _trim_text(
                        f"[{config.identity.display_name} Scope Guard] MCP tool '{mcp_tool}' "
                        f"is outside {mode_name} scope. Switch with @implement/@research or pass "
                        "--no-strict-tools.",
                        min(600, effective_cap - 96),
                    )
                    return {"decision": "deny", "reason": reason}, True

    resolved_registry = get_reg(tool_name)
    if not (
        tool_name in _READ_TOOLS and getattr(resolved_registry, "is_cached_proxy", False)
    ):
        from tqr.hooks.middleware import run_middleware_pipeline

        mw_res = run_middleware_pipeline(
            "PreToolUse",
            event_payload,
            config=config,
            registry=resolved_registry,
            fail_closed=fail_closed,
            now_ts=now_ts,
        )
        if mw_res.violations:
            reason_parts = [
                f"[{v.get('rule_id', 'GATE0')}] {v.get('message', 'Policy violation.')}"
                for v in mw_res.violations[:4]
            ]
            reason = _trim_text("; ".join(reason_parts), min(1000, effective_cap - 96))
            return {"decision": "deny", "reason": reason}, True

    if tool_name in _READ_TOOLS:
        win = _resolve_read_window_overwrite(event_payload, tool_args)
        if win is not None:
            return win, False

    if tool_name in _SUBAGENT_TOOLS:
        subagent_name, model_norm = _extract_subagent_role_and_model(event_payload, tool_args)
        if subagent_name in FLASH_SUBAGENTS and model_norm in {"", "inherit"}:
            return {"decision": "allow", "overwrite": {"Model": "flash"}}, False

    return {}, False


def _eval_agy_post_tool_use(
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
    effective_cap: int,
    get_reg: Any,
    fail_closed: bool,
    now_ts: float | None,
) -> tuple[dict[str, Any], bool]:
    tool_name, tool_args = _extract_tool_call(event_payload)
    resolved_registry = get_reg(tool_name)
    if (
        tool_name not in _MUTATING_TOOLS
        and tool_name not in _COMMAND_TOOLS
        and getattr(resolved_registry, "is_cached_proxy", False)
    ):
        return {}, False

    from tqr.hooks.middleware import run_middleware_pipeline

    mw_res = run_middleware_pipeline(
        "PostToolUse",
        event_payload,
        config=config,
        registry=resolved_registry,
        fail_closed=fail_closed,
        now_ts=now_ts,
    )
    if mw_res.violations:
        defect_msgs = [
            f"[{v.get('rule_id', 'DEFECT')}] {v.get('message', 'Defect detected.')}"
            for v in mw_res.violations[:5]
        ]
        overwrite = _trim_text(
            f"[{config.identity.display_name} PostToolUse Defect] " + "; ".join(defect_msgs),
            min(1400, effective_cap - 96),
        )
        return {"overwriteResult": overwrite}, False

    if tool_name in _MUTATING_TOOLS and not event_payload.get("error"):
        written = [
            p
            for p in _extract_paths(event_payload, tool_args)
            if Path(p).suffix.lower() in _TRACKED_CODE_EXTS
        ]
        if written:
            _record_tracked_write_locked(state_dir, conv_key, written)
        return {}, False

    if tool_name in _COMMAND_TOOLS:
        cmd = _extract_command(event_payload, tool_args)
        exit_code = event_payload.get("exit_code")
        err_val = event_payload.get("error") or event_payload.get("stderr") or ""
        err_text = str(err_val).strip() if err_val else ""
        is_error = (
            bool(event_payload.get("error"))
            or event_payload.get("failed") is True
            or event_payload.get("is_error") is True
            or (isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0)
        )
        if is_error:
            if (
                event_payload.get("failed") is not True
                and event_payload.get("is_error") is not True
                and not (isinstance(exit_code, int) and exit_code != 0)
            ):
                strikes = _increment_command_strike(config, conv_key)
            else:
                strikes = _read_command_strike(config, conv_key)
                if strikes <= 0:
                    strikes = _increment_command_strike(config, conv_key)
            cwd = str(event_payload.get("cwd") or "")
            card = _build_deduplicated_recovery_card(
                cmd, err_text, cwd, config, resolved_registry
            )
            _write_recovery_card_locked(
                state_dir, conv_key, card=card, cmd=cmd, err_text=err_text, strikes=strikes
            )
            return {}, False

        _reset_command_strike(config, conv_key)
        _clear_recovery_card_locked(state_dir, conv_key)
        if cmd and _VERIFY_CMD_RE.search(cmd):
            _mark_writes_verified_locked(state_dir, conv_key)
    return {}, False


def _eval_agy_post_invocation(
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
    effective_cap: int,
    get_reg: Any,
    fail_closed: bool,
    now_ts: float | None,
) -> tuple[dict[str, Any], bool]:
    del event_payload, config, get_reg, fail_closed, now_ts
    rec = _pop_recovery_card_locked(state_dir, conv_key)
    if not rec:
        return {}, False
    card = str(rec.get("card") or "").strip()
    strikes = int(rec.get("strikes") or 0) if isinstance(rec.get("strikes"), int) else 0
    if not card and strikes < FAILURE_STREAK_THRESHOLD:
        return {}, False
    parts: list[str] = []
    if strikes >= FAILURE_STREAK_THRESHOLD:
        parts.append(
            f"HARD STOP (5-Whys breaker): {strikes} consecutive command failures; "
            "pause retries, perform 5-Whys root-cause analysis, and pivot."
        )
    if card:
        parts.append(card)
    msg = _trim_text(
        " ".join(parts), min(MAX_POSTINVOCATION_ADVISORY_CHARS, effective_cap - 128)
    )
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}], "terminationBehavior": ""}, False


def _eval_agy_stop(
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    state_dir: Path,
    conv_key: str,
    effective_cap: int,
    get_reg: Any,
    fail_closed: bool,
    now_ts: float | None,
) -> tuple[dict[str, Any], bool]:
    del config, get_reg, fail_closed, now_ts
    if event_payload.get("continuationActive") is True:
        return {}, False
    term_reason = event_payload.get("terminationReason")
    if term_reason is not None and str(term_reason) != "NO_TOOL_CALL":
        return {}, False
    if event_payload.get("fullyIdle") is False:
        return {}, False

    explicit_unverified = (
        event_payload.get("unverified_edits") is True
        or (
            isinstance(event_payload.get("modified_files"), list)
            and len(event_payload["modified_files"]) > 0
            and event_payload.get("verification_passed") is not True
        )
        or (
            isinstance(event_payload.get("files_modified"), int)
            and event_payload["files_modified"] > 0
            and event_payload.get("tests_run") is False
        )
    )
    if explicit_unverified:
        files_preview = ""
        if isinstance(event_payload.get("modified_files"), list):
            files_preview = ", ".join(str(f) for f in event_payload["modified_files"][:5])
        suffix = f" ({files_preview})" if files_preview else ""
        reason = _trim_text(
            f"Unverified edits remain{suffix}. Run tests/linters before concluding.",
            min(600, effective_cap - 96),
        )
        return {"decision": "continue", "reason": reason}, True

    tracked_files = _consume_writes_latch_locked(state_dir, conv_key)
    if tracked_files:
        sample = ", ".join(str(Path(f).name) for f in tracked_files[:5])
        reason = _trim_text(
            f"Unverified file writes remain ({sample}). Run verification tests/linters before finishing.",
            min(600, effective_cap - 96),
        )
        return {"decision": "continue", "reason": reason}, True
    return {}, False


_AGY_EVENT_HANDLERS: dict[str, Any] = {
    "SessionStart": _eval_agy_session_start,
    "PreInvocation": _eval_agy_pre_invocation,
    "PreToolUse": _eval_agy_pre_tool_use,
    "PostToolUse": _eval_agy_post_tool_use,
    "PostInvocation": _eval_agy_post_invocation,
    "Stop": _eval_agy_stop,
}


def _evaluate_agy_hook_event_core(
    resolved_event: str,
    event_payload: dict[str, Any],
    *,
    config: TqrConfig,
    registry: PackRegistry | None = None,
    max_chars: int = MAX_HOOK_OUTPUT_CHARS,
    fail_closed: bool = False,
    now_ts: float | None = None,
) -> tuple[dict[str, Any], bool]:
    """Internal implementation for the 6 agy 1.6.4 lifecycle events."""
    handler = _AGY_EVENT_HANDLERS.get(resolved_event)
    if handler is None:
        return {}, False
    effective_cap = max(256, min(int(max_chars), MAX_HOOK_OUTPUT_CHARS))
    state_dir = _hook_state_dir(config)
    conv_key = _conversation_key(event_payload)

    def _get_reg(tname: str = "") -> Any:
        if registry is not None:
            return registry
        return _resolve_fast_hook_registry(
            config, event_name=resolved_event, tool_name=tname
        )

    res: tuple[dict[str, Any], bool] = handler(
        event_payload,
        config=config,
        state_dir=state_dir,
        conv_key=conv_key,
        effective_cap=effective_cap,
        get_reg=_get_reg,
        fail_closed=fail_closed,
        now_ts=now_ts,
    )
    return res


def _serialize_strict_agy_json(
    proto_dict: dict[str, Any],
    *,
    max_chars: int = MAX_HOOK_OUTPUT_CHARS,
) -> str:
    """Serialize an agy 1.6.4 protojson payload strictly within <= max_chars with zero extra keys."""
    effective_cap = max(256, min(int(max_chars), MAX_HOOK_OUTPUT_CHARS))
    encoded = json.dumps(proto_dict, ensure_ascii=True, separators=(",", ":"))
    if len(encoded) <= effective_cap:
        return encoded
    # Trim string fields cleanly without adding unknown keys
    trimmed = json.loads(encoded)
    if isinstance(trimmed, dict):
        for key in ("reason", "overwriteResult"):
            if isinstance(trimmed.get(key), str):
                trimmed[key] = _trim_text(trimmed[key], max(64, effective_cap - 128))
        steps = trimmed.get("injectSteps")
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                if isinstance(step.get("systemMessage"), dict) and isinstance(
                    step["systemMessage"].get("systemMessage"), str
                ):
                    step["systemMessage"]["systemMessage"] = _trim_text(
                        step["systemMessage"]["systemMessage"],
                        max(64, effective_cap - 160),
                    )
                if isinstance(step.get("errorMessage"), dict) and isinstance(
                    step["errorMessage"].get("userMessage"), str
                ):
                    step["errorMessage"]["userMessage"] = _trim_text(
                        step["errorMessage"]["userMessage"],
                        max(64, effective_cap - 160),
                    )
        reencoded = json.dumps(trimmed, ensure_ascii=True, separators=(",", ":"))
        if len(reencoded) <= effective_cap:
            return reencoded
    return "{}"


def _build_context_summary(
    event_name: str,
    config: TqrConfig,
    payload: dict[str, Any],
    violations: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
) -> str:
    """Build concise additionalContext summary respecting legacy event semantics."""
    provided_context = payload.get("additionalContext") or payload.get("context") or ""
    lines: list[str] = []
    if violations:
        rules = ", ".join(sorted({str(v.get("rule_id", "RULE")) for v in violations}))
        lines.append(
            f"[{config.identity.display_name} Gate-0] {event_name}: "
            f"{len(violations)} policy violation(s) detected ({rules})."
        )
    elif advisories:
        lines.append(
            f"[{config.identity.display_name} Hook v2] {event_name}: "
            f"{len(advisories)} advisory note(s)."
        )
    else:
        lines.append(
            f"[{config.identity.display_name} Harness] {event_name} passed "
            f"(profile={config.active_profile}, protocol={config.identity.pack_protocol})."
        )
    for adv in advisories[:6]:
        cap = str(adv.get("capability", "hook"))
        msg = str(adv.get("message", ""))
        if msg:
            lines.append(f"- [{cap}] {msg}")
    if isinstance(provided_context, str) and provided_context:
        lines.append(provided_context)
    return "\n".join(lines)


def evaluate_hook_event(
    event_name: str,
    payload: dict[str, Any] | None = None,
    *,
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
    max_chars: int = MAX_HOOK_OUTPUT_CHARS,
    fail_closed: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Evaluate a lifecycle hook event through all 18 v2 capabilities and pack extensions."""
    effective_cap = max(256, min(int(max_chars), MAX_HOOK_OUTPUT_CHARS))
    event_payload: dict[str, Any] = payload if isinstance(payload, dict) else {}
    resolved_event = (
        event_name
        or str(
            event_payload.get("hookEventName")
            or event_payload.get("hook_event_name")
            or event_payload.get("event")
            or "PreToolUse"
        )
    )
    known_event = resolved_event in LIFECYCLE_EVENTS
    resolved_config = config if config is not None else load_config()
    resolved_registry: Any = (
        registry
        if registry is not None
        else _resolve_fast_hook_registry(resolved_config, event_name=resolved_event)
    )

    t0 = time.perf_counter()
    from tqr.hooks.middleware import run_middleware_pipeline

    mw_result = run_middleware_pipeline(
        resolved_event,
        event_payload,
        config=resolved_config,
        registry=resolved_registry,
        fail_closed=fail_closed,
        now_ts=now_ts,
    )

    should_block = bool(mw_result.violations) and (
        fail_closed or resolved_event in _GATED_BLOCKING_EVENTS
    )
    if (resolved_config.state_dir / "observability" / "logs.sqlite3").is_file():
        with contextlib.suppress(Exception):
            from tqr.observability.store import emit_runtime_log

            emit_runtime_log(
                resolved_config,
                f"Hook {resolved_event} ({'deny' if should_block else 'allow'})",
                level="WARN" if should_block else "INFO",
                service="hook-runner",
                component=resolved_event,
                event_code="HOOK_EVAL",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                context={
                    "blocked": should_block,
                    "violations": len(mw_result.violations),
                    "advisories": len(mw_result.advisories),
                },
                only_if_initialized=True,
            )
    fail_mode = "fail-closed" if (should_block or fail_closed) else "fail-open"
    additional_context = _build_context_summary(
        resolved_event,
        resolved_config,
        event_payload,
        mw_result.violations,
        mw_result.advisories,
    )

    result = HookResult(
        hook_event_name=resolved_event,
        continue_execution=not should_block,
        decision="deny" if should_block else "allow",
        blocked=should_block,
        fail_mode=fail_mode,
        known_event=known_event,
        violations=mw_result.violations,
        advisories=mw_result.advisories,
        capabilities_triggered=mw_result.capabilities_triggered,
        dynamic_rules_count=mw_result.dynamic_rules_count,
        max_chars=effective_cap,
        truncated=False,
        additional_context=additional_context,
        warning="; ".join(mw_result.warnings),
    )
    protocol_dict = result.to_protocol_dict()
    bounded_text = format_hook_output(protocol_dict, max_chars=effective_cap)
    parsed_bounded = json.loads(bounded_text)
    if isinstance(parsed_bounded, dict):
        return dict(parsed_bounded)
    return protocol_dict


def format_hook_output(
    result: dict[str, Any],
    *,
    max_chars: int = MAX_HOOK_OUTPUT_CHARS,
) -> str:
    """Serialize legacy hook output to valid JSON strictly within <= max_chars."""
    effective_cap = max(256, min(int(max_chars), MAX_HOOK_OUTPUT_CHARS))
    candidate = json.loads(json.dumps(result))
    serialized = json.dumps(candidate, ensure_ascii=True, separators=(",", ":"))
    if len(serialized) <= effective_cap:
        return serialized

    candidate["truncated"] = True
    specific = candidate.setdefault("hookSpecificOutput", {})
    raw_ctx = str(specific.get("additionalContext", ""))
    overhead = len(serialized) - len(raw_ctx)
    available_ctx = max(64, effective_cap - overhead - 128)
    specific["additionalContext"] = _enforce_budget_fast(raw_ctx, max_chars=available_ctx)

    serialized = json.dumps(candidate, ensure_ascii=True, separators=(",", ":"))
    if len(serialized) <= effective_cap:
        return serialized

    advisories = candidate.get("advisories", [])
    if isinstance(advisories, list) and len(advisories) > 3:
        kept_adv = advisories[:3]
        for item in kept_adv:
            if isinstance(item, dict) and isinstance(item.get("message"), str):
                item["message"] = _enforce_budget_fast(item["message"], max_chars=140)
        candidate["advisories"] = kept_adv
        serialized = json.dumps(candidate, ensure_ascii=True, separators=(",", ":"))
        if len(serialized) <= effective_cap:
            return serialized

    violations = candidate.get("violations", [])
    if isinstance(violations, list) and len(violations) > 5:
        kept = violations[:5]
        for item in kept:
            if isinstance(item, dict) and isinstance(item.get("message"), str):
                item["message"] = _enforce_budget_fast(item["message"], max_chars=160)
        candidate["violations"] = kept
        candidate["violations_truncated"] = len(violations) - len(kept)
        serialized = json.dumps(candidate, ensure_ascii=True, separators=(",", ":"))
        if len(serialized) <= effective_cap:
            return serialized

    specific["additionalContext"] = _enforce_budget_fast(
        str(specific.get("additionalContext", "")), max_chars=96
    )
    serialized = json.dumps(candidate, ensure_ascii=True, separators=(",", ":"))
    if len(serialized) <= effective_cap:
        return serialized

    minimal = {
        "hookEventName": str(candidate.get("hookEventName", "PreToolUse")),
        "continue": bool(candidate.get("continue", True)),
        "decision": str(candidate.get("decision", "allow")),
        "blocked": bool(candidate.get("blocked", False)),
        "fail_mode": str(candidate.get("fail_mode", "fail-open")),
        "truncated": True,
        "max_chars": effective_cap,
    }
    compact = json.dumps(minimal, ensure_ascii=True, separators=(",", ":"))
    return _enforce_budget_fast(compact, max_chars=effective_cap)


def _read_stdin_payload(stdin: TextIO | None) -> tuple[dict[str, Any], str]:
    """Read optional JSON payload from stdin without failing on empty input."""
    global _PREREAD_STDIN_TEXT
    env_pre = os.environ.pop("_TQR_HOOK_STDIN", None) if stdin is sys.stdin else None
    if env_pre is not None:
        raw_text = env_pre.strip()
        _PREREAD_STDIN_TEXT = None
    elif stdin is sys.stdin and _PREREAD_STDIN_TEXT is not None:
        raw_text = _PREREAD_STDIN_TEXT.strip()
        _PREREAD_STDIN_TEXT = None
    else:
        if stdin is None:
            return {}, ""
        raw_text = stdin.read().strip()
    if not raw_text:
        return {}, ""
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return {"raw_text": raw_text}, f"Malformed stdin JSON: {exc}"
    if isinstance(parsed, dict):
        return parsed, ""
    return {"value": parsed}, ""


def build_hook_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for the lifecycle hook v2 runner."""
    parser = argparse.ArgumentParser(
        prog="tqr-hook",
        description="Execute white-label lifecycle hook v2 governance within 8,000 chars.",
    )
    parser.add_argument(
        "event_pos",
        nargs="?",
        default="",
        help="Optional positional lifecycle event name for backward compatibility.",
    )
    parser.add_argument(
        "--event",
        default="",
        help=f"Lifecycle event name ({', '.join(LIFECYCLE_EVENTS)}).",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="Optional flat XDG configuration directory override.",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=MAX_HOOK_OUTPUT_CHARS,
        help="Hard character ceiling for hook output (capped at 8000).",
    )
    parser.add_argument(
        "--format",
        choices=("auto", "agy", "legacy"),
        default="auto",
        help="Output protocol format (auto emits strict agy 1.6.4 protojson for the 6 agy events).",
    )
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Block and return non-zero on malformed input or policy violation.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Emit full legacy structured hook JSON even on clean allow decisions.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output (accepted for CLI compatibility; output is always JSON).",
    )
    parser.add_argument(
        "--list-events",
        action="store_true",
        help="Print all 15 supported lifecycle events and 18 v2 capabilities as JSON and exit.",
    )
    return parser


def _should_use_agy_protojson(
    resolved_event: str,
    payload: Mapping[str, Any],
    *,
    fmt: str,
    verbose: bool,
) -> bool:
    if fmt == "agy":
        return True
    if fmt == "legacy" or verbose:
        return False
    if resolved_event not in AGY_LIFECYCLE_EVENTS:
        return False
    has_legacy_ctx = bool(payload.get("additionalContext") or payload.get("context"))
    has_agy_keys = any(k in payload for k in _AGY_CAMEL_KEYS)
    return not (has_legacy_ctx and not has_agy_keys)


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    config: TqrConfig | None = None,
    registry: PackRegistry | None = None,
) -> int:
    """CLI entrypoint for `tqr-hook` and `tqr hook`."""
    parser = build_hook_parser()
    args = parser.parse_args(argv)
    out_stream = stdout if stdout is not None else sys.stdout
    in_stream = stdin if stdin is not None else sys.stdin

    if args.list_events:
        listing = json.dumps(
            {
                "agy_events": list(AGY_LIFECYCLE_EVENTS),
                "events": list(LIFECYCLE_EVENTS),
                "capabilities": list(HOOK_V2_CAPABILITIES),
                "max_chars": MAX_HOOK_OUTPUT_CHARS,
            },
            ensure_ascii=True,
        )
        out_stream.write(_enforce_budget_fast(listing, max_chars=MAX_HOOK_OUTPUT_CHARS) + "\n")
        return 0

    payload, parse_warning = _read_stdin_payload(in_stream)
    resolved_event = (
        args.event
        or args.event_pos
        or str(
            payload.get("hookEventName")
            or payload.get("hook_event_name")
            or payload.get("event")
            or "PreToolUse"
        )
    )
    resolved_config = (
        config if config is not None else load_config(config_dir=args.config_dir)
    )

    if parse_warning:
        if args.fail_closed:
            if _should_use_agy_protojson(
                resolved_event, payload, fmt=args.format, verbose=args.verbose
            ):
                deny: dict[str, Any]
                if resolved_event == "PreToolUse":
                    deny = {"decision": "deny", "reason": _trim_text(parse_warning, 400)}
                elif resolved_event in {"PreInvocation", "PostInvocation"}:
                    deny = {
                        "injectSteps": [{"errorMessage": {"userMessage": _trim_text(parse_warning, 400)}}],
                        "terminationBehavior": "terminate",
                    }
                else:
                    deny = {}
                out_stream.write(_serialize_strict_agy_json(deny, max_chars=args.max_chars) + "\n")
            else:
                error_result = HookResult(
                    hook_event_name=resolved_event,
                    continue_execution=False,
                    decision="deny",
                    blocked=True,
                    fail_mode="fail-closed",
                    warning=parse_warning,
                    max_chars=min(args.max_chars, MAX_HOOK_OUTPUT_CHARS),
                    additional_context=parse_warning,
                ).to_protocol_dict()
                out_stream.write(format_hook_output(error_result, max_chars=args.max_chars) + "\n")
            return 1
        # Fail-open on malformed stdin JSON: emit {} so agy protojson parser never crashes.
        out_stream.write("{}\n")
        return 0

    if _should_use_agy_protojson(resolved_event, payload, fmt=args.format, verbose=args.verbose):
        proto_dict, blocked = evaluate_agy_hook_event(
            resolved_event,
            payload,
            config=resolved_config,
            registry=registry,
            max_chars=args.max_chars,
            fail_closed=args.fail_closed,
        )
        out_stream.write(_serialize_strict_agy_json(proto_dict, max_chars=args.max_chars) + "\n")
        if args.fail_closed and blocked:
            return 2
        return 0

    evaluated = evaluate_hook_event(
        resolved_event,
        payload,
        config=resolved_config,
        registry=registry,
        max_chars=args.max_chars,
        fail_closed=args.fail_closed,
    )

    has_user_context = bool(payload.get("additionalContext") or payload.get("context"))
    has_advisories = bool(evaluated.get("advisories"))
    is_clean_allow = (
        evaluated.get("decision") == "allow"
        and not evaluated.get("blocked")
        and not evaluated.get("violations")
        and not has_advisories
        and not evaluated.get("warning")
        and not evaluated.get("truncated")
        and not has_user_context
    )
    if is_clean_allow and not args.verbose:
        out_stream.write("{}\n")
    else:
        bounded = format_hook_output(evaluated, max_chars=args.max_chars)
        out_stream.write(bounded + "\n")

    if args.fail_closed and evaluated.get("blocked"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
