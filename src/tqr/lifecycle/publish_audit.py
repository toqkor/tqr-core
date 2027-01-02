"""5-layer zero-leakage publication firewall (publish-audit).

Detects prohibited private identifiers strictly via opaque SHA-256 token and path digests
combined with dynamic loading of local private-fleet YAML manifests and standalone
quarantine lock inspection (pack.toml / factory.yaml), ensuring zero plaintext private
domain names or personal paths ever appear in public core code.
"""

from __future__ import annotations

import ast
import contextlib
import fnmatch
import functools
import hashlib
import importlib
import json
import math
import os
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from tqr.kernel.rust_bridge import try_rust_publish_audit_scan
from tqr.protocols.ofs import parse_fleet_repos_yaml as _parse_fleet_repos_yaml

CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_YAML_METADATA_HEADER_RE = re.compile(r"^metadata\s*:\s*$")
_YAML_PQ_FLAG_RE = re.compile(r"^private_quarantined\s*:\s*(true|false)\b", re.IGNORECASE)
_YAML_APR_FLAG_RE = re.compile(r"^allow_public_release\s*:\s*(true|false)\b", re.IGNORECASE)
CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
SUBTOKEN_RE = re.compile(r"[A-Za-z0-9]+")
PATH_SEG_RE = re.compile(r"(/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+){0,2})")
FULL_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+)+")
CONCAT_LINE_RE = re.compile(r'["\'][ \t]*\+[ \t]*["\']')
CONCAT_TEXT_RE = re.compile(r'["\']\s*\+\s*["\']')

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SEC-001", re.compile(r"\b(?:gh" + r"p|gh" + r"o|gh" + r"u|gh" + r"s|gh" + r"r)_[A-Za-z0-9]{20,}\b")),
    ("SEC-002", re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b")),
    ("SEC-003", re.compile(r"\bsk" + r"-(?:proj|ant|live|test)-[A-Za-z0-9_-]{16,}\b")),
    ("SEC-004", re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b")),
    ("SEC-005", re.compile(r"-----" + r"BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("SEC-006", re.compile(r"\bxo" + r"x[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("SEC-007", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]*_bot\b")),
)
_CREDENTIAL_KEY_NAMES = (
    r"(?:api_key|api_secret|access_token|auth_token|bearer_token|refresh_token|"
    r"private_key|client_secret|secret_key|secret|token|password|passwd)"
)
SECRET_ASSIGN_RE = re.compile(
    rf"""(?i)(?:^|[\s,{{(\[])["']?{_CREDENTIAL_KEY_NAMES}["']?\s*[:=]\s*["']([^"'\s]{{16,}})["']"""
)
SECRET_ASSIGN_UNQUOTED_RE = re.compile(
    rf"""(?i)(?:^|[\s])(?:export\s+)?{_CREDENTIAL_KEY_NAMES}\s*[:=]\s*([A-Za-z0-9_./+=-]{{16,}})(?:\s|$|#)"""
)
RAW_SCRIPT_TAG_RE = re.compile(r"(?i)<\s*script\b")
SYNTHETIC_DIATAXIS_BANNER_RE = re.compile(
    r"^\s*[*_]{0,2}Diataxis\s+register\s*:", re.IGNORECASE
)
BROKEN_XDG_CONFIG_SUBPATH_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\})/\.config/[a-z][a-z0-9-]*/"
    r"(?:bin|src|domains|okf|skills|docs|var|rules|harness|scripts|workflows|private)(?:/|\b)"
)
CONDA_ENV_PATH_LEAK_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/(?:home|Users)/[A-Za-z0-9._-]+)/mini[c]onda3(?:/|\b)"
)

FORBIDDEN_PACK_IMPORT_PREFIXES: tuple[str, ...] = (
    "harness_pack_",
    "tqr_pack_",
    "tqr_battery_",
    "tqr_domain_",
    "tqr_private_",
    "tqr_genesis",
    "tqr_pack_sdk",
)
_SUSPECT_PY_SUBSTRINGS: tuple[str, ...] = (
    "_pack_",
    "_battery_",
    "_domain_",
    "_private_",
    "harness_pack_",
    "tqr_pack_",
    "tqr_battery_",
    "tqr_domain_",
    "tqr_private_",
    "tqr_genesis",
    "tqr_pack_sdk",
)
FORBIDDEN_PACK_IMPORT_RE = re.compile(r"^[a-z][a-z0-9]*_(?:pack|battery|domain|private)_")
PRIVATE_PACK_IMPORT_RE = re.compile(r"^[a-z][a-z0-9]*_private_")

FORBIDDEN_PACK_DEP_PREFIXES: tuple[str, ...] = (
    "harness-pack-",
    "tqr-pack-",
    "tqr-battery-",
    "tqr-domain-",
    "tqr-private-",
    "tqr-genesis",
    "tqr-pack-sdk",
)
FORBIDDEN_PACK_DEP_RE = re.compile(r"^[a-z][a-z0-9]*-(?:pack|battery|domain|private)-")

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        ".eggs",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "dist",
        "build",
    }
)
BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".whl",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".pyc",
        ".pyo",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".bin",
        ".wasm",
        ".bundle",
    }
)
_VALID_BINARY_EXT_RE = re.compile(r"^\.[a-z0-9]{1,12}$")
_VALID_PROHIBITED_SUFFIX_RE = re.compile(r"^\.[a-z0-9][a-z0-9.-]{0,23}$")
PROHIBITED_BINARY_SUFFIXES: tuple[str, ...] = (
    ".db",
    ".sqlite",
    ".sqlite3",
    ".so",
    ".dylib",
    ".dll",
    ".whl",
    ".bundle",
    ".tar.gz",
    ".tgz",
    ".pyc",
    ".pyo",
)

# Opaque SHA-256 digests of lowercase prohibited private identifiers (41 entries,
# synchronized with publication firewall quarantine policy).
PROHIBITED_TOKEN_DIGESTS: dict[str, str] = {
    "0420c6fea5a46a32bd2b28a20aa9ec595bff63ef963d333e48c5c413c7689c01": "person_02",
    "050fa51aee8befa8ed818631c05b53bf83d423470cb96e55332aa9bdf95a0890": "domain_10",
    "18e7c02099beadb27725919d36ae322b3d061a812bc718dd3b323f21fd232b4e": "legacy_05",
    "1980e5eca1c3e6736e76240aa748d9940b38b07d7733c73031ae232890e9c10b": "legacy_15",
    "1b79bcf32a6f8a7f2e0efb9dbd3d5d31c5178096da79e4201045f73e1f5cf652": "private_codec_01",
    "204ff7621f407c96d51f43f72fcc7a17dd0699389d956603a55ef8a33cc2e02c": "legacy_11",
    "2c2141cf4b5bb28be3eaefb0ff60f67896a3ab909b0f58bc91024adc3d19d47a": "legacy_07",
    "3351ac680dfc0a6a460c3721b995a446ff148e60f5948bb1668fd738a298045d": "legacy_06",
    "36a02f5d4075ca459cfd8f6b015572fb7e142eae5d33d9563b7b674cf748e6e9": "legacy_08",
    "3fbd39b8628fbb4d8efb76591018369ffde7577921bfc306b8ede158a15b07a6": "legacy_09",
    "44c323aa26a5cdc78c1ceca37a0f350e58660002f06bb6dc46b4aa58ca309dd0": "legacy_18",
    "523af816c05cb6f34ae8174909d56258d11a6565c5df6fca2cbe569ff53b0904": "domain_07",
    "564382267519ae7fa9d8eb1a87497058287cd1cd1a32f232ef27c4dff8259a19": "domain_01",
    "576473d6a73d7f55ed882786af3060c6979bb16fe59962549cce647efe8f9f3f": "domain_06",
    "5a59225b5aa6af6cc5505c4f0e4d67746f9ef0ad0fb3079c0a3098878d4b77f5": "domain_05",
    "5a68fe329bb3d7474b136e44739ed3ea655bf381c6104297c9c536f5387a59a8": "person_01",
    "5fc369d5190877b1332122bb1e52faed86f0fc72fb806dadce958ce23209a1c9": "legacy_19",
    "6a0632fdb7b4e5794f9c304194886ed2250f73747dc956f6606e167950d47383": "domain_04",
    "79629df44983ef7f2e8c082f7bdd43fad265e3f2f25bdd924342c4cdbd93cd41": "person_03",
    "7c48c41363405c73610860c24f295c85846d29a40010839d0bb2d4103157c0a8": "person_05",
    "81d56c1f6fd4142cf84440e474f55bdfa41fccd7892733940dfa16217e4e9052": "domain_09",
    "861068591ccd6c9a6d140f21e8993ed66fe82bbb1f8c54d452b2371f18fe84ee": "private_codec_03",
    "86e3dc5ebcf520ee4f8cc60c5a52aedf9e412121230fcc33de57677e33c90f7c": "private_vault_02",
    "966f3b013b4e15f44f81b55b3ff5d90b0cef6e3d07195da1ef4d7ef3d2e9b936": "legacy_17",
    "9993d6d4f1eaf6e07dca4919ad50ec60594392108a997f1d689271680701ddf7": "legacy_10",
    "9d0dab11a4f1e54979fedcaae896d16956d5bc2eb4b53686698505342adba488": "legacy_14",
    "a16fab4aa25a6b2b40cadd8b726d13656aeaba70e60da58bc98236e1d9ca8dff": "person_04",
    "a39d45f0be5d7eab68b119d8785ce5d3188c7ec8cac341ba9c4adc557d051d7f": "legacy_16",
    "a7b35dfebe1478432c05672e86d3a116778de2bad0db45ff284abfb2981abed4": "legacy_01",
    "a7ca1a6adbbbc77bc98a4f589c90ee0690867dfae71b336f4e5fa9d5144c0c57": "legacy_02",
    "a8156805ec3493b4f1764b699a5bc7060e52b58a9201917a419b6619afc60591": "legacy_13",
    "a81b836768a25e551b27933f5f38a94878fde3c3c150ee19a556d8e4e70d8320": "private_vault_01",
    "ae385a9fd0d153d72c58ed88e777bbf210f98986cd99315e871495ae5a08f177": "legacy_04",
    "b555592a1435e0a9bd23daf7b0b11d59bb08a854504242301105c79fa2c4f407": "domain_03",
    "c1e8eb25e05cb9ca9def8f4fe1e493197d9bb90fccde7a829a4c7b6d796656bd": "domain_11",
    "d504817a8df101d1ebbbedb095227bffd9eec53236295d79b402ad501a27582d": "private_codec_02",
    "d59d2714984a5f4b753b49ad2c01f69da63e41e86be7d773e5b6c3984d117b3b": "legacy_12",
    "d96b7c9943531134ff2f1b06cb43aac6f285384a5406da601b6b8d40461acd3e": "legacy_03",
    "da0598908e0bed7e8522e5fcf3b9de767c50ff21fdefd8f7f5a67bb64f4b18d6": "domain_08",
    "da4890730d9438c5f7641e44acdf56da7a3a212c5660df089df6b3364df54077": "domain_02",
    "ea0ec13a9ef745ac9c1413d320e4bab53ae78e7999e4b609ee78adecefc0f9d4": "private_vault_03",
}

PROHIBITED_PATH_DIGESTS: dict[str, str] = {
    "3e0b927b42f14341019df930c3ad6a5519f807b74c4dabe56b735a5ffeceae32": "path_01",
    "5965f7cd3c27ed111659a89316aae8dc92d2fe0c4551e8bf87ee0a782a81bceb": "path_02",
    "711e2ff7d76e0b6f8b87ca62299fda588ae948563dadff0e2e7636084a46fb98": "path_06",
    "9ceb189237c53c1dd30716a66fe8c516c2c644868a675a849f32c248b5ac27af": "path_05",
    "a1ba8e2332e36a9e8703c4e9a8b62825ea04915394438da4c94165a685e3812f": "path_03",
    "af8d4f5f26aea281d60372cb7dd24db501bd538431125d72b0f520fc62b626d5": "path_04",
    "f8bb8a2a7b7429fc3ec62ecc7c4e8d5dafc29158cd1bed636ca9f5639a323971": "path_07",
}


@dataclass(frozen=True)
class AuditFinding:
    """Single zero-leakage firewall finding."""

    layer: str
    severity: Literal["error", "warning"]
    rule_id: str
    path: str
    line: int | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-safe dictionary."""
        return {
            "layer": self.layer,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }


@dataclass(frozen=True)
class PublishAuditReport:
    """Aggregate report emitted by run_publish_audit()."""

    target_dir: str
    passed: bool
    strict: bool
    files_scanned: int
    layers: dict[str, bool]
    findings: tuple[AuditFinding, ...]
    dynamic_private_packs_loaded: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-safe dictionary."""
        return {
            "target_dir": self.target_dir,
            "passed": self.passed,
            "strict": self.strict,
            "files_scanned": self.files_scanned,
            "layers": dict(self.layers),
            "finding_count": len(self.findings),
            "findings": [item.to_dict() for item in self.findings],
            "dynamic_private_packs_loaded": self.dynamic_private_packs_loaded,
            "summary": self.summary,
        }


@functools.lru_cache(maxsize=131072)
def _sha256_token(token: str) -> str:
    return hashlib.sha256(token.strip().lower().encode("utf-8")).hexdigest()


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_high_entropy_secret(value: str, *, credential_key: bool = False) -> bool:
    if not value or len(value) < 16:
        return False
    upper = value.upper()
    if upper.startswith(("[REDACTED", "EXAMPLE", "DUMMY", "<", "${")):
        return False
    lowered = value.lower()
    if HEX64_RE.fullmatch(lowered):
        if not credential_key:
            return False
        return len(set(lowered)) >= 6 and _shannon_entropy(lowered) >= 2.5
    has_alpha = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    if not (has_alpha and has_digit):
        return False
    return _shannon_entropy(value) >= 3.8


def _parse_yaml_quarantine_flags(yaml_text: str) -> tuple[bool | None, bool | None]:
    """Extract (private_quarantined, allow_public_release) from factory.yaml (PyYAML or stdlib)."""
    with contextlib.suppress(Exception):
        yaml_mod: Any = importlib.import_module("yaml")
        loaded = yaml_mod.safe_load(yaml_text)
        if isinstance(loaded, dict):
            meta = loaded.get("metadata")
            meta_dict = meta if isinstance(meta, dict) else {}
            pq = meta_dict.get("private_quarantined", loaded.get("private_quarantined"))
            apr = meta_dict.get("allow_public_release", loaded.get("allow_public_release"))
            pq_bool = pq if isinstance(pq, bool) else None
            apr_bool = apr if isinstance(apr, bool) else None
            return pq_bool, apr_bool

    # Pure-stdlib indentation-aware fallback for top-level and metadata.* boolean flags.
    in_metadata = False
    metadata_indent = -1
    private_quarantined: bool | None = None
    allow_public_release: bool | None = None

    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if _YAML_METADATA_HEADER_RE.match(stripped):
            in_metadata = True
            metadata_indent = indent
            continue
        if in_metadata and indent <= metadata_indent:
            in_metadata = False
        if indent == 0 or in_metadata:
            pq_match = _YAML_PQ_FLAG_RE.match(stripped)
            if pq_match:
                private_quarantined = pq_match.group(1).lower() == "true"
            apr_match = _YAML_APR_FLAG_RE.match(stripped)
            if apr_match:
                allow_public_release = apr_match.group(1).lower() == "true"

    return private_quarantined, allow_public_release


def load_private_fleet_digests(private_fleet_path: Path | None) -> dict[str, str]:
    """Load local packs-private-fleet.factory.yaml repo names and return opaque SHA-256 digests."""
    if private_fleet_path is None or not private_fleet_path.exists():
        return {}
    try:
        text = private_fleet_path.read_text(encoding="utf-8")
    except OSError:
        return {}
    digests: dict[str, str] = {}
    for idx, repo_name in enumerate(_parse_fleet_repos_yaml(text), start=1):
        norm = repo_name.strip().lower()
        if not norm:
            continue
        if norm in {"okf", "directives"}:
            for sep in ("_", "-"):
                for tier_tok in ("private", "domain"):
                    digests[_sha256_token(f"tqr{sep}{tier_tok}{sep}{norm}")] = f"fleet_pack_{idx:02d}"
            continue
        digests[_sha256_token(norm)] = f"fleet_pack_{idx:02d}"
        if "-" in norm:
            digests[_sha256_token(norm.replace("-", "_"))] = f"fleet_pack_{idx:02d}"
        if "_" in norm:
            digests[_sha256_token(norm.replace("_", "-"))] = f"fleet_pack_{idx:02d}"
    return digests


def _discover_default_private_fleet(target_dir: Path) -> Path | None:
    """Walk target_dir.resolve().parents to locate packs-private-fleet.factory.yaml."""
    resolved = target_dir.resolve()
    for ancestor in resolved.parents[:6]:
        direct = ancestor / "packs-private-fleet.factory.yaml"
        if direct.is_file():
            return direct
        try:
            children = sorted(ancestor.iterdir())
        except OSError:
            continue
        for child in children:
            if child.is_dir() and child.name.endswith("-packs"):
                candidate = child / "packs-private-fleet.factory.yaml"
                if candidate.is_file():
                    return candidate
    return None


def _walk_repo_entries(target_dir: Path) -> tuple[list[Path], list[Path]]:
    """Enumerate (regular_files, symlinks) under target_dir excluding VCS/build dirs."""
    files: list[Path] = []
    symlinks: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        dir_p = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in SKIP_DIRS or dname.endswith(".egg-info"):
                continue
            cand = dir_p / dname
            if cand.is_symlink():
                symlinks.append(cand)
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            cand = dir_p / fname
            if cand.is_symlink():
                symlinks.append(cand)
            elif cand.is_file():
                files.append(cand)
    files.sort()
    symlinks.sort()
    return files, symlinks


def _iter_scannable_files(target_dir: Path) -> list[Path]:
    """Enumerate regular files under target_dir excluding VCS/build/cache directories."""
    files, _ = _walk_repo_entries(target_dir)
    return files


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        cand_real = candidate.resolve()
        root_real = root.resolve()
        return cand_real == root_real or root_real in cand_real.parents
    except OSError:
        return False


def _extract_candidate_tokens(line: str) -> set[str]:
    """Extract normalized candidate tokens (compound, sub-tokens, and CamelCase splits)."""
    candidates: set[str] = set()
    for match in TOKEN_RE.finditer(line):
        raw = match.group(0)
        lowered = raw.lower()
        candidates.add(lowered)
        for sub in SUBTOKEN_RE.finditer(raw):
            sub_raw = sub.group(0)
            candidates.add(sub_raw.lower())
            for camel_part in CAMEL_SPLIT_RE.split(sub_raw):
                if camel_part:
                    candidates.add(camel_part.lower())
    return candidates


def _extract_candidate_paths(line: str) -> set[str]:
    """Extract normalized 1-, 2-, and 3-segment POSIX sub-paths across sliding windows."""
    paths: set[str] = set()
    for match in FULL_PATH_RE.finditer(line):
        raw_path = match.group(0).lower()
        parts = [p for p in raw_path.split("/") if p]
        total = len(parts)
        for start in range(total):
            max_depth = min(3, total - start)
            for depth in range(1, max_depth + 1):
                paths.add("/" + "/".join(parts[start : start + depth]))
    return paths


def _parse_allowlist_manifest(
    target_dir: Path,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Read and parse PUBLISH_ALLOWLIST.toml once; returns (exists, parsed_dict, error_msg)."""
    manifest_path = target_dir / "PUBLISH_ALLOWLIST.toml"
    if not manifest_path.exists():
        return False, None, None
    try:
        parsed = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        return True, parsed if isinstance(parsed, dict) else {}, None
    except (OSError, tomllib.TOMLDecodeError) as err:
        return True, None, str(err)


def _load_explicit_allowlist_paths(
    target_dir: Path,
    *,
    parsed_manifest: Mapping[str, Any] | None = None,
) -> set[str]:
    """Return explicit literal allowlist paths from PUBLISH_ALLOWLIST.toml if valid."""
    if parsed_manifest is None:
        manifest_path = target_dir / "PUBLISH_ALLOWLIST.toml"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            return set()
        try:
            parsed_manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return set()
    allow_section = parsed_manifest.get("allowlist", parsed_manifest)
    if not isinstance(allow_section, Mapping):
        return set()
    raw_paths = allow_section.get("paths", [])
    if not isinstance(raw_paths, list):
        return set()
    return {str(item) for item in raw_paths if isinstance(item, str)}


def _check_allowlist_layer(
    target_dir: Path,
    files: list[Path],
    *,
    require_allowlist: bool,
    parsed_manifest: Mapping[str, Any] | None = None,
    manifest_exists: bool | None = None,
    manifest_error: str | None = None,
) -> tuple[bool, list[AuditFinding]]:
    """Layer 1: Allowlist manifest gate via PUBLISH_ALLOWLIST.toml."""
    findings: list[AuditFinding] = []
    if manifest_exists is None:
        manifest_exists, loaded_doc, manifest_error = _parse_allowlist_manifest(target_dir)
        if parsed_manifest is None:
            parsed_manifest = loaded_doc

    if not manifest_exists:
        if require_allowlist:
            findings.append(
                AuditFinding(
                    layer="allowlist",
                    severity="error",
                    rule_id="ALLOW-001",
                    path="PUBLISH_ALLOWLIST.toml",
                    line=None,
                    message="Required PUBLISH_ALLOWLIST.toml manifest is missing.",
                )
            )
            return False, findings
        return True, findings

    if manifest_error is not None or parsed_manifest is None:
        findings.append(
            AuditFinding(
                layer="allowlist",
                severity="error",
                rule_id="ALLOW-002",
                path="PUBLISH_ALLOWLIST.toml",
                line=None,
                message=f"Invalid PUBLISH_ALLOWLIST.toml: {manifest_error}",
            )
        )
        return False, findings

    allow_section = parsed_manifest.get("allowlist", parsed_manifest)
    allowed_paths = set(allow_section.get("paths", []))
    allowed_paths.add("PUBLISH_ALLOWLIST.toml")
    allowed_globs = list(allow_section.get("globs", []))

    for fpath in files:
        rel = fpath.relative_to(target_dir).as_posix()
        if rel in allowed_paths:
            continue
        if any(fnmatch.fnmatch(rel, pattern) for pattern in allowed_globs):
            continue
        findings.append(
            AuditFinding(
                layer="allowlist",
                severity="error",
                rule_id="ALLOW-003",
                path=rel,
                line=None,
                message=f"File '{rel}' is not listed in PUBLISH_ALLOWLIST.toml.",
            )
        )
    return len(findings) == 0, findings


def _check_quarantine_lock(target_dir: Path) -> list[AuditFinding]:
    """Inspect pack.toml and factory.yaml directly for private quarantine hard locks."""
    findings: list[AuditFinding] = []

    pack_toml = target_dir / "pack.toml"
    if pack_toml.is_file() and not pack_toml.is_symlink():
        try:
            parsed = tomllib.loads(pack_toml.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as err:
            findings.append(
                AuditFinding(
                    layer="quarantine",
                    severity="error",
                    rule_id="QUARANTINE-LOCK-001",
                    path="pack.toml",
                    line=None,
                    message=f"Unable to parse pack.toml for quarantine verification: {err}",
                )
            )
        else:
            nested_pack = parsed.get("pack")
            pack_tbl = nested_pack if isinstance(nested_pack, dict) else {}
            tier_vals = {
                str(parsed.get("tier", "")).strip().lower(),
                str(pack_tbl.get("tier", "")).strip().lower(),
            }
            is_quarantined = (
                parsed.get("private_quarantined") is True
                or pack_tbl.get("private_quarantined") is True
                or "private" in tier_vals
            )
            public_blocked = (
                parsed.get("allow_public_release") is False
                or pack_tbl.get("allow_public_release") is False
            )
            if is_quarantined or public_blocked:
                findings.append(
                    AuditFinding(
                        layer="quarantine",
                        severity="error",
                        rule_id="QUARANTINE-LOCK-001",
                        path="pack.toml",
                        line=None,
                        message=(
                            "Private quarantine hard lock active in pack.toml "
                            "(private_quarantined=true or allow_public_release=false)."
                        ),
                    )
                )

    factory_yaml = target_dir / "factory.yaml"
    if factory_yaml.is_file() and not factory_yaml.is_symlink():
        try:
            yaml_text = factory_yaml.read_text(encoding="utf-8")
        except OSError as err:
            findings.append(
                AuditFinding(
                    layer="quarantine",
                    severity="error",
                    rule_id="QUARANTINE-LOCK-001",
                    path="factory.yaml",
                    line=None,
                    message=f"Unable to read factory.yaml for quarantine verification: {err}",
                )
            )
        else:
            pq_flag, apr_flag = _parse_yaml_quarantine_flags(yaml_text)
            if pq_flag is True or apr_flag is False:
                findings.append(
                    AuditFinding(
                        layer="quarantine",
                        severity="error",
                        rule_id="QUARANTINE-LOCK-001",
                        path="factory.yaml",
                        line=None,
                        message=(
                            "Private quarantine hard lock active in factory.yaml "
                            "(metadata.private_quarantined=true or metadata.allow_public_release=false)."
                        ),
                    )
                )

    return findings


def _discover_self_non_private_packages(target_dir: Path) -> set[str]:
    """Identify non-private top-level Python package names owned by target_dir itself."""
    owned: set[str] = set()

    def _add_if_non_private(pkg: str) -> None:
        norm = pkg.strip().replace("-", "_").lower()
        if not norm:
            return
        if norm.startswith("tqr_private_") or PRIVATE_PACK_IMPORT_RE.match(norm):
            return
        owned.add(norm)

    src_dir = target_dir / "src"
    if src_dir.is_dir():
        for child in src_dir.iterdir():
            if child.is_dir() and (child / "__init__.py").is_file():
                _add_if_non_private(child.name)

    pack_toml = target_dir / "pack.toml"
    if pack_toml.is_file() and not pack_toml.is_symlink():
        with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
            raw_pdoc = tomllib.loads(pack_toml.read_text(encoding="utf-8"))
            nested_pdoc = raw_pdoc.get("pack")
            pdoc: dict[str, Any] = nested_pdoc if isinstance(nested_pdoc, dict) else raw_pdoc
            tier = str(pdoc.get("tier", "")).strip().lower()
            if tier != "private" and pdoc.get("private_quarantined") is not True:
                entry = str(pdoc.get("entry_module", "")).strip()
                if entry:
                    root_pkg = entry.split(":", 1)[0].split(".", 1)[0]
                    _add_if_non_private(root_pkg)

    pyproject_path = target_dir / "pyproject.toml"
    if pyproject_path.is_file() and not pyproject_path.is_symlink():
        with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
            proj = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
            proj_name = str(proj.get("project", {}).get("name", "")).strip()
            if proj_name:
                _add_if_non_private(proj_name)

    return owned


def _is_forbidden_pack_import(module_name: str, self_packages: set[str]) -> bool:
    """Return True when module_name represents a forbidden static pack/private import."""
    mod_root = module_name.split(".", 1)[0].strip().lower()
    if not mod_root:
        return False
    if mod_root.startswith("tqr_private_") or PRIVATE_PACK_IMPORT_RE.match(mod_root):
        return True
    if mod_root in self_packages:
        return False
    return mod_root.startswith(FORBIDDEN_PACK_IMPORT_PREFIXES) or bool(
        FORBIDDEN_PACK_IMPORT_RE.match(mod_root)
    )


def _is_forbidden_pack_dependency(dep_spec: str) -> bool:
    """Return True when a pyproject.toml dependency targets a pack or genesis package."""
    dep_norm = dep_spec.strip().lower()
    dep_name = re.split(r"[<>=!~;\[\s]", dep_norm, maxsplit=1)[0]
    if not dep_name:
        return False
    return dep_name.startswith(FORBIDDEN_PACK_DEP_PREFIXES) or bool(
        FORBIDDEN_PACK_DEP_RE.match(dep_name)
    )


def _is_suspect_py_source(source: str) -> bool:
    """Fast substring pre-filter determining whether a Python file could contain a forbidden pack import."""
    return "import" in source and any(tok in source for tok in _SUSPECT_PY_SUBSTRINGS)


def _check_clean_room_layer(
    target_dir: Path,
    files: list[Path],
    *,
    suspect_py_rels: set[str] | None = None,
    scanned_text_rels: set[str] | None = None,
) -> tuple[bool, list[AuditFinding]]:
    """Layer 4: Verify zero static pack imports, zero bundled private packs, and clean pyproject."""
    findings: list[AuditFinding] = []
    self_packages = _discover_self_non_private_packages(target_dir)

    for fpath in files:
        rel = fpath.relative_to(target_dir).as_posix()
        if "/private/" in f"/{rel}" or rel.startswith("private/"):
            findings.append(
                AuditFinding(
                    layer="clean_room",
                    severity="error",
                    rule_id="CLEAN-001",
                    path=rel,
                    line=None,
                    message="Private pack directory asset bundled inside public repository.",
                )
            )
        if fpath.suffix != ".py":
            continue
        if (
            suspect_py_rels is not None
            and (scanned_text_rels is None or rel in scanned_text_rels)
            and rel not in suspect_py_rels
        ):
            continue
        try:
            source = fpath.read_text(encoding="utf-8")
            if not _is_suspect_py_source(source):
                continue
            tree = ast.parse(source, filename=rel)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _is_forbidden_pack_import(alias.name, self_packages):
                        findings.append(
                            AuditFinding(
                                layer="clean_room",
                                severity="error",
                                rule_id="CLEAN-002",
                                path=rel,
                                line=getattr(node, "lineno", None),
                                message=f"Static domain pack import forbidden in public surface: {alias.name}",
                            )
                        )
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and _is_forbidden_pack_import(node.module, self_packages)
            ):
                findings.append(
                    AuditFinding(
                        layer="clean_room",
                        severity="error",
                        rule_id="CLEAN-002",
                        path=rel,
                        line=getattr(node, "lineno", None),
                        message=f"Static domain pack import forbidden in public surface: {node.module}",
                    )
                )

    pyproject_path = target_dir / "pyproject.toml"
    if pyproject_path.exists():
        try:
            proj = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
            deps = proj.get("project", {}).get("dependencies", [])
            for dep in deps:
                if _is_forbidden_pack_dependency(str(dep)):
                    findings.append(
                        AuditFinding(
                            layer="clean_room",
                            severity="error",
                            rule_id="CLEAN-003",
                            path="pyproject.toml",
                            line=None,
                            message=f"pyproject.toml must not depend on pack '{dep}'.",
                        )
                    )
        except (OSError, tomllib.TOMLDecodeError) as err:
            findings.append(
                AuditFinding(
                    layer="clean_room",
                    severity="error",
                    rule_id="CLEAN-004",
                    path="pyproject.toml",
                    line=None,
                    message=f"Malformed pyproject.toml: {err}",
                )
            )

    return len(findings) == 0, findings


def _check_docs_receipt_layer(
    target_dir: Path,
    files: list[Path],
    *,
    docs_receipt_path: Path | None,
    require_receipt: bool = False,
    precomputed_md_findings: list[AuditFinding] | None = None,
    scanned_text_rels: set[str] | None = None,
) -> tuple[bool, list[AuditFinding]]:
    """Layer 5: Rostra/Eloquence receipt verification and Markdown XSS hygiene."""
    findings: list[AuditFinding] = []
    if precomputed_md_findings is not None:
        findings.extend(precomputed_md_findings)
    for fpath in files:
        if fpath.suffix.lower() != ".md":
            continue
        rel = fpath.relative_to(target_dir).as_posix()
        if precomputed_md_findings is not None and (
            scanned_text_rels is None or rel in scanned_text_rels
        ):
            continue
        try:
            lines = fpath.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        in_fence = False
        for lineno, line in enumerate(lines, start=1):
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if RAW_SCRIPT_TAG_RE.search(line):
                findings.append(
                    AuditFinding(
                        layer="docs_receipt",
                        severity="error",
                        rule_id="DOC-001",
                        path=rel,
                        line=lineno,
                        message="Raw <script> tag forbidden in public Markdown documentation.",
                    )
                )
            if not in_fence and SYNTHETIC_DIATAXIS_BANNER_RE.search(line):
                findings.append(
                    AuditFinding(
                        layer="docs_receipt",
                        severity="error",
                        rule_id="DOC-006",
                        path=rel,
                        line=lineno,
                        message="Synthetic 'Diataxis register:' meta-banner forbidden in public Markdown.",
                    )
                )

    receipt_candidate = docs_receipt_path
    if receipt_candidate is None:
        for default_name in ("PUBLISH_RECEIPT.json", "docs/ELOQUENCE_RECEIPT.json"):
            cand = target_dir / default_name
            if cand.exists():
                receipt_candidate = cand
                break

    if receipt_candidate is None:
        if require_receipt:
            findings.append(
                AuditFinding(
                    layer="docs_receipt",
                    severity="error",
                    rule_id="DOC-002",
                    path="PUBLISH_RECEIPT.json",
                    line=None,
                    message="Required Rostra/Eloquence publication receipt is missing.",
                )
            )
        return len(findings) == 0, findings

    if not receipt_candidate.exists():
        findings.append(
            AuditFinding(
                layer="docs_receipt",
                severity="error",
                rule_id="DOC-002",
                path=str(receipt_candidate),
                line=None,
                message="Explicit Rostra/Eloquence publication receipt file not found.",
            )
        )
    elif receipt_candidate.suffix.lower() == ".json":
        try:
            data = json.loads(receipt_candidate.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Receipt root JSON must be an object")
            if data.get("passed") is not True:
                findings.append(
                    AuditFinding(
                        layer="docs_receipt",
                        severity="error",
                        rule_id="DOC-003",
                        path=str(receipt_candidate),
                        line=None,
                        message="Publication receipt reports passed != true.",
                    )
                )
            rostra_verdict = data.get("rostra_verdict")
            if rostra_verdict is not None and str(rostra_verdict).strip().upper() != "PASS":
                findings.append(
                    AuditFinding(
                        layer="docs_receipt",
                        severity="error",
                        rule_id="DOC-003",
                        path=str(receipt_candidate),
                        line=None,
                        message=f"Publication receipt rostra_verdict must be PASS, got {rostra_verdict!r}.",
                    )
                )
            score = data.get("eloquence_score")
            if score is None or isinstance(score, bool) or not isinstance(score, (int, float)):
                findings.append(
                    AuditFinding(
                        layer="docs_receipt",
                        severity="error",
                        rule_id="DOC-004",
                        path=str(receipt_candidate),
                        line=None,
                        message="Publication receipt requires numeric eloquence_score >= 80.0.",
                    )
                )
            elif float(score) < 80.0:
                findings.append(
                    AuditFinding(
                        layer="docs_receipt",
                        severity="error",
                        rule_id="DOC-004",
                        path=str(receipt_candidate),
                        line=None,
                        message=f"Eloquence score {score} is below minimum threshold 80.0.",
                    )
                )
            for str_field in ("schema_version", "repo", "target"):
                if str_field in data and (
                    not isinstance(data[str_field], str) or not data[str_field].strip()
                ):
                    findings.append(
                        AuditFinding(
                            layer="docs_receipt",
                            severity="error",
                            rule_id="DOC-005",
                            path=str(receipt_candidate),
                            line=None,
                            message=f"Publication receipt field '{str_field}' must be a non-empty string.",
                        )
                    )
        except (OSError, json.JSONDecodeError, ValueError) as err:
            findings.append(
                AuditFinding(
                    layer="docs_receipt",
                    severity="error",
                    rule_id="DOC-005",
                    path=str(receipt_candidate),
                    line=None,
                    message=f"Invalid JSON publication receipt: {err}",
                )
            )
    else:
        text = receipt_candidate.read_text(encoding="utf-8")
        if "PASS" not in text.upper():
            findings.append(
                AuditFinding(
                    layer="docs_receipt",
                    severity="error",
                    rule_id="DOC-003",
                    path=str(receipt_candidate),
                    line=None,
                    message="Markdown publication receipt lacks verified PASS attestation.",
                )
            )

    return len(findings) == 0, findings


def _normalize_binary_extensions(raw: Iterable[Any] | None) -> tuple[set[str], list[str]]:
    """Validate additive binary extensions against ^\\.[a-z0-9]{1,12}$."""
    valid: set[str] = set()
    invalid: list[str] = []
    if raw is None:
        return valid, invalid
    for item in raw:
        if not isinstance(item, str):
            invalid.append(repr(item))
            continue
        cleaned = item.strip().lower()
        if not _VALID_BINARY_EXT_RE.fullmatch(cleaned) or cleaned in PROHIBITED_BINARY_SUFFIXES:
            invalid.append(item)
            continue
        valid.add(cleaned)
    return valid, invalid


def _normalize_prohibited_suffixes(raw: Iterable[Any] | None) -> set[str]:
    """Normalize additive prohibited artifact suffixes (never removes core suffixes)."""
    valid: set[str] = set()
    if raw is None:
        return valid
    for item in raw:
        if not isinstance(item, str):
            continue
        cleaned = item.strip().lower()
        if ".." in cleaned:
            continue
        if _VALID_PROHIBITED_SUFFIX_RE.fullmatch(cleaned):
            valid.add(cleaned)
    return valid


def _normalize_digest_map(raw: Any) -> dict[str, str]:
    """Filter mapping entries to valid lowercase 64-hex SHA-256 -> non-empty label."""
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        digest = k.strip().lower()
        label = v.strip()
        if HEX64_RE.fullmatch(digest) and label:
            out[digest] = label
    return out


def _load_allowlist_extensions(
    target_dir: Path,
    *,
    parsed_manifest: Mapping[str, Any] | None = None,
) -> tuple[set[str], list[AuditFinding]]:
    """Load optional [allowlist.extensions].binary_extensions from PUBLISH_ALLOWLIST.toml."""
    if parsed_manifest is None:
        manifest_path = target_dir / "PUBLISH_ALLOWLIST.toml"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            return set(), []
        try:
            parsed_manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return set(), []
    allow_section = parsed_manifest.get("allowlist", parsed_manifest)
    if not isinstance(allow_section, Mapping):
        return set(), []
    ext_section = allow_section.get("extensions")
    if not isinstance(ext_section, Mapping):
        return set(), []
    raw_exts = ext_section.get("binary_extensions")
    if raw_exts is None:
        return set(), []
    if not isinstance(raw_exts, list):
        return set(), [
            AuditFinding(
                layer="allowlist",
                severity="error",
                rule_id="ALLOW-EXT-001",
                path="PUBLISH_ALLOWLIST.toml",
                line=None,
                message="[allowlist.extensions].binary_extensions must be a list of extension strings.",
            )
        ]
    valid, invalid = _normalize_binary_extensions(raw_exts)
    findings = [
        AuditFinding(
            layer="allowlist",
            severity="error",
            rule_id="ALLOW-EXT-001",
            path="PUBLISH_ALLOWLIST.toml",
            line=None,
            message=f"Invalid or prohibited binary extension in [allowlist.extensions]: {bad!r}",
        )
        for bad in invalid
    ]
    return valid, findings


def _load_digests_file(file_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Load token_digests and path_digests hex64->label maps from a TOML or JSON file."""
    if not file_path.is_file():
        return {}, {}
    try:
        text = file_path.read_text(encoding="utf-8")
        parsed = json.loads(text) if file_path.suffix.lower() == ".json" else tomllib.loads(text)
    except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError):
        return {}, {}
    if not isinstance(parsed, Mapping):
        return {}, {}
    token_map: dict[str, str] = {}
    path_map: dict[str, str] = {}
    token_map.update(_normalize_digest_map(parsed.get("token_digests")))
    token_map.update(_normalize_digest_map(parsed.get("prohibited_token_digests")))
    path_map.update(_normalize_digest_map(parsed.get("path_digests")))
    path_map.update(_normalize_digest_map(parsed.get("prohibited_path_digests")))
    return token_map, path_map


def _collect_config_audit_extensions(
    config: Any,
    target_dir: Path,
) -> tuple[set[str], set[str], dict[str, str], dict[str, str]]:
    """Load additive publish-audit extensions from config.raw['publish_audit']."""
    if config is None:
        return set(), set(), {}, {}
    raw = getattr(config, "raw", config)
    if not isinstance(raw, Mapping):
        return set(), set(), {}, {}
    section = raw.get("publish_audit")
    if not isinstance(section, Mapping):
        return set(), set(), {}, {}

    raw_bins = section.get("extra_binary_extensions")
    bin_exts, _ = _normalize_binary_extensions(raw_bins if isinstance(raw_bins, list) else None)
    raw_proh = section.get("extra_prohibited_suffixes")
    proh_suffixes = _normalize_prohibited_suffixes(raw_proh if isinstance(raw_proh, list) else None)

    token_digests: dict[str, str] = {}
    path_digests: dict[str, str] = {}
    base_dir = Path(getattr(config, "config_dir", target_dir))
    raw_files = section.get("prohibited_digests_files")
    if isinstance(raw_files, list):
        for entry in raw_files:
            if not isinstance(entry, str) or not entry.strip():
                continue
            cand = Path(entry).expanduser()
            if not cand.is_absolute():
                cand = base_dir / cand
            t_map, p_map = _load_digests_file(cand)
            token_digests.update(t_map)
            path_digests.update(p_map)
    return bin_exts, proh_suffixes, token_digests, path_digests


def _collect_registry_audit_extensions(
    registry: Any,
) -> tuple[set[str], set[str], dict[str, str], dict[str, str]]:
    """Collect additive publish-audit extensions from registered HarnessPack plugins."""
    if registry is None:
        return set(), set(), {}, {}
    try:
        from tqr.sdk.bridges import collect_audit_extensions

        entries = collect_audit_extensions(registry)
    except Exception:
        return set(), set(), {}, {}

    bin_exts: set[str] = set()
    proh_suffixes: set[str] = set()
    token_digests: dict[str, str] = {}
    path_digests: dict[str, str] = {}
    for item_obj in entries:
        item: Any = item_obj
        if not isinstance(item, Mapping):
            continue
        raw_bins = item.get("binary_extensions")
        if isinstance(raw_bins, (list, tuple, set, frozenset)):
            valid_bins, _ = _normalize_binary_extensions(raw_bins)
            bin_exts.update(valid_bins)
        raw_proh = item.get("prohibited_suffixes")
        if isinstance(raw_proh, (list, tuple, set, frozenset)):
            proh_suffixes.update(_normalize_prohibited_suffixes(raw_proh))
        token_digests.update(_normalize_digest_map(item.get("prohibited_token_digests")))
        token_digests.update(_normalize_digest_map(item.get("token_digests")))
        path_digests.update(_normalize_digest_map(item.get("prohibited_path_digests")))
        path_digests.update(_normalize_digest_map(item.get("path_digests")))
    return bin_exts, proh_suffixes, token_digests, path_digests


def _scan_line_for_privacy(
    line: str,
    *,
    rel: str,
    lineno: int | None,
    token_digest_table: Mapping[str, str],
    matched_labels: set[str],
    findings: list[AuditFinding],
    path_digest_table: Mapping[str, str] = PROHIBITED_PATH_DIGESTS,
    token_hit_cache: dict[str, str | None] | None = None,
    path_hit_cache: dict[str, str | None] | None = None,
) -> None:
    """Scan a text line against SHA-256 private path and identifier digests."""
    if "/" in line:
        for cand_path in _extract_candidate_paths(line):
            if path_hit_cache is not None:
                if cand_path in path_hit_cache:
                    label = path_hit_cache[cand_path]
                else:
                    label = path_digest_table.get(_sha256_token(cand_path))
                    path_hit_cache[cand_path] = label
            else:
                label = path_digest_table.get(_sha256_token(cand_path))
            if label and label not in matched_labels:
                matched_labels.add(label)
                findings.append(
                    AuditFinding(
                        layer="private_identifier",
                        severity="error",
                        rule_id="PRIV-PATH",
                        path=rel,
                        line=lineno,
                        message=f"Prohibited private path digest matched ({label}).",
                    )
                )

    for cand_tok in _extract_candidate_tokens(line):
        if token_hit_cache is not None:
            if cand_tok in token_hit_cache:
                label = token_hit_cache[cand_tok]
            else:
                label = token_digest_table.get(_sha256_token(cand_tok))
                token_hit_cache[cand_tok] = label
        else:
            label = token_digest_table.get(_sha256_token(cand_tok))
        if label and label not in matched_labels:
            matched_labels.add(label)
            findings.append(
                AuditFinding(
                    layer="private_identifier",
                    severity="error",
                    rule_id="PRIV-TOKEN",
                    path=rel,
                    line=lineno,
                    message=f"Prohibited private identifier digest matched ({label}).",
                )
            )

    if (
        "/.config/" in line
        and BROKEN_XDG_CONFIG_SUBPATH_RE.search(line)
        and "broken_xdg_subpath" not in matched_labels
    ):
        matched_labels.add("broken_xdg_subpath")
        findings.append(
            AuditFinding(
                layer="private_identifier",
                severity="error",
                rule_id="PATH-XDG-001",
                path=rel,
                line=lineno,
                message=(
                    "Broken non-XDG legacy subpath under ~/.config/<slug>/ detected; "
                    "use ~/.local/share/<slug>/, ~/.local/bin/, or ~/src/<slug>/."
                ),
            )
        )

    if (
        "mini" in line
        and CONDA_ENV_PATH_LEAK_RE.search(line)
        and "conda_path_leak" not in matched_labels
    ):
        matched_labels.add("conda_path_leak")
        findings.append(
            AuditFinding(
                layer="private_identifier",
                severity="error",
                rule_id="PATH-CONDA-001",
                path=rel,
                line=lineno,
                message="Hardcoded personal conda installation path detected in public surface.",
            )
        )


def _run_umbrella_publish_audit(
    umbrella_root: Path,
    *,
    strict: bool = True,
    private_fleet_path: Path | None = None,
    require_allowlist: bool | None = None,
    check_clean_room: bool = True,
    docs_receipt_path: Path | None = None,
    require_receipt: bool = False,
    extra_prohibited_digests: Mapping[str, str] | None = None,
    extra_binary_extensions: Iterable[str] | None = None,
    extra_prohibited_suffixes: Iterable[str] | None = None,
    extra_prohibited_path_digests: Mapping[str, str] | None = None,
    config: Any | None = None,
    registry: Any | None = None,
) -> PublishAuditReport:
    """Audit all public sub-repositories under an umbrella WORKSPACE.toml + verify private quarantine."""
    ws_path = umbrella_root / "WORKSPACE.toml"
    slug = "tqr"
    core_rel_paths: list[str] = []
    packs_root_name = ""
    try:
        ws_doc = tomllib.loads(ws_path.read_text(encoding="utf-8"))
        umb_tbl = ws_doc.get("umbrella")
        if isinstance(umb_tbl, dict):
            slug = str(umb_tbl.get("slug") or slug).strip() or slug
            packs_root_name = str(umb_tbl.get("packs_root") or "").strip()
        repos_tbl = ws_doc.get("repositories")
        if isinstance(repos_tbl, dict):
            for _k, entry in sorted(repos_tbl.items()):
                if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                    core_rel_paths.append(entry["path"].strip())
    except (OSError, tomllib.TOMLDecodeError):
        pass

    if not core_rel_paths:
        core_rel_paths = [f"{slug}-core", f"{slug}-genesis", f"{slug}-maintenance"]
    if not packs_root_name:
        packs_root_name = f"{slug}-packs"

    public_repos: list[Path] = []
    seen_repos: set[Path] = set()
    for rel_repo in core_rel_paths:
        cand = (umbrella_root / rel_repo).resolve()
        if cand.is_dir() and cand not in seen_repos:
            seen_repos.add(cand)
            public_repos.append(cand)

    packs_root = umbrella_root / packs_root_name
    for public_tier in ("batteries", "public"):
        tier_dir = packs_root / public_tier
        if not tier_dir.is_dir():
            continue
        for child in sorted(tier_dir.iterdir(), key=lambda p: p.name):
            if not child.is_dir() or child.name.startswith("."):
                continue
            if any(
                (child / marker).is_file()
                for marker in ("pack.toml", "factory.yaml", "PUBLISH_ALLOWLIST.toml", "pyproject.toml")
            ):
                resolved_child = child.resolve()
                if resolved_child not in seen_repos:
                    seen_repos.add(resolved_child)
                    public_repos.append(child)

    private_repos: list[Path] = []
    priv_dir = packs_root / "private"
    if priv_dir.is_dir():
        for child in sorted(priv_dir.iterdir(), key=lambda p: p.name):
            if not child.is_dir() or child.name.startswith("."):
                continue
            if (child / "pack.toml").is_file() or (child / "factory.yaml").is_file():
                private_repos.append(child)

    agg_layers: dict[str, bool] = {
        "allowlist": True,
        "secrets_entropy": True,
        "private_and_cyrillic": True,
        "clean_room": True,
        "rostra_eloquence": True,
    }
    agg_findings: list[AuditFinding] = []
    total_scanned = 0
    max_dyn_private = 0

    for pub_repo in public_repos:
        rel_prefix = pub_repo.resolve().relative_to(umbrella_root.resolve()).as_posix()
        sub_report = run_publish_audit(
            pub_repo,
            strict=strict,
            private_fleet_path=private_fleet_path,
            require_allowlist=require_allowlist,
            check_clean_room=check_clean_room,
            docs_receipt_path=docs_receipt_path,
            require_receipt=require_receipt,
            extra_prohibited_digests=extra_prohibited_digests,
            extra_binary_extensions=extra_binary_extensions,
            extra_prohibited_suffixes=extra_prohibited_suffixes,
            extra_prohibited_path_digests=extra_prohibited_path_digests,
            config=config,
            registry=registry,
        )
        total_scanned += sub_report.files_scanned
        max_dyn_private = max(max_dyn_private, sub_report.dynamic_private_packs_loaded)
        for layer_key, layer_val in sub_report.layers.items():
            agg_layers[layer_key] = agg_layers.get(layer_key, True) and bool(layer_val)
        for f in sub_report.findings:
            agg_findings.append(
                AuditFinding(
                    layer=f.layer,
                    severity=f.severity,
                    rule_id=f.rule_id,
                    path=f"{rel_prefix}/{f.path}",
                    line=f.line,
                    message=f.message,
                )
            )

    for priv_repo in private_repos:
        rel_priv = priv_repo.resolve().relative_to(umbrella_root.resolve()).as_posix()
        lock_checks = _check_quarantine_lock(priv_repo)
        has_active_lock = any(
            item.rule_id == "QUARANTINE-LOCK-001"
            and "Private quarantine hard lock active" in item.message
            for item in lock_checks
        )
        if not has_active_lock:
            agg_layers["private_and_cyrillic"] = False
            agg_findings.append(
                AuditFinding(
                    layer="quarantine",
                    severity="error",
                    rule_id="QUARANTINE-MISSING-001",
                    path=rel_priv,
                    line=None,
                    message=(
                        f"Private pack {rel_priv} is missing mandatory quarantine hard lock "
                        "(private_quarantined=true, allow_public_release=false)."
                    ),
                )
            )
        git_cfg = priv_repo / ".git" / "config"
        if git_cfg.is_file():
            with contextlib.suppress(OSError, UnicodeDecodeError):
                gtext = git_cfg.read_text(encoding="utf-8")
                if '[remote "' in gtext:
                    agg_layers["private_and_cyrillic"] = False
                    agg_findings.append(
                        AuditFinding(
                            layer="quarantine",
                            severity="error",
                            rule_id="QUARANTINE-REMOTE-001",
                            path=f"{rel_priv}/.git/config",
                            line=None,
                            message=f"Quarantined private pack {rel_priv} must have zero git remotes.",
                        )
                    )

    if strict:
        passed = all(agg_layers.values()) and len(agg_findings) == 0
    else:
        passed = not any(f.severity == "error" for f in agg_findings)

    status = "PASS" if passed else "FAIL"
    summary = (
        f"publish-audit {status} (umbrella): public_repos={len(public_repos)} "
        f"private_quarantined={len(private_repos)} scanned={total_scanned} "
        f"findings={len(agg_findings)}"
    )
    return PublishAuditReport(
        target_dir=str(umbrella_root),
        passed=passed,
        strict=strict,
        files_scanned=total_scanned,
        layers=agg_layers,
        findings=tuple(agg_findings),
        dynamic_private_packs_loaded=max(max_dyn_private, len(private_repos)),
        summary=summary,
    )


def run_publish_audit(
    target_dir: Path,
    *,
    strict: bool = True,
    private_fleet_path: Path | None = None,
    require_allowlist: bool | None = None,
    check_clean_room: bool = True,
    docs_receipt_path: Path | None = None,
    require_receipt: bool = False,
    extra_prohibited_digests: Mapping[str, str] | None = None,
    extra_binary_extensions: Iterable[str] | None = None,
    extra_prohibited_suffixes: Iterable[str] | None = None,
    extra_prohibited_path_digests: Mapping[str, str] | None = None,
    config: Any | None = None,
    registry: Any | None = None,
) -> PublishAuditReport:
    """Execute the 5-layer zero-leakage publication firewall on target_dir."""
    root = Path(target_dir)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Audit target directory does not exist: {root}")

    if (root / "WORKSPACE.toml").is_file() and not (root / "PUBLISH_ALLOWLIST.toml").is_file():
        return _run_umbrella_publish_audit(
            root,
            strict=strict,
            private_fleet_path=private_fleet_path,
            require_allowlist=require_allowlist,
            check_clean_room=check_clean_room,
            docs_receipt_path=docs_receipt_path,
            require_receipt=require_receipt,
            extra_prohibited_digests=extra_prohibited_digests,
            extra_binary_extensions=extra_binary_extensions,
            extra_prohibited_suffixes=extra_prohibited_suffixes,
            extra_prohibited_path_digests=extra_prohibited_path_digests,
            config=config,
            registry=registry,
        )

    effective_require_allowlist = strict if require_allowlist is None else require_allowlist
    effective_require_receipt = bool(strict and require_receipt)

    files, symlinks = _walk_repo_entries(root)
    manifest_exists, parsed_manifest, manifest_error = _parse_allowlist_manifest(root)
    manifest_for_helpers = (
        parsed_manifest
        if (parsed_manifest is not None and not (root / "PUBLISH_ALLOWLIST.toml").is_symlink())
        else {}
    )
    explicit_allowlist_paths = _load_explicit_allowlist_paths(
        root, parsed_manifest=manifest_for_helpers
    )

    # Additive audit extensions from PUBLISH_ALLOWLIST.toml, config, registry, and direct kwargs.
    # Core PROHIBITED_BINARY_SUFFIXES and core secret/digest rules can NEVER be weakened or removed.
    allowlist_bin_exts, allowlist_ext_findings = _load_allowlist_extensions(
        root, parsed_manifest=manifest_for_helpers
    )
    cfg_bins, cfg_proh, cfg_tok_digests, cfg_path_digests = _collect_config_audit_extensions(
        config, root
    )
    reg_bins, reg_proh, reg_tok_digests, reg_path_digests = _collect_registry_audit_extensions(
        registry
    )
    kw_bins, _ = _normalize_binary_extensions(extra_binary_extensions)
    kw_proh = _normalize_prohibited_suffixes(extra_prohibited_suffixes)

    effective_prohibited_suffixes: tuple[str, ...] = tuple(
        dict.fromkeys((*PROHIBITED_BINARY_SUFFIXES, *sorted(cfg_proh | reg_proh | kw_proh)))
    )
    effective_binary_extensions: frozenset[str] = frozenset(
        (set(BINARY_EXTENSIONS) | allowlist_bin_exts | cfg_bins | reg_bins | kw_bins)
        - set(effective_prohibited_suffixes)
    )

    fleet_file = (
        private_fleet_path
        if private_fleet_path is not None
        else _discover_default_private_fleet(root)
    )
    dynamic_digests = load_private_fleet_digests(fleet_file)

    token_digest_table: dict[str, str] = dict(PROHIBITED_TOKEN_DIGESTS)
    token_digest_table.update(dynamic_digests)
    token_digest_table.update(cfg_tok_digests)
    token_digest_table.update(reg_tok_digests)
    if extra_prohibited_digests:
        token_digest_table.update(_normalize_digest_map(extra_prohibited_digests))

    path_digest_table: dict[str, str] = dict(PROHIBITED_PATH_DIGESTS)
    path_digest_table.update(cfg_path_digests)
    path_digest_table.update(reg_path_digests)
    if extra_prohibited_path_digests:
        path_digest_table.update(_normalize_digest_map(extra_prohibited_path_digests))

    all_findings: list[AuditFinding] = []

    # Layer 1: Allowlist
    allow_ok, allow_findings = _check_allowlist_layer(
        root,
        files,
        require_allowlist=effective_require_allowlist,
        parsed_manifest=parsed_manifest,
        manifest_exists=manifest_exists,
        manifest_error=manifest_error,
    )
    if allowlist_ext_findings:
        allow_findings.extend(allowlist_ext_findings)
        allow_ok = False
    all_findings.extend(allow_findings)

    # Standalone private quarantine hard lock (pack.toml / factory.yaml)
    quarantine_findings = _check_quarantine_lock(root)
    is_quarantined_repo = any(
        item.rule_id == "QUARANTINE-LOCK-001"
        and "Private quarantine hard lock active" in item.message
        for item in quarantine_findings
    )

    # Layer 2 (Secrets/Entropy/Symlinks/Binaries) & Layer 3 (SHA-256 Private + 0-Cyrillic)
    secret_findings: list[AuditFinding] = []
    privacy_findings: list[AuditFinding] = []
    scanned_count = 0

    for link in symlinks:
        rel_link = link.relative_to(root).as_posix()
        escapes = not _is_within_root(link, root)
        scope_note = "escaping repository root" if escapes else "inside repository"
        secret_findings.append(
            AuditFinding(
                layer="secrets",
                severity="error",
                rule_id="SYMLINK-001",
                path=rel_link,
                line=None,
                message=f"Symlink forbidden in public repository ({scope_note}): {rel_link}",
            )
        )

    text_candidates: list[tuple[Path, str]] = []
    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        lower_name = fpath.name.lower()
        if not is_quarantined_repo:
            rel_parent_parts = tuple(p.lower() for p in Path(rel).parts[:-1])
            is_exp_card = (
                lower_name.startswith("exp-")
                and lower_name.endswith(".md")
                and len(lower_name) >= 7
                and lower_name[4:7].isdigit()
            )
            if "experiences" in rel_parent_parts or is_exp_card:
                privacy_findings.append(
                    AuditFinding(
                        layer="private_identifier",
                        severity="error",
                        rule_id="PRIV-EXP-001",
                        path=rel,
                        line=None,
                        message="Experience files and experiences/ directories must always remain in private quarantined packs.",
                    )
                )
        if fpath.name.endswith(".env") and not fpath.name.endswith(".env.example"):
            secret_findings.append(
                AuditFinding(
                    layer="secrets",
                    severity="error",
                    rule_id="SEC-ENV",
                    path=rel,
                    line=None,
                    message="Raw .env credential file must never be staged in a public repo.",
                )
            )
        if lower_name.endswith(effective_prohibited_suffixes) and rel not in explicit_allowlist_paths:
            secret_findings.append(
                AuditFinding(
                    layer="secrets",
                    severity="error",
                    rule_id="BIN-001",
                    path=rel,
                    line=None,
                    message=f"Unallowlisted binary or database artifact forbidden in public repo: {rel}",
                )
            )
            continue
        if fpath.suffix.lower() in effective_binary_extensions:
            continue
        text_candidates.append((fpath, rel))

    scanned_text_rels = {rel for _, rel in text_candidates}
    precomputed_md_findings: list[AuditFinding] = []
    suspect_py_rels: set[str] = set()

    rust_scan = (
        try_rust_publish_audit_scan(
            root_dir=root,
            rel_paths=[rel for _, rel in text_candidates],
            token_digests=list(token_digest_table.items()),
            path_digests=list(path_digest_table.items()),
            check_markdown=True,
        )
        if text_candidates
        else None
    )

    if rust_scan is not None:
        scanned_count = int(rust_scan["scanned_count"])
        for rule_id, f_rel, lineno, msg in rust_scan["secret_findings"]:
            secret_findings.append(
                AuditFinding(
                    layer="secrets",
                    severity="error",
                    rule_id=rule_id,
                    path=f_rel,
                    line=lineno,
                    message=msg,
                )
            )
        for layer, rule_id, f_rel, lineno, msg in rust_scan["privacy_findings"]:
            privacy_findings.append(
                AuditFinding(
                    layer=layer,
                    severity="error",
                    rule_id=rule_id,
                    path=f_rel,
                    line=lineno,
                    message=msg,
                )
            )
        for rule_id, f_rel, lineno, msg in rust_scan["docs_findings"]:
            precomputed_md_findings.append(
                AuditFinding(
                    layer="docs_receipt",
                    severity="error",
                    rule_id=rule_id,
                    path=f_rel,
                    line=lineno,
                    message=msg,
                )
            )
        suspect_py_rels.update(rust_scan["suspect_py_files"])
    else:
        token_hit_cache: dict[str, str | None] = {}
        path_hit_cache: dict[str, str | None] = {}
        for fpath, rel in text_candidates:
            try:
                text = fpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            scanned_count += 1
            if fpath.suffix == ".py" and _is_suspect_py_source(text):
                suspect_py_rels.add(rel)

            is_md = fpath.suffix.lower() == ".md"
            in_fence = False
            file_matched_labels: set[str] = set()
            for lineno, line in enumerate(text.splitlines(), start=1):
                # Layer 2: Secrets and high-entropy credentials
                for rule_id, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        secret_findings.append(
                            AuditFinding(
                                layer="secrets",
                                severity="error",
                                rule_id=rule_id,
                                path=rel,
                                line=lineno,
                                message=f"Credential or bot pattern matched ({rule_id}).",
                            )
                        )
                if "=" in line or ":" in line:
                    flagged_entropy_line = False
                    for assign_match in SECRET_ASSIGN_RE.finditer(line):
                        val = assign_match.group(1)
                        if _is_high_entropy_secret(val, credential_key=True):
                            secret_findings.append(
                                AuditFinding(
                                    layer="secrets",
                                    severity="error",
                                    rule_id="SEC-ENTROPY",
                                    path=rel,
                                    line=lineno,
                                    message="High-entropy hardcoded credential assignment detected.",
                                )
                            )
                            flagged_entropy_line = True
                    if not flagged_entropy_line:
                        for unquoted_match in SECRET_ASSIGN_UNQUOTED_RE.finditer(line):
                            val = unquoted_match.group(1)
                            if _is_high_entropy_secret(val, credential_key=True):
                                secret_findings.append(
                                    AuditFinding(
                                        layer="secrets",
                                        severity="error",
                                        rule_id="SEC-ENTROPY",
                                        path=rel,
                                        line=lineno,
                                        message="Unquoted high-entropy credential assignment detected.",
                                    )
                                )
                                break

                # Layer 3a: Zero Cyrillic characters (AC-2)
                if not line.isascii() and CYRILLIC_RE.search(line):
                    privacy_findings.append(
                        AuditFinding(
                            layer="cyrillic",
                            severity="error",
                            rule_id="LANG-001",
                            path=rel,
                            line=lineno,
                            message="Cyrillic character detected; public surface must be 100% English.",
                        )
                    )

                # Layer 3b: SHA-256 private path & identifier checks (raw + concatenated strings)
                line_matched_labels: set[str] = set()
                _scan_line_for_privacy(
                    line,
                    rel=rel,
                    lineno=lineno,
                    token_digest_table=token_digest_table,
                    matched_labels=line_matched_labels,
                    findings=privacy_findings,
                    path_digest_table=path_digest_table,
                    token_hit_cache=token_hit_cache,
                    path_hit_cache=path_hit_cache,
                )
                if "+" in line and ('"' in line or "'" in line):
                    concat_line = CONCAT_LINE_RE.sub("", line)
                    if concat_line != line:
                        _scan_line_for_privacy(
                            concat_line,
                            rel=rel,
                            lineno=lineno,
                            token_digest_table=token_digest_table,
                            matched_labels=line_matched_labels,
                            findings=privacy_findings,
                            path_digest_table=path_digest_table,
                            token_hit_cache=token_hit_cache,
                            path_hit_cache=path_hit_cache,
                        )
                file_matched_labels.update(line_matched_labels)

                # Layer 5 Markdown hygiene inline (avoids re-reading all .md files)
                if is_md:
                    if line.lstrip().startswith("```"):
                        in_fence = not in_fence
                    else:
                        if "<" in line and RAW_SCRIPT_TAG_RE.search(line):
                            precomputed_md_findings.append(
                                AuditFinding(
                                    layer="docs_receipt",
                                    severity="error",
                                    rule_id="DOC-001",
                                    path=rel,
                                    line=lineno,
                                    message="Raw <script> tag forbidden in public Markdown documentation.",
                                )
                            )
                        if not in_fence and ":" in line and SYNTHETIC_DIATAXIS_BANNER_RE.search(line):
                            precomputed_md_findings.append(
                                AuditFinding(
                                    layer="docs_receipt",
                                    severity="error",
                                    rule_id="DOC-006",
                                    path=rel,
                                    line=lineno,
                                    message="Synthetic 'Diataxis register:' meta-banner forbidden in public Markdown.",
                                )
                            )

            # Multi-line string concatenation scan against all SHA-256 digests + paths.
            if "+" in text and ('"' in text or "'" in text):
                normalized_full = CONCAT_TEXT_RE.sub("", text)
                if normalized_full != text:
                    _scan_line_for_privacy(
                        normalized_full,
                        rel=rel,
                        lineno=None,
                        token_digest_table=token_digest_table,
                        matched_labels=file_matched_labels,
                        findings=privacy_findings,
                        path_digest_table=path_digest_table,
                        token_hit_cache=token_hit_cache,
                        path_hit_cache=path_hit_cache,
                    )

    secrets_ok = len(secret_findings) == 0
    privacy_ok = len(privacy_findings) == 0 and len(quarantine_findings) == 0
    all_findings.extend(quarantine_findings)
    all_findings.extend(secret_findings)
    all_findings.extend(privacy_findings)

    # Layer 4: Clean-Room zero-pack check
    if check_clean_room:
        clean_ok, clean_findings = _check_clean_room_layer(
            root,
            files,
            suspect_py_rels=suspect_py_rels,
            scanned_text_rels=scanned_text_rels,
        )
        all_findings.extend(clean_findings)
    else:
        clean_ok = True

    # Layer 5: Rostra & Eloquence receipt / Markdown hygiene
    docs_ok, docs_findings = _check_docs_receipt_layer(
        root,
        files,
        docs_receipt_path=docs_receipt_path,
        require_receipt=effective_require_receipt,
        precomputed_md_findings=precomputed_md_findings,
        scanned_text_rels=scanned_text_rels,
    )
    all_findings.extend(docs_findings)

    layers = {
        "allowlist": allow_ok,
        "secrets_entropy": secrets_ok,
        "private_and_cyrillic": privacy_ok,
        "clean_room": clean_ok,
        "rostra_eloquence": docs_ok,
    }
    if strict:
        passed = all(layers.values()) and len(all_findings) == 0
    else:
        passed = not any(f.severity == "error" for f in all_findings)

    status = "PASS" if passed else "FAIL"
    summary = (
        f"publish-audit {status}: scanned={scanned_count} findings={len(all_findings)} "
        f"dynamic_private_packs={len(dynamic_digests)}"
    )
    return PublishAuditReport(
        target_dir=str(root),
        passed=passed,
        strict=strict,
        files_scanned=scanned_count,
        layers=layers,
        findings=tuple(all_findings),
        dynamic_private_packs_loaded=len(dynamic_digests),
        summary=summary,
    )
