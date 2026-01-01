"""Generation inspection, Merkle verification, atomic rollback, backups, and profile switching."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import stat
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tqr.config import is_secret_config_relpath
from tqr.kernel.rust_bridge import try_rust_batch_hash_and_collect
from tqr.lifecycle.transactions import (
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
    append_wal_entry,
    atomic_symlink,
    atomic_write_bytes,
    atomic_write_text,
    compute_merkle_root,
    sha256_file,
    transaction_lock,
    utc_now_iso,
)

GENERATION_RE = re.compile(r"^gen-(\d{4,})$")
STANDARD_PROFILES = ("default", "minimal", "legacy-ai", "home-private", "work-clean")
_PROFILE_ACTIVE_RE = re.compile(r"^active\s*=")
_PROFILE_MODE_RE = re.compile(r"^mode\s*=")


def _invalidate_hooks_cache_safe(state_dir: Path) -> None:
    with contextlib.suppress(Exception):
        from tqr.hooks.runner import invalidate_hook_manifest_cache

        invalidate_hook_manifest_cache(state_dir)


@dataclass(frozen=True)
class GenerationInfo:
    """Metadata describing one committed generation directory."""

    generation_id: str
    path: Path
    created_at: str | None
    merkle_root: str | None
    tx_id: str | None
    slug: str | None
    is_current: bool
    manifest_valid: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize generation info to a JSON-safe dictionary."""
        return {
            "generation_id": self.generation_id,
            "path": str(self.path),
            "created_at": self.created_at,
            "merkle_root": self.merkle_root,
            "tx_id": self.tx_id,
            "slug": self.slug,
            "is_current": self.is_current,
            "manifest_valid": self.manifest_valid,
        }


def get_current_generation(state_dir: Path) -> str | None:
    """Return the active generation ID referenced by state_dir/current, or None."""
    current_link = Path(state_dir) / "current"
    if not current_link.is_symlink():
        return None
    target = os.readlink(current_link)
    name = Path(target).name
    return name if GENERATION_RE.match(name) else None


def next_generation_id(state_dir: Path) -> str:
    """Return the next zero-padded generation identifier (gen-0001, gen-0002, ...)."""
    gens_dir = Path(state_dir) / "generations"
    if not gens_dir.exists():
        return "gen-0001"
    max_num = 0
    for child in gens_dir.iterdir():
        if child.is_dir():
            match = GENERATION_RE.match(child.name)
            if match:
                max_num = max(max_num, int(match.group(1)))
    return f"gen-{max_num + 1:04d}"


def verify_generation_merkle(generation_dir: Path) -> tuple[bool, str]:
    """Recompute binary SHA-256 Merkle root and verify snapshotted config files in constant time."""
    gen_root = Path(generation_dir)
    manifest_path = gen_root / "manifest.json"
    if not manifest_path.exists():
        return False, f"Missing manifest.json in {gen_root}"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        return False, f"Invalid manifest.json in {gen_root}: {err}"

    recorded_root = str(manifest.get("merkle_root", ""))
    entries: list[tuple[str, str]] = []
    recorded_digests: dict[str, str] = {}
    for item in manifest.get("config_files", []):
        rel = str(item.get("relpath", ""))
        digest = str(item.get("sha256", ""))
        entries.append((rel, digest))
        recorded_digests[rel] = digest
    computed_root = compute_merkle_root(entries)
    if not hmac.compare_digest(recorded_root, computed_root):
        return (
            False,
            f"Merkle root mismatch in {gen_root.name}: "
            f"recorded={recorded_root[:12]} computed={computed_root[:12]}",
        )

    config_snap_dir = gen_root / "config"
    if config_snap_dir.is_dir():
        declared_snaps = manifest.get("snapshot_files", [])
        if isinstance(declared_snaps, list):
            for rel_raw in declared_snaps:
                rel_str = str(rel_raw)
                cand = config_snap_dir / rel_str
                if not cand.is_file() or cand.is_symlink():
                    return False, f"Missing snapshotted config file in {gen_root.name}: {rel_str}"
        to_verify: list[tuple[str, Path, str]] = []
        for snap_file in sorted(config_snap_dir.rglob("*")):
            if snap_file.is_dir():
                continue
            rel_str = snap_file.relative_to(config_snap_dir).as_posix()
            if snap_file.is_symlink():
                return False, f"Symlink forbidden inside generation snapshot {gen_root.name}: {rel_str}"
            expected_digest = recorded_digests.get(rel_str)
            if expected_digest is None:
                return False, f"Unrecorded file inside generation snapshot {gen_root.name}: {rel_str}"
            to_verify.append((rel_str, snap_file, expected_digest))

        if to_verify:
            rust_results = try_rust_batch_hash_and_collect(
                submode=1,
                allowed_roots=[str(config_snap_dir.resolve())],
                entries=[(rel, str(fp), exp) for rel, fp, exp in to_verify],
            )
            if rust_results is not None and len(rust_results) == len(to_verify):
                for (rel_str, _snap_file, _expected_digest), (status, _actual, _sz) in zip(
                    to_verify, rust_results, strict=True
                ):
                    if status != 0:
                        return (
                            False,
                            f"Config snapshot digest mismatch in {gen_root.name} for {rel_str}",
                        )
            else:
                for rel_str, snap_file, expected_digest in to_verify:
                    actual_digest, _ = sha256_file(snap_file)
                    if not hmac.compare_digest(actual_digest, expected_digest):
                        return (
                            False,
                            f"Config snapshot digest mismatch in {gen_root.name} for {rel_str}",
                        )
    else:
        eff_cfg = gen_root / "effective-config.toml"
        expected_cfg_digest = recorded_digests.get("config.toml")
        if eff_cfg.is_file() and not eff_cfg.is_symlink() and expected_cfg_digest is not None:
            actual_cfg_digest, _ = sha256_file(eff_cfg)
            if not hmac.compare_digest(actual_cfg_digest, expected_cfg_digest):
                return (
                    False,
                    f"effective-config.toml digest mismatch in {gen_root.name}",
                )

    return True, computed_root


def list_generations(state_dir: Path, *, verify: bool = True) -> list[GenerationInfo]:
    """List all committed generations under state_dir/generations sorted oldest-to-newest."""
    state_root = Path(state_dir)
    gens_dir = state_root / "generations"
    if not gens_dir.exists():
        return []
    current_id = get_current_generation(state_root)
    results: list[tuple[int, GenerationInfo]] = []
    for child in gens_dir.iterdir():
        if not child.is_dir():
            continue
        match = GENERATION_RE.match(child.name)
        if not match:
            continue
        gen_num = int(match.group(1))
        manifest_path = child / "manifest.json"
        created_at: str | None = None
        merkle_root: str | None = None
        tx_id: str | None = None
        slug: str | None = None
        manifest_valid = False
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                created_at = manifest.get("created_at")
                merkle_root = manifest.get("merkle_root")
                tx_id = manifest.get("tx_id")
                slug = manifest.get("slug")
                if verify:
                    manifest_valid, _ = verify_generation_merkle(child)
                else:
                    manifest_valid = isinstance(merkle_root, str) and bool(merkle_root)
            except (OSError, json.JSONDecodeError):
                manifest_valid = False
        results.append(
            (
                gen_num,
                GenerationInfo(
                    generation_id=child.name,
                    path=child,
                    created_at=created_at,
                    merkle_root=merkle_root,
                    tx_id=tx_id,
                    slug=slug,
                    is_current=(child.name == current_id),
                    manifest_valid=manifest_valid,
                ),
            )
        )
    results.sort(key=lambda pair: pair[0])
    return [info for _, info in results]


def _resolve_generation_config_dir(
    generation_dir: Path,
    manifest: dict[str, Any],
    explicit_config_dir: Path | None,
) -> Path | None:
    """Resolve target config_dir from explicit override, manifest metadata, or effective-config."""
    if explicit_config_dir is not None:
        return Path(explicit_config_dir)

    raw_cfg_dir = manifest.get("config_dir")
    if isinstance(raw_cfg_dir, str) and raw_cfg_dir.strip():
        return Path(raw_cfg_dir.strip())

    for item in manifest.get("config_files", []):
        if not isinstance(item, dict):
            continue
        abs_str = item.get("abs_path")
        rel_str = item.get("relpath")
        if isinstance(abs_str, str) and isinstance(rel_str, str) and abs_str and rel_str:
            abs_p = Path(abs_str)
            rel_parts = Path(rel_str).parts
            if rel_parts and len(abs_p.parts) > len(rel_parts) and abs_p.parts[-len(rel_parts) :] == rel_parts:
                return abs_p.parents[len(rel_parts) - 1]

    eff_cfg = generation_dir / "effective-config.toml"
    if eff_cfg.is_file():
        with contextlib.suppress(OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            parsed = tomllib.loads(eff_cfg.read_text(encoding="utf-8"))
            cfg_val = parsed.get("paths", {}).get("config_dir")
            if isinstance(cfg_val, str) and cfg_val.strip():
                return Path(cfg_val.strip())
    return None


def _collect_generation_restore_payload(
    generation_dir: Path,
    manifest: dict[str, Any],
    target_config_dir: Path | None,
) -> list[tuple[str, bytes]]:
    """Build ordered (relpath, bytes) pairs to restore into target_config_dir on rollback."""
    config_snap_dir = generation_dir / "config"
    payload: list[tuple[str, bytes]] = []
    if config_snap_dir.is_dir():
        for snap_file in sorted(config_snap_dir.rglob("*")):
            if not snap_file.is_file() or snap_file.is_symlink():
                continue
            rel = snap_file.relative_to(config_snap_dir).as_posix()
            if is_secret_config_relpath(rel):
                continue
            payload.append((rel, snap_file.read_bytes()))
        return payload

    # Backward-compatible fallback for pre-Wave-9 generations (gen-0001..0008 without config/).
    eff_cfg = generation_dir / "effective-config.toml"
    if eff_cfg.is_file() and not eff_cfg.is_symlink():
        payload.append(("config.toml", eff_cfg.read_bytes()))
        return payload

    active_prof = manifest.get("active_profile")
    if (
        isinstance(active_prof, str)
        and active_prof.strip()
        and target_config_dir is not None
        and (target_config_dir / "config.toml").is_file()
    ):
        prof_name = active_prof.strip()
        new_mode = "legacy-ai" if prof_name == "legacy-ai" else "modular"
        raw_cfg = (target_config_dir / "config.toml").read_text(encoding="utf-8")
        patched = _update_profile_section_toml(raw_cfg, prof_name, new_mode)
        payload.append(("config.toml", patched.encode("utf-8")))
    return payload


def _rollback_generation_impl(
    state_root: Path,
    *,
    target: str | None,
    config_dir: Path | None,
    dry_run: bool,
) -> dict[str, Any]:
    """Internal implementation of rollback_generation (runs locked when dry_run=False)."""
    generations = list_generations(state_root)
    if not generations:
        raise FileNotFoundError(f"No committed generations found in {state_root}")

    current_id = get_current_generation(state_root)
    if target is None:
        if current_id is None:
            target_info = generations[-1]
        else:
            ids = [g.generation_id for g in generations]
            if current_id not in ids:
                target_info = generations[-1]
            else:
                idx = ids.index(current_id)
                if idx == 0:
                    raise ValueError(
                        f"Already at earliest generation ({current_id}); cannot roll back further"
                    )
                target_info = generations[idx - 1]
    else:
        matched = [g for g in generations if g.generation_id == target]
        if not matched:
            raise FileNotFoundError(f"Requested rollback generation not found: {target}")
        target_info = matched[0]

    merkle_ok, merkle_detail = verify_generation_merkle(target_info.path)
    if not merkle_ok:
        raise ValueError(f"Refusing rollback to corrupted generation: {merkle_detail}")

    manifest_path = target_info.path / "manifest.json"
    manifest: dict[str, Any] = {}
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    target_config_dir = _resolve_generation_config_dir(target_info.path, manifest, config_dir)
    restore_payload = _collect_generation_restore_payload(
        target_info.path, manifest, target_config_dir
    )
    planned_relpaths = [rel for rel, _ in restore_payload]

    symlink_target = f"generations/{target_info.generation_id}"
    result: dict[str, Any] = {
        "operation": "rollback",
        "dry_run": dry_run,
        "previous_generation": current_id,
        "target_generation": target_info.generation_id,
        "merkle_root": target_info.merkle_root,
        "symlink_path": str(state_root / "current"),
        "symlink_target": symlink_target,
        "config_dir": str(target_config_dir) if target_config_dir is not None else None,
        "restored_files": planned_relpaths,
        "config_restored": False,
        "committed": False,
    }
    if dry_run:
        return result

    restored_relpaths: list[str] = []
    if target_config_dir is not None and restore_payload:
        pre_backups: list[tuple[Path, bytes | None, int | None]] = []
        try:
            for rel, data in restore_payload:
                dst = target_config_dir / rel
                if dst.is_file() and not dst.is_symlink():
                    pre_backups.append(
                        (dst, dst.read_bytes(), stat.S_IMODE(dst.stat().st_mode))
                    )
                else:
                    pre_backups.append((dst, None, None))
                atomic_write_bytes(dst, data, mode=0o644)
                restored_relpaths.append(rel)
        except Exception:
            for dst, prev_bytes, prev_mode in reversed(pre_backups):
                if prev_bytes is not None:
                    with contextlib.suppress(OSError):
                        atomic_write_bytes(dst, prev_bytes, mode=prev_mode)
                elif dst.is_file():
                    with contextlib.suppress(OSError):
                        dst.unlink(missing_ok=True)
            raise

    atomic_symlink(state_root / "current", symlink_target)
    _invalidate_hooks_cache_safe(state_root)
    wal_entry = append_wal_entry(
        state_root / "wal.jsonl",
        tx_id=f"tx-rollback-{uuid.uuid4().hex[:10]}",
        action="ROLLBACK_GENERATION",
        target=state_root / "current",
        details={
            "previous_generation": current_id,
            "target_generation": target_info.generation_id,
            "merkle_root": target_info.merkle_root,
            "config_dir": str(target_config_dir) if target_config_dir is not None else None,
            "restored_files": restored_relpaths,
        },
    )
    result["restored_files"] = restored_relpaths
    result["config_restored"] = len(restored_relpaths) > 0
    result["committed"] = True
    result["wal_head_hash"] = wal_entry["entry_hash"]
    return result


def rollback_generation(
    state_dir: Path,
    *,
    target: str | None = None,
    config_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify target generation Merkle root, restore config files, and flip state_dir/current."""
    state_root = Path(state_dir)
    if dry_run:
        return _rollback_generation_impl(
            state_root,
            target=target,
            config_dir=config_dir,
            dry_run=True,
        )
    with transaction_lock(state_root):
        return _rollback_generation_impl(
            state_root,
            target=target,
            config_dir=config_dir,
            dry_run=False,
        )


def create_backup_snapshot(
    config_dir: Path,
    state_dir: Path,
    *,
    output_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Create a verifiable backup snapshot of config files and online SQLite databases."""
    cfg_root = Path(config_dir)
    st_root = Path(state_dir)
    stamp = utc_now_iso().replace(":", "").replace("-", "")
    backup_id = f"backup-{stamp}-{uuid.uuid4().hex[:6]}"
    backups_root = Path(output_dir) if output_dir is not None else (st_root / "backups")
    snapshot_dir = backups_root / backup_id

    config_files = (
        sorted(p for p in cfg_root.rglob("*") if p.is_file() and not p.is_symlink())
        if cfg_root.exists()
        else []
    )
    sqlite_files = (
        sorted(
            p
            for p in st_root.rglob("*")
            if p.is_file() and p.suffix in (".db", ".sqlite", ".sqlite3")
        )
        if st_root.exists()
        else []
    )

    summary: dict[str, Any] = {
        "operation": "backup",
        "backup_id": backup_id,
        "snapshot_dir": str(snapshot_dir),
        "dry_run": dry_run,
        "config_file_count": len(config_files),
        "sqlite_db_count": len(sqlite_files),
        "committed": False,
        "merkle_root": None,
    }
    if dry_run:
        return summary

    backups_root.mkdir(parents=True, exist_ok=True)
    os.chmod(backups_root, 0o700)
    snapshot_dir.mkdir(parents=True, exist_ok=False)
    os.chmod(snapshot_dir, 0o700)

    merkle_pairs: list[tuple[str, str]] = []
    manifest_files: list[dict[str, Any]] = []

    for src in config_files:
        rel = src.relative_to(cfg_root).as_posix()
        dst = snapshot_dir / "config" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        is_secret = rel.startswith("secrets/") or src.suffix == ".env"
        os.chmod(dst, 0o600 if is_secret else 0o644)
        digest, size = sha256_file(dst)
        merkle_pairs.append((f"config/{rel}", digest))
        manifest_files.append(
            {
                "relpath": f"config/{rel}",
                "sha256": digest,
                "size_bytes": size,
                "is_secret": is_secret,
            }
        )

    for db_path in sqlite_files:
        rel = db_path.relative_to(st_root).as_posix()
        dst = snapshot_dir / "sqlite" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        with (
            contextlib.closing(sqlite3.connect(str(db_path))) as src_conn,
            contextlib.closing(sqlite3.connect(str(dst))) as dst_conn,
        ):
            src_conn.backup(dst_conn)
        os.chmod(dst, 0o600)
        digest, size = sha256_file(dst)
        merkle_pairs.append((f"sqlite/{rel}", digest))
        manifest_files.append(
            {
                "relpath": f"sqlite/{rel}",
                "sha256": digest,
                "size_bytes": size,
                "is_secret": False,
            }
        )

    merkle_root = compute_merkle_root(merkle_pairs)
    manifest = {
        "schema_version": "1.0",
        "backup_id": backup_id,
        "created_at": utc_now_iso(),
        "merkle_root": merkle_root,
        "file_count": len(manifest_files),
        "files": manifest_files,
    }
    atomic_write_text(
        snapshot_dir / "manifest.json",
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        mode=0o600,
    )
    summary["committed"] = True
    summary["merkle_root"] = merkle_root
    return summary


def list_backups(state_dir: Path) -> list[dict[str, Any]]:
    """Return metadata for all backups stored under state_dir/backups."""
    backups_root = Path(state_dir) / "backups"
    if not backups_root.exists():
        return []
    entries: list[dict[str, Any]] = []
    for child in sorted(backups_root.iterdir()):
        if not child.is_dir():
            continue
        manifest_path = child / "manifest.json"
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                entries.append(
                    {
                        "backup_id": manifest.get("backup_id", child.name),
                        "created_at": manifest.get("created_at"),
                        "merkle_root": manifest.get("merkle_root"),
                        "file_count": manifest.get("file_count", 0),
                        "path": str(child),
                    }
                )
            except (OSError, json.JSONDecodeError):
                entries.append({"backup_id": child.name, "path": str(child), "corrupted": True})
    return entries


def _update_profile_section_toml(raw_toml: str, profile: str, mode: str) -> str:
    """Update active and mode keys inside [profile] while preserving surrounding TOML lines."""
    lines = raw_toml.splitlines()
    out: list[str] = []
    in_profile = False
    replaced_active = False
    replaced_mode = False

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_profile:
                if not replaced_active:
                    out.append(f'active = "{profile}"')
                    replaced_active = True
                if not replaced_mode:
                    out.append(f'mode = "{mode}"')
                    replaced_mode = True
            in_profile = stripped == "[profile]"
            out.append(line)
            continue
        if in_profile and _PROFILE_ACTIVE_RE.match(stripped):
            out.append(f'active = "{profile}"')
            replaced_active = True
            continue
        if in_profile and _PROFILE_MODE_RE.match(stripped):
            out.append(f'mode = "{mode}"')
            replaced_mode = True
            continue
        out.append(line)

    if in_profile:
        if not replaced_active:
            out.append(f'active = "{profile}"')
        if not replaced_mode:
            out.append(f'mode = "{mode}"')

    return "\n".join(out) + "\n"


def switch_profile(
    config_dir: Path,
    profile: str,
    *,
    state_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Atomically switch active profile while enforcing permanent zero-deletion on legacy_ai_path."""
    cfg_root = Path(config_dir)
    config_toml_path = cfg_root / "config.toml"
    if not config_toml_path.exists():
        raise FileNotFoundError(f"config.toml not found in {cfg_root}")

    raw_text = config_toml_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(raw_text)
    profile_cfg = parsed.get("profile", {})

    if profile_cfg.get("preserve_legacy_ai") is False:
        raise LegacyImmutabilityError(
            "Permanent legacy preservation guard violated: preserve_legacy_ai must remain true."
        )

    profile_file = cfg_root / "profiles" / f"{profile}.toml"
    if profile not in STANDARD_PROFILES and not profile_file.exists():
        raise ValueError(
            f"Unknown profile '{profile}'. Expected one of {STANDARD_PROFILES} "
            f"or an existing file at {profile_file}."
        )

    legacy_ai_str = profile_cfg.get("legacy_ai_path")
    legacy_guard_paths: list[Path] = []
    legacy_pre_count: int | None = None
    if isinstance(legacy_ai_str, str) and legacy_ai_str:
        legacy_path = Path(legacy_ai_str)
        legacy_guard_paths.append(legacy_path)
        if legacy_path.exists() and legacy_path.is_dir():
            legacy_pre_count = sum(1 for _ in legacy_path.iterdir())

    paths_cfg = parsed.get("paths", {})
    resolved_state_dir = (
        Path(state_dir)
        if state_dir is not None
        else Path(paths_cfg.get("state_dir", str(cfg_root.parent / "state")))
    )

    slug = "tqr"
    display_name = "TQR"
    identity_path = cfg_root / "identity.toml"
    if identity_path.exists():
        ident = tomllib.loads(identity_path.read_text(encoding="utf-8")).get("framework", {})
        slug = str(ident.get("slug", slug))
        display_name = str(ident.get("display_name", display_name))

    previous_profile = str(profile_cfg.get("active", "default"))
    new_mode = "legacy-ai" if profile == "legacy-ai" else "modular"
    updated_toml = _update_profile_section_toml(raw_text, profile, new_mode)

    # Validate updated TOML parses cleanly and preserves legacy guard invariants.
    reparsed = tomllib.loads(updated_toml)
    if reparsed.get("profile", {}).get("preserve_legacy_ai") is not True:
        raise LegacyImmutabilityError("Refusing profile switch that clears preserve_legacy_ai.")

    plan = ExecutionPlan(
        operation="switch-profile",
        slug=slug,
        display_name=display_name,
        config_dir=cfg_root,
        state_dir=resolved_state_dir,
        metadata={"previous_profile": previous_profile, "target_profile": profile},
    )
    plan.add(
        PlanAction(
            kind="write_file",
            target=config_toml_path,
            content=updated_toml,
            mode=0o644,
            description=f"Switch active profile from '{previous_profile}' to '{profile}'",
        )
    )

    engine = TransactionEngine(
        state_dir=resolved_state_dir,
        config_dir=cfg_root,
        slug=slug,
        display_name=display_name,
        legacy_guard_paths=legacy_guard_paths,
    )
    tx_result = engine.execute(plan, dry_run=dry_run, create_generation=True)
    if not dry_run and not tx_result.committed:
        raise RuntimeError(f"Profile switch failed and rolled back: {tx_result.error}")
    if not dry_run:
        _invalidate_hooks_cache_safe(resolved_state_dir)

    if not dry_run and legacy_guard_paths and legacy_pre_count is not None:
        legacy_post_count = sum(1 for _ in legacy_guard_paths[0].iterdir())
        if legacy_post_count < legacy_pre_count:
            raise LegacyImmutabilityError("Post-switch check detected legacy directory mutation.")

    return {
        "operation": "switch-profile",
        "dry_run": dry_run,
        "previous_profile": previous_profile,
        "active_profile": profile,
        "mode": new_mode,
        "preserve_legacy_ai": True,
        "legacy_ai_path": legacy_ai_str,
        "committed": tx_result.committed,
        "generation": tx_result.generation,
        "merkle_root": tx_result.merkle_root,
        "preview": tx_result.preview,
    }
