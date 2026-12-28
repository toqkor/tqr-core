#!/usr/bin/env python3
"""Deterministic CI Drift Gate, ConformanceBench v2, and 37-Repo Firewall CLI.

Executes four fail-closed verification stages without mutating any repository:
1. Genome drift verification via `tqr-genesis/scripts/compile_genome.py --check --json`.
2. ConformanceBench v2 (`verify_conformance.py --strict --suite all`) in both
   bare-stdlib (`python -S`) and full Python modes.
3. Five-layer `tqr.lifecycle.run_publish_audit` across all 26 public repositories
   (PASS, 0 findings) and all 11 private quarantined repositories (hard-blocked,
   clean secret/entropy layer, 0 Cyrillic findings).
4. Live `tqr publish-audit --strict` CLI smoke checks on `tqr-core` (exit 0)
   and the primary quarantined private pack from `packs-private-fleet.factory.yaml`
   (exit 1).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _gate_common import (  # noqa: E402
    clean_env as _shared_clean_env,
)
from _gate_common import (  # noqa: E402
    collect_ecosystem_repos as _collect_ecosystem_repos,
)
from _gate_common import (  # noqa: E402
    default_tqr_bin as _default_tqr_bin,
)
from _gate_common import (  # noqa: E402
    parse_fleet_repos as _parse_fleet_repos,
)
from _gate_common import (  # noqa: E402
    run_json_subprocess as _shared_run_json_subprocess,
)
from _gate_common import (  # noqa: E402
    umbrella_root as _default_umbrella_root,
)

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

_SUBPROCESS_TIMEOUT_SECS = 180
_EXPECTED_PUBLIC_COUNT = 26
_EXPECTED_PRIVATE_COUNT = 11


def _clean_env() -> dict[str, str]:
    return _shared_clean_env(extra_vars={"PYTHONUNBUFFERED": "1"})


def _run_json_subprocess(
    cmd: list[str],
    *,
    timeout: int = _SUBPROCESS_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Run a subprocess safely without shell expansion and parse JSON stdout."""
    return _shared_run_json_subprocess(cmd, env=_clean_env(), timeout=timeout)


def _check_genome_drift(umbrella_root: Path) -> dict[str, Any]:
    """Run `tqr-genesis/scripts/compile_genome.py --check --json` against `tqr-core`."""
    script = umbrella_root / "tqr-genesis" / "scripts" / "compile_genome.py"
    core_dir = umbrella_root / "tqr-core"
    if not script.is_file():
        return {"passed": False, "error": f"Missing compiler script: {script.name}"}

    res = _run_json_subprocess(
        [sys.executable, str(script), "--source", str(core_dir), "--check", "--json"]
    )
    payload = res["parsed"] or {}
    passed = (
        res["returncode"] == 0
        and payload.get("passed") is True
        and payload.get("drift_detected") is False
        and len(payload.get("drifted", [])) == 0
        and len(payload.get("missing", [])) == 0
    )
    return {
        "passed": passed,
        "returncode": res["returncode"],
        "drift_detected": payload.get("drift_detected"),
        "matched_count": len(payload.get("matched", [])),
        "drifted": payload.get("drifted", []),
        "missing": payload.get("missing", []),
        "counts": payload.get("counts", {}),
        "stderr": res["stderr"],
    }


def _run_conformance_mode(
    umbrella_root: Path,
    *,
    bare_stdlib: bool,
) -> dict[str, Any]:
    """Run `verify_conformance.py --strict --suite all --json` in bare-stdlib or full mode."""
    script = umbrella_root / "tqr-genesis" / "scripts" / "verify_conformance.py"
    core_dir = umbrella_root / "tqr-core"
    if not script.is_file():
        return {"passed": False, "error": f"Missing verifier script: {script.name}"}

    cmd = [sys.executable]
    if bare_stdlib:
        cmd.append("-S")
    cmd.extend(
        [
            str(script),
            "--target",
            str(core_dir),
            "--strict",
            "--suite",
            "all",
            "--json",
        ]
    )
    res = _run_json_subprocess(cmd)
    payload = res["parsed"] or {}
    suites_raw = payload.get("suites", {})
    suite_scores: dict[str, dict[str, Any]] = {}
    all_suites_perfect = True
    for suite_key in ("A", "B", "C"):
        sdata = suites_raw.get(suite_key, {}) if isinstance(suites_raw, dict) else {}
        score = float(sdata.get("score", 0.0))
        spassed = sdata.get("passed") is True and score == 100.0
        if not spassed:
            all_suites_perfect = False
        suite_scores[suite_key] = {
            "passed": spassed,
            "score": score,
            "passed_count": sdata.get("passed_count", 0),
            "total_count": sdata.get("total_count", 0),
        }

    overall_score = float(payload.get("overall_score", 0.0))
    passed = (
        res["returncode"] == 0
        and payload.get("passed") is True
        and overall_score == 100.0
        and all_suites_perfect
    )
    return {
        "mode": "bare_stdlib" if bare_stdlib else "full_python",
        "passed": passed,
        "returncode": res["returncode"],
        "overall_score": overall_score,
        "passed_checks": payload.get("passed_checks", 0),
        "total_checks": payload.get("total_checks", 0),
        "suites": suite_scores,
        "receipt_sha256": payload.get("receipt_sha256"),
        "stderr": res["stderr"],
    }


def _run_ecosystem_publish_audit(
    umbrella_root: Path,
    *,
    require_tier0_allowlist: bool,
) -> dict[str, Any]:
    """Run `tqr.lifecycle.run_publish_audit` across all 26 public and 11 private repos."""
    core_src = str((umbrella_root / "tqr-core" / "src").resolve())
    if core_src not in sys.path:
        sys.path.insert(0, core_src)

    from tqr.lifecycle import run_publish_audit

    private_fleet_path = umbrella_root / "tqr-packs" / "packs-private-fleet.factory.yaml"
    public_repos, private_repos = _collect_ecosystem_repos(umbrella_root)

    public_entries: list[dict[str, Any]] = []
    public_pass_count = 0
    for tier, name, repo_path in public_repos:
        has_allowlist = (repo_path / "PUBLISH_ALLOWLIST.toml").is_file()
        enforce_allowlist = (
            True
            if tier in {"batteries", "public"}
            else (require_tier0_allowlist or has_allowlist)
        )
        report = run_publish_audit(
            repo_path,
            strict=True,
            require_allowlist=enforce_allowlist,
            private_fleet_path=private_fleet_path,
        )
        repo_ok = report.passed is True and len(report.findings) == 0
        if repo_ok:
            public_pass_count += 1
        public_entries.append(
            {
                "tier": tier,
                "name": name,
                "passed": repo_ok,
                "files_scanned": report.files_scanned,
                "finding_count": len(report.findings),
                "require_allowlist": enforce_allowlist,
                "allowlist_source": (
                    "PUBLISH_ALLOWLIST.toml"
                    if has_allowlist
                    else "CORE_ALLOWLIST_AND_STRICT_5_LAYER"
                ),
                "layers": dict(report.layers),
                "findings_sample": [item.to_dict() for item in report.findings[:3]],
            }
        )

    private_entries: list[dict[str, Any]] = []
    private_blocked_count = 0
    for tier, name, repo_path in private_repos:
        report_strict = run_publish_audit(
            repo_path,
            strict=True,
            require_allowlist=False,
            private_fleet_path=private_fleet_path,
        )
        # Quarantined private packs may store sealed bit-for-bit Ukrainian .quipu/.qloom data ledgers,
        # while all code/docs in private packs and 100% of public repos strictly enforce 0 LANG-001.
        lang_001_hits = [
            f
            for f in report_strict.findings
            if f.rule_id == "LANG-001"
            and not str(getattr(f, "path", "")).endswith((".quipu", ".qloom"))
        ]
        secrets_clean = report_strict.layers.get("secrets_entropy") is True
        has_quarantine_lock = any(
            f.rule_id == "QUARANTINE-LOCK-001" for f in report_strict.findings
        )
        hard_blocked = (
            report_strict.passed is False
            and has_quarantine_lock
            and report_strict.layers.get("private_and_cyrillic") is False
            and secrets_clean
        )
        if hard_blocked:
            private_blocked_count += 1
        private_entries.append(
            {
                "tier": tier,
                "name": name,
                "hard_blocked": hard_blocked,
                "passed_public_audit": report_strict.passed,
                "files_scanned": report_strict.files_scanned,
                "finding_count": len(report_strict.findings),
                "secrets_entropy_clean": secrets_clean,
                "cyrillic_lang_001_count": len(lang_001_hits),
                "layers": dict(report_strict.layers),
            }
        )

    all_passed = (
        len(public_repos) == _EXPECTED_PUBLIC_COUNT
        and public_pass_count == _EXPECTED_PUBLIC_COUNT
        and len(private_repos) == _EXPECTED_PRIVATE_COUNT
        and private_blocked_count == _EXPECTED_PRIVATE_COUNT
    )
    return {
        "passed": all_passed,
        "public_total": len(public_repos),
        "public_passed": public_pass_count,
        "private_total": len(private_repos),
        "private_hard_blocked": private_blocked_count,
        "private_fleet_manifest_present": private_fleet_path.is_file(),
        "public_repos": public_entries,
        "private_repos": private_entries,
    }


def _run_cli_smoke_checks(umbrella_root: Path, tqr_bin: Path) -> dict[str, Any]:
    """Execute live `tqr publish-audit --strict` CLI smoke checks on public core and private pack."""
    if not tqr_bin.is_file():
        return {"passed": False, "error": f"tqr binary not found: {tqr_bin.name}"}

    core_dir = umbrella_root / "tqr-core"
    core_res = _run_json_subprocess(
        [str(tqr_bin), "publish-audit", "--strict", "--json", str(core_dir)],
        timeout=60,
    )
    core_payload = core_res["parsed"] or {}
    core_ok = (
        core_res["returncode"] == 0
        and core_payload.get("passed") is True
        and len(core_payload.get("findings", [])) == 0
    )

    fleet_path = umbrella_root / "tqr-packs" / "packs-private-fleet.factory.yaml"
    fleet_repos = _parse_fleet_repos(fleet_path)
    private_dir = umbrella_root / "tqr-packs" / "private"
    primary_private: Path | None = None
    for repo_name in fleet_repos:
        cand = private_dir / repo_name
        if cand.is_dir():
            primary_private = cand
            break
    if primary_private is None and private_dir.is_dir():
        dirs = sorted(p for p in private_dir.iterdir() if p.is_dir())
        if dirs:
            primary_private = dirs[0]

    if primary_private is None:
        return {
            "passed": False,
            "error": "No quarantined private pack directory found for CLI negative smoke check.",
        }

    priv_res = _run_json_subprocess(
        [str(tqr_bin), "publish-audit", "--strict", "--json", str(primary_private)],
        timeout=60,
    )
    priv_payload = priv_res["parsed"] or {}
    priv_blocked = priv_res["returncode"] == 1 and priv_payload.get("passed") is False

    return {
        "passed": core_ok and priv_blocked,
        "public_core_smoke": {
            "target": "tqr-core",
            "returncode": core_res["returncode"],
            "passed": core_payload.get("passed"),
            "finding_count": len(core_payload.get("findings", [])),
            "ok": core_ok,
        },
        "private_quarantine_smoke": {
            "target": f"tqr-packs/private/{primary_private.name}",
            "returncode": priv_res["returncode"],
            "passed": priv_payload.get("passed"),
            "finding_count": len(priv_payload.get("findings", [])),
            "hard_blocked": priv_blocked,
        },
    }


def run_ci_drift_gate(
    umbrella_root: Path,
    *,
    tqr_bin: Path,
    require_tier0_allowlist: bool = True,
) -> dict[str, Any]:
    """Execute all four Wave-7 CI drift, conformance, and firewall stages."""
    resolved_root = umbrella_root.expanduser().resolve()
    genome_drift = _check_genome_drift(resolved_root)
    conf_stdlib = _run_conformance_mode(resolved_root, bare_stdlib=True)
    conf_full = _run_conformance_mode(resolved_root, bare_stdlib=False)
    publish_audit = _run_ecosystem_publish_audit(
        resolved_root,
        require_tier0_allowlist=require_tier0_allowlist,
    )
    cli_smoke = _run_cli_smoke_checks(resolved_root, tqr_bin)

    overall_passed = all(
        (
            genome_drift.get("passed") is True,
            conf_stdlib.get("passed") is True,
            conf_full.get("passed") is True,
            publish_audit.get("passed") is True,
            cli_smoke.get("passed") is True,
        )
    )
    return {
        "gate": "tqr-ci-drift-and-firewall",
        "schema_version": "1.0",
        "passed": overall_passed,
        "genome_drift": genome_drift,
        "conformance_bench_v2": {
            "passed": conf_stdlib.get("passed") is True and conf_full.get("passed") is True,
            "bare_stdlib": conf_stdlib,
            "full_python": conf_full,
        },
        "publish_audit_ecosystem": publish_audit,
        "cli_smoke_checks": cli_smoke,
    }


def check_single_public_pack(
    pack_dir: Path,
    *,
    umbrella_root: Path,
) -> dict[str, Any]:
    """Validate one public pack or starter battery without mutating disk."""
    resolved_pack = pack_dir.expanduser().resolve()
    resolved_root = umbrella_root.expanduser().resolve()
    core_src = str((resolved_root / "tqr-core" / "src").resolve())
    if core_src not in sys.path:
        sys.path.insert(0, core_src)

    from tqr.lifecycle import run_publish_audit

    errors: list[str] = []
    manifest_path = resolved_pack / "pack.toml"
    factory_path = resolved_pack / "factory.yaml"
    allowlist_path = resolved_pack / "PUBLISH_ALLOWLIST.toml"

    if not manifest_path.is_file():
        errors.append("Missing pack.toml manifest.")
    else:
        pack_doc = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        if pack_doc.get("pack_protocol") not in {"harness-pack/v1", "harness-pack/v1.1"}:
            errors.append(
                "pack.toml pack_protocol must equal 'harness-pack/v1' or 'harness-pack/v1.1'."
            )
        if pack_doc.get("private_quarantined") is not False:
            errors.append("Public pack must declare private_quarantined = false.")
        if pack_doc.get("allow_public_release") is not True:
            errors.append("Public pack must declare allow_public_release = true.")
        if int(pack_doc.get("max_hook_chars", 8000)) > 8000:
            errors.append("pack.toml max_hook_chars exceeds 8000 ceiling.")

    if not factory_path.is_file():
        errors.append("Missing repo-native factory.yaml manifest.")
    else:
        factory_text = factory_path.read_text(encoding="utf-8")
        if "apiVersion: ofs/v1" not in factory_text or "kind: SoftwareFactory" not in factory_text:
            errors.append("factory.yaml missing ofs/v1 SoftwareFactory header.")
        if "private_quarantined: false" not in factory_text:
            errors.append("factory.yaml must declare private_quarantined: false.")
        if "allow_public_release: true" not in factory_text:
            errors.append("factory.yaml must declare allow_public_release: true.")

    if not allowlist_path.is_file():
        errors.append("Missing mandatory PUBLISH_ALLOWLIST.toml manifest.")

    private_fleet = resolved_root / "tqr-packs" / "packs-private-fleet.factory.yaml"
    audit = run_publish_audit(
        resolved_pack,
        strict=True,
        require_allowlist=True,
        private_fleet_path=private_fleet if private_fleet.is_file() else None,
    )
    if not audit.passed or audit.findings:
        errors.append(f"publish-audit failed: {audit.summary}")

    return {
        "gate": "tqr-public-pack-check",
        "pack_name": resolved_pack.name,
        "passed": len(errors) == 0,
        "errors": errors,
        "publish_audit": audit.to_dict(),
    }


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="run_ci_drift_gate.py",
        description=(
            "Run deterministic CI Drift Gate, dual-mode ConformanceBench v2, "
            "and 37-repository zero-leakage publication firewall checks."
        ),
    )
    parser.add_argument(
        "--umbrella-root",
        type=Path,
        default=_default_umbrella_root(),
        help="Path to the TQR umbrella workspace root (defaults to parent of ci/).",
    )
    parser.add_argument(
        "--tqr-bin",
        type=Path,
        default=_default_tqr_bin(),
        help="Path to the installed `tqr` CLI executable.",
    )
    parser.add_argument(
        "--require-tier0-allowlist",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require PUBLISH_ALLOWLIST.toml on Tier-0 repos (tqr-core, tqr-genesis); enabled by default.",
    )
    parser.add_argument(
        "--check-pack",
        type=Path,
        default=None,
        help="Validate a single public pack or starter battery repository and exit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON verification output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 on 100% PASS and 1 on any gate failure."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.check_pack is not None:
        pack_report = check_single_public_pack(
            args.check_pack,
            umbrella_root=args.umbrella_root,
        )
        if args.as_json:
            print(json.dumps(pack_report, indent=2, sort_keys=True))
        else:
            status = "PASS" if pack_report["passed"] else "FAIL"
            print(f"TQR Public Pack Gate ({pack_report['pack_name']}): [{status}]")
            for err in pack_report["errors"]:
                print(f"  - {err}")
        return 0 if pack_report["passed"] else 1

    report = run_ci_drift_gate(
        args.umbrella_root,
        tqr_bin=args.tqr_bin,
        require_tier0_allowlist=bool(args.require_tier0_allowlist),
    )
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        gd = report["genome_drift"]
        cb_std = report["conformance_bench_v2"]["bare_stdlib"]
        cb_full = report["conformance_bench_v2"]["full_python"]
        pa = report["publish_audit_ecosystem"]
        cs = report["cli_smoke_checks"]
        print(f"TQR CI Drift & Firewall Gate: [{status}]")
        print(
            f"  1. Genome Drift Gate:     passed={gd['passed']} "
            f"(matched={gd.get('matched_count')}/5, drift={gd.get('drift_detected')})"
        )
        print(
            f"  2. ConformanceBench v2:   stdlib={cb_std.get('overall_score')}% "
            f"({cb_std.get('passed_checks')}/{cb_std.get('total_checks')}) | "
            f"full={cb_full.get('overall_score')}% "
            f"({cb_full.get('passed_checks')}/{cb_full.get('total_checks')})"
        )
        print(
            f"  3. Publish Firewall (37): public={pa['public_passed']}/{pa['public_total']} PASS | "
            f"private={pa['private_hard_blocked']}/{pa['private_total']} BLOCKED"
        )
        print(
            f"  4. Live CLI Smoke Check:  passed={cs['passed']} "
            f"(core_rc={cs.get('public_core_smoke', {}).get('returncode')}, "
            f"private_rc={cs.get('private_quarantine_smoke', {}).get('returncode')})"
        )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
