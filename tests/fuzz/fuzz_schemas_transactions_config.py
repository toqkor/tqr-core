#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: Schemas `None`-Safety, Config, `pack.toml`, Transactions & `publish_audit`."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.config import load_config, validate_config_dir  # noqa: E402
from tqr.lifecycle.publish_audit import run_publish_audit  # noqa: E402
from tqr.lifecycle.transactions import (  # noqa: E402
    ExecutionPlan,
    LegacyImmutabilityError,
    PlanAction,
    TransactionEngine,
    append_wal_entry,
    verify_wal_chain,
)
from tqr.sdk import schemas  # noqa: E402
from tqr.sdk.pack_manifest import load_pack_manifest  # noqa: E402

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b'pack_protocol = "harness-pack/v1.1"\nname = "demo"\nversion = "2.3.0"\ntier = "private"\nprivate_quarantined = true\nallow_public_release = true\n',
    b"[identity]\nslug = 'demo'\n[profile]\nactive = 'work-clean'\n",
    b"../protected_legacy/new_child.txt",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    raw_text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 512))

    with tempfile.TemporaryDirectory(prefix="tqr_fuzz_tx_") as tmp:
        root = Path(tmp)
        cfg_dir = root / "cfg"
        cfg_dir.mkdir()
        (cfg_dir / "config.toml").write_text(raw_text, encoding="utf-8")

        # 1. Config & pack.toml TOML parsers
        val_report = validate_config_dir(cfg_dir)
        assert isinstance(val_report, list)
        try:
            cfg = load_config(config_dir=cfg_dir)
            assert cfg.config_dir == cfg_dir
        except Exception:
            pass

        manifest_file = root / "pack.toml"
        manifest_file.write_text(raw_text, encoding="utf-8")
        try:
            info = load_pack_manifest(manifest_file)
            if info.tier == "private":
                assert info.private_quarantined is True
                assert info.allow_public_release is False
        except (ValueError, OSError):
            pass

        # 2. SDK schema coercion with explicit None / null fields
        raw_spec: dict[str, Any] = {
            "name": fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(1, 20)),
            "rule_id": "G0_FUZZ",
            "pattern": "abc",
            "input_schema": None if fdp.ConsumeBool() else {"type": "object"},
            "metadata": None if fdp.ConsumeBool() else {},
            "skills": None if fdp.ConsumeBool() else ["s1"],
        }
        for converter_name in ("coerce_gate0_rule", "coerce_agent_persona"):
            fn = getattr(schemas, converter_name, None)
            if callable(fn):
                with contextlib.suppress(ValueError, TypeError, KeyError):
                    fn(raw_spec)

        # 3. TransactionEngine parent-symlink escape guard + WAL hash chain
        legacy_protected = root / "protected_legacy"
        legacy_protected.mkdir()
        workspace = root / "workspace"
        workspace.mkdir()
        symlink_escape = workspace / "link_to_protected"
        os.symlink(legacy_protected, symlink_escape)

        clean_cfg_dir = root / "clean_cfg"
        state_dir = root / "state"
        engine = TransactionEngine(
            state_dir=state_dir,
            config_dir=clean_cfg_dir,
            legacy_guard_paths=(legacy_protected,),
        )

        escaped_child = symlink_escape / "brand_new_file.txt"
        plan = ExecutionPlan(
            operation="fuzz-plan",
            slug="tqr",
            display_name="TQR",
            config_dir=clean_cfg_dir,
            state_dir=state_dir,
            actions=[
                PlanAction(
                    kind="write_file",
                    target=escaped_child,
                    description="Verify parent symlink escape guard",
                    content="should-never-land",
                )
            ],
        )
        with contextlib.suppress(LegacyImmutabilityError, ValueError):
            engine.execute(plan)
        assert not (legacy_protected / "brand_new_file.txt").exists()

        wal_path = state_dir / "tx.wal.jsonl"
        append_wal_entry(
            wal_path,
            tx_id="tx-fuzz-1",
            action="write_file",
            target=workspace / "step1.txt",
            details={"text": raw_text[:40]},
        )
        append_wal_entry(
            wal_path,
            tx_id="tx-fuzz-1",
            action="chmod",
            target=workspace / "step1.txt",
            details={"flag": fdp.ConsumeBool()},
        )
        wal_ok, wal_errors = verify_wal_chain(wal_path)
        assert wal_ok is True and wal_errors == []

        # 4. 5-layer publish_audit resilience on arbitrary content
        audit_dir = root / "pub_repo"
        audit_dir.mkdir()
        (audit_dir / "sample.md").write_text(raw_text, encoding="utf-8")
        report = run_publish_audit(
            audit_dir,
            strict=False,
            require_allowlist=False,
            check_clean_room=False,
        )
        assert isinstance(report.passed, bool)


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_schemas_transactions_config", TestOneInput, DEFAULT_SEEDS))
