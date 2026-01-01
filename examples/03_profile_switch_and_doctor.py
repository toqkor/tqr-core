"""Example 03: Transactional install, profile switching, doctor checks, and atomic rollback.

Demonstrates a complete isolated lifecycle inside a temporary directory with zero host writes:
- Preserving a sentinel legacy workspace (`<tmp>/.ai/sentinel.txt`) permanently
- Committing an isolated installation (`gen-0001`) with `run_installer()`
- Running `tqr doctor --json` and Draft 2020-12 `validate_config_dir()`
- Switching profiles (`default -> minimal -> legacy-ai -> default`)
- Verifying hash-chained `wal.jsonl`, binary SHA-256 Merkle manifests, and atomic rollback
"""

from __future__ import annotations

import io
import json
import tempfile
from pathlib import Path

from tqr.cli.main import main as cli_main
from tqr.config import load_config, validate_config_dir
from tqr.installer.wizard import run_installer
from tqr.lifecycle.generations import (
    get_current_generation,
    list_generations,
    rollback_generation,
    switch_profile,
    verify_generation_merkle,
)
from tqr.lifecycle.transactions import verify_wal_chain


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tqr_ex03_") as tmp:
        fake_home = Path(tmp)

        # Create a sentinel legacy workspace to prove permanent non-destruction.
        legacy_dir = fake_home / ".ai"
        legacy_dir.mkdir(parents=True)
        sentinel = legacy_dir / "sentinel.txt"
        sentinel_payload = "legacy-workspace-must-never-change\n"
        sentinel.write_text(sentinel_payload, encoding="utf-8")

        # 1. Commit an isolated Flat-XDG installation inside fake_home.
        install_out: list[str] = []
        rc = run_installer(
            [
                "--non-interactive",
                "--preset",
                "recommended",
                "--no-modify-path",
                "--yes",
                "--json",
            ],
            output_fn=install_out.append,
            home_override=fake_home,
        )
        assert rc == 0, f"Install failed with exit {rc}"
        install_data = json.loads("\n".join(install_out))
        assert install_data["ok"] is True
        assert install_data["result"]["generation"] == "gen-0001"

        config_dir = fake_home / ".config" / "tqr"
        state_dir = fake_home / ".local" / "state" / "tqr"

        # 2. Validate Flat-XDG configuration schema and run `tqr doctor --json`.
        schema_errors = validate_config_dir(config_dir)
        assert schema_errors == [], f"Unexpected schema errors: {schema_errors}"

        doctor_buf = io.StringIO()
        cfg = load_config(config_dir=config_dir)
        doc_rc = cli_main(["doctor", "--json"], stdout=doctor_buf, config=cfg)
        assert doc_rc == 0
        doctor_report = json.loads(doctor_buf.getvalue())
        assert doctor_report["ok"] is True

        # 3. Switch profiles across minimal -> legacy-ai -> default atomically.
        for target_profile in ("minimal", "legacy-ai", "default"):
            res = switch_profile(
                config_dir,
                target_profile,
                state_dir=state_dir,
                dry_run=False,
            )
            assert res["committed"] is True
            assert res["active_profile"] == target_profile
            assert res["preserve_legacy_ai"] is True

        # Confirm the sentinel legacy file remained completely untouched.
        assert sentinel.read_text(encoding="utf-8") == sentinel_payload

        # 4. Verify all committed generations, Merkle roots, and the hash-chained WAL.
        gens = list_generations(state_dir)
        assert len(gens) == 4  # gen-0001 (install) + 3 profile switches
        for gen in gens:
            merkle_ok, _detail = verify_generation_merkle(gen.path)
            assert merkle_ok is True, f"Merkle check failed for {gen.generation_id}"

        # 5. Preview and execute atomic rollback to gen-0001.
        rb_preview = rollback_generation(state_dir, target="gen-0001", dry_run=True)
        assert rb_preview["committed"] is False
        assert rb_preview["target_generation"] == "gen-0001"

        rb_live = rollback_generation(state_dir, target="gen-0001", dry_run=False)
        assert rb_live["committed"] is True
        assert get_current_generation(state_dir) == "gen-0001"

        wal_ok, wal_errors = verify_wal_chain(state_dir / "wal.jsonl")
        assert wal_ok is True and wal_errors == []

        print(
            f"[OK] doctor=PASS | generations={len(gens)} | "
            f"rolled_back_to={get_current_generation(state_dir)} | "
            f"wal_chain=VALID | legacy_sentinel=INTACT"
        )


if __name__ == "__main__":
    main()
