#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: Vaults RO SQLite/FTS5, Bounded ZIP/Text Search, Palace & Compute Router."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import zipfile
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.bridges.compute import (  # noqa: E402
    DriveDowngradeGuard,
    QuotaGovernor,
    load_container_profiles,
    route_compute,
)
from tqr.config import load_config  # noqa: E402
from tqr.kernel.fast_search import bounded_fast_search, bounded_rga_search  # noqa: E402
from tqr.palace.graph import PalaceGraph  # noqa: E402
from tqr.sdk.registry import PackRegistry, create_plugin_manager  # noqa: E402
from tqr.vaults.service import VaultMountService  # noqa: E402

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b'NEAR("alpha" * OR NOT) ^ : (unbalanced',
    b"train|private|4.0|0.0",
    b"embed_small|public|1.2|25.0",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    query = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 96))

    # 1. SQLite FTS5 + paths with URI special chars + bounded ZIP search
    with tempfile.TemporaryDirectory(prefix="tqr_fuzz_vault_") as tmp:
        root = Path(tmp)
        data_with_spaces = root / "dir with spaces"
        tricky_dir = data_with_spaces / "indexes"
        tricky_dir.mkdir(parents=True)
        db_path = tricky_dir / "index_v1.sqlite"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(title, body)")
            conn.execute("INSERT INTO docs_fts(title, body) VALUES (?, ?)", ("Alpha", " deterministic kernel harness "))
            conn.execute("INSERT INTO docs_fts(title, body) VALUES (?, ?)", ("FuzzDoc", query))
            conn.commit()
        finally:
            conn.close()

        zip_path = tricky_dir / "bundle.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("notes.txt", "alpha beta harness token\n" + query)

        eff_q = query or "alpha"
        try:
            s_res = bounded_fast_search(
                eff_q,
                tricky_dir,
                max_hits=5,
                use_rg=(fdp.ConsumeIntInRange(0, 15) == 0),
            )
            assert isinstance(s_res, dict)
        except ValueError:
            # Known BUG-5A-01 (fast_search.py:137): subprocess.run(rg) raises ValueError on embedded NUL byte
            assert "\x00" in eff_q
        try:
            rga_res = bounded_rga_search(
                eff_q,
                tricky_dir,
                max_hits=5,
                use_rga=(fdp.ConsumeIntInRange(0, 15) == 0),
            )
            assert isinstance(rga_res, dict)
        except ValueError:
            assert "\x00" in eff_q

        # Ensure zero -wal or -shm sidecar files were created by RO searchers
        assert not (tricky_dir / "index_v1.sqlite-wal").exists()
        assert not (tricky_dir / "index_v1.sqlite-shm").exists()

        cfg = load_config(config_dir=root / "cfg")
        cfg.data_dir = data_with_spaces
        cfg.state_dir = root / "state"
        cfg.umbrella_src_dir = root / "umbrella"
        cfg.packs_search_paths = []
        cfg.legacy_ai_path = root / "no_legacy_ai"
        cfg.active_profile = fdp.PickValueInList(("default", "minimal", "work-clean"))
        reg = PackRegistry(config=cfg, pm=create_plugin_manager(), verify_lock=False)
        svc = VaultMountService(cfg, registry=reg)
        v_hits = svc.search_all(query or "alpha", limit=5)
        assert isinstance(v_hits, dict)

        # 2. PalaceGraph ranking & cross-wing lending resilience
        palace = PalaceGraph.from_wings(
            [
                {
                    "id": "core_wing",
                    "name": "Core Wing",
                    "tunnels": [
                        {
                            "id": "t_core_aux",
                            "to": "aux_wing",
                            "corpus_lending": ["index_v1"],
                            "description": "deterministic kernel harness bridge",
                        }
                    ],
                }
            ],
            vault_service=svc,
        )
        p_res = palace.search(query or "harness", limit=4)
        assert isinstance(p_res, dict)
        ppr_res = palace.ppr_traverse("core_wing", top_k=4)
        assert isinstance(ppr_res, dict)

        # 3. Compute router sovereignty & VRAM / CU guards
        workload = fdp.PickValueInList(("general", "train", "llm_large", "embed_small", query[:16]))
        privacy = fdp.PickValueInList(("public", "private", "secret", "restricted"))
        vram_req = fdp.ConsumeFloatInRange(0.0, 40.0)
        cu_rem: float | None = None if fdp.ConsumeBool() else fdp.ConsumeFloatInRange(-5.0, 100.0)
        mock_status = {
            "gpu": {
                "available": fdp.ConsumeBool(),
                "vram_total_gb": fdp.ConsumeFloatInRange(0.0, 24.0),
                "ollama_sidecar": {"reachable": fdp.ConsumeBool()},
            },
            "colab": {"ready": fdp.ConsumeBool(), "cu_remaining": cu_rem},
        }
        routed = route_compute(
            workload,
            estimated_vram_gb=vram_req,
            cu_remaining=cu_rem,
            prefer_local=fdp.ConsumeBool(),
            privacy_level=privacy,
            status=mock_status,
            skip_network=True,
        )
        if privacy in {"private", "secret", "restricted"}:
            assert routed["selected_target"] != "colab-gpu"

        q_eval = QuotaGovernor().evaluate_quota_governor(
            cu_rem, fdp.ConsumeFloatInRange(0.0, 50.0)
        )
        assert isinstance(q_eval["allowed"], bool)
        d_eval = DriveDowngradeGuard().check_drive_downgrade_guard(
            fdp.ConsumeFloatInRange(0.0, 20.0),
            fdp.ConsumeFloatInRange(-1.0, 20.0),
            planned_artifact_gb=fdp.ConsumeFloatInRange(0.0, 5.0),
        )
        assert isinstance(d_eval["allowed"], bool)

        toml_dir = root / "core_sim"
        (toml_dir / "infrastructure").mkdir(parents=True)
        (toml_dir / "infrastructure" / "wsl_containers.toml").write_text(query, encoding="utf-8")
        cp = load_container_profiles(core_dir=toml_dir)
        assert cp["total"] >= 0


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_vaults_sqlite_search", TestOneInput, DEFAULT_SEEDS))
