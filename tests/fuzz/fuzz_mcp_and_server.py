#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: MCP JSON-RPC 2.0 Envelopes, `verify_skills_lock` & Workbench URL Sanitizer."""

from __future__ import annotations

import asyncio
import json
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

from tqr.config import load_config  # noqa: E402
from tqr.mcp.server import VALID_MCP_PROFILES, create_mcp_server, verify_skills_lock  # noqa: E402
from tqr.sdk.registry import PackRegistry, create_plugin_manager  # noqa: E402
from tqr.server.workbench_ui import sanitize_url  # noqa: E402

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
    b'{"jsonrpc":"2.0","method":"unknown/notify","params":[]}',
    b'[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"ping"}]',
    b"//evil.example.org/payload",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    raw_text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 512))

    # 1. URL sanitizer protocol-relative & javascript: rejection
    clean_u = sanitize_url(raw_text)
    assert not clean_u.lower().startswith(("javascript:", "vbscript:", "data:"))
    assert not clean_u.startswith("//")

    with tempfile.TemporaryDirectory(prefix="tqr_fuzz_mcp_") as tmp:
        tmp_root = Path(tmp)
        cfg = load_config(config_dir=tmp_root / "cfg")
        cfg.state_dir = tmp_root / "state"
        cfg.data_dir = tmp_root / "data"
        cfg.packs_search_paths = []
        reg = PackRegistry(config=cfg, pm=create_plugin_manager(), verify_lock=False)

        profile = fdp.PickValueInList(VALID_MCP_PROFILES)
        server = create_mcp_server(config=cfg, registry=reg, profile=profile, shortlist=fdp.ConsumeBool())

        # 2. Raw JSON-RPC envelope handling
        payload: Any
        if fdp.ConsumeBool():
            try:
                payload = json.loads(raw_text)
            except json.JSONDecodeError:
                payload = raw_text
        else:
            is_notif = fdp.ConsumeBool()
            method = fdp.PickValueInList(
                (
                    "initialize",
                    "ping",
                    "notifications/initialized",
                    "tools/list",
                    "tools/call",
                    "resources/list",
                    "resources/read",
                    raw_text[:24],
                )
            )
            params_choice = fdp.ConsumeIntInRange(0, 3)
            params: Any
            if params_choice == 0:
                params = {"name": "gate0_check", "arguments": {"text": raw_text[:120]}}
            elif params_choice == 1:
                params = {"uri": "tqr://identity"}
            elif params_choice == 2:
                params = [1, 2, 3]
            else:
                params = None
            req: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params}
            if not is_notif:
                req["id"] = fdp.ConsumeIntInRange(1, 999)
            payload = req

        resp = asyncio.run(server.handle_jsonrpc(payload))
        if isinstance(payload, dict) and "id" not in payload and payload.get("jsonrpc") == "2.0" and isinstance(payload.get("method"), str):
            # JSON-RPC 2.0 Section 4.1: notifications MUST NOT emit a response
            assert resp is None

        # 3. verify_skills_lock traversal / hash oracle containment
        outside_secret = tmp_root / "outside_secret.txt"
        outside_secret.write_text("top-secret-host-content", encoding="utf-8")
        skills_dir = tmp_root / "skills_root"
        skills_dir.mkdir(exist_ok=True)
        lock_file = skills_dir / "skills.lock"
        cand_target = fdp.PickValueInList(
            (
                str(outside_secret),
                "../outside_secret.txt",
                "../../etc/hostname",
                raw_text[:48],
            )
        )
        lock_doc = {
            "skills": {
                "demo/SKILL.md": {
                    "sha256": "0" * 64,
                    "target": cand_target,
                }
            }
        }
        lock_file.write_text(json.dumps(lock_doc), encoding="utf-8")
        lock_res = verify_skills_lock(skills_dir, lock_path=lock_file)
        assert isinstance(lock_res, dict)


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_mcp_and_server", TestOneInput, DEFAULT_SEEDS))
