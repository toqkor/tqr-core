#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: Triad & Core Protocols (`QUIPU`, `QLOOM`, `TOON`, `OFS`, `OKF`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.protocols import ofs, okf, qloom, quipu, toon  # noqa: E402

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b"@cols: a|b\n1|true\n2|~\n",
    b"@cols: \n42\n",
    b'apiVersion: ofs/v1\nkind: SoftwareFactory\nmetadata:\n  name: "line\\\\ntest"\n',
    b"---\ntype: Standard\ntitle: Spec\nstatus: stable\n---\n# Title\n",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    raw_text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 1024))

    # 1. TOON arbitrary decode resilience + structured roundtrip
    try:
        decoded = toon.decode_toon(raw_text)
        assert isinstance(decoded, list)
    except ValueError:
        pass

    row_count = fdp.ConsumeIntInRange(0, 5)
    records: list[dict[str, Any]] = []
    for _ in range(row_count):
        col_count = fdp.ConsumeIntInRange(0, 4)
        rec: dict[str, Any] = {}
        for _ in range(col_count):
            key = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 12))
            kind = fdp.ConsumeIntInRange(0, 6)
            if kind == 0:
                rec[key] = None
            elif kind == 1:
                rec[key] = fdp.ConsumeBool()
            elif kind == 2:
                rec[key] = fdp.ConsumeIntInRange(-10_000, 10_000)
            elif kind == 3:
                rec[key] = fdp.ConsumeRegularFloat()
            elif kind == 4:
                rec[key] = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 24))
            elif kind == 5:
                rec[key] = [fdp.ConsumeIntInRange(0, 9)]
            else:
                rec[key] = {"k": fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 8))}
        records.append(rec)
    wire = toon.encode_toon(records)
    rt = toon.decode_toon(wire)
    assert rt == records

    # 2. OFS YAML subset parser & validator
    try:
        parsed_yaml = ofs.parse_yaml_subset(raw_text)
        if isinstance(parsed_yaml, dict):
            res_ofs = ofs.validate_ofs_document(parsed_yaml)
            assert isinstance(res_ofs, dict)
    except ValueError:
        pass

    # 3. OKF frontmatter & document validator (must never raise unhandled exceptions)
    fm, body = okf.parse_frontmatter(raw_text)
    assert isinstance(fm, dict) and isinstance(body, str)
    okf_res = okf.validate_okf_document(raw_text)
    assert isinstance(okf_res.valid, bool)

    # 4. QUIPU/2.1 attestation, chain, and v2.1 document verifier (including $ref cycles & nulls)
    att = quipu.attest_payload("fuzz-subj", raw_text[:128])
    assert quipu.verify_attestation(att, raw_text[:128]) is True
    q_rec = quipu.format_quipu_record({"subject": "fuzz-subj", "text": raw_text[:64]})
    chain_ok, _ = quipu.verify_quipu_chain([q_rec])
    assert chain_ok is True

    n_blocks = fdp.ConsumeIntInRange(1, 5)
    blocks: dict[str, Any] = {}
    for idx in range(n_blocks):
        bid = f"blk_{idx}"
        target_idx = fdp.ConsumeIntInRange(0, n_blocks - 1)
        blocks[bid] = (
            None
            if fdp.ConsumeIntInRange(0, 6) == 0
            else {"$ref": f"#/blocks/blk_{target_idx}", "rows": None}
        )
    q_doc: dict[str, Any] = {
        "quipu_version": "2.1",
        "metadata": None if fdp.ConsumeBool() else {"name": "fuzz"},
        "blocks": blocks,
        "ledgers": None,
    }
    q_ver = quipu.verify_quipu_v21_document(q_doc)
    assert isinstance(q_ver, dict) and isinstance(q_ver.get("valid"), bool)

    # 5. QLOOM/2.0 Bernstein weave & packet verifier (including ./ and ../ path aliases)
    path_pool = (
        "src/a.py",
        "./src/a.py",
        "src/sub/../a.py",
        "src//a.py",
        "src/b.py",
        "src/*",
        "tests/test_a.py",
    )
    t1 = qloom.WeaveTask(
        task_id="t1",
        read_set=frozenset({fdp.PickValueInList(path_pool)}),
        write_set=frozenset({fdp.PickValueInList(path_pool)}),
    )
    t2 = qloom.WeaveTask(
        task_id="t2",
        depends_on=("t1",) if fdp.ConsumeBool() else (),
        read_set=frozenset({fdp.PickValueInList(path_pool)}),
        write_set=frozenset({fdp.PickValueInList(path_pool)}),
    )
    weave_res = qloom.verify_weave([t1, t2])
    assert isinstance(weave_res.valid, bool)

    try:
        raw_obj = json.loads(raw_text)
        if isinstance(raw_obj, dict):
            pkt_res = qloom.verify_qloom_packet(raw_obj)
            assert isinstance(pkt_res, dict)
    except (json.JSONDecodeError, ValueError, TypeError):
        pass


if __name__ == "__main__":
    raise SystemExit(run_fuzz_cli("fuzz_triad_protocols", TestOneInput, DEFAULT_SEEDS))
