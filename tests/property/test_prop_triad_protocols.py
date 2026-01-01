"""Hypothesis property proofs for `TOON`, `OFS/v1`, `OKF`, `QUIPU/2.1`, and `QLOOM/2.0`."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
if str(CORE_SRC) not in sys.path:
    sys.path.insert(0, str(CORE_SRC))

from tqr.protocols import ofs, okf, qloom, quipu, toon  # noqa: E402

_TOON_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10**9, max_value=10**9),
    st.floats(allow_nan=False, allow_infinity=True),
    st.text(max_size=40),
    st.lists(st.integers(-50, 50), max_size=4),
    st.dictionaries(st.text(min_size=1, max_size=10), st.text(max_size=15), max_size=3),
)


@settings(max_examples=80, deadline=None, database=None)
@given(
    records=st.lists(
        st.dictionaries(st.text(min_size=0, max_size=16), _TOON_SCALARS, max_size=5),
        min_size=0,
        max_size=8,
    )
)
def test_prop_toon_lossless_roundtrip_and_type_fidelity(records: list[dict[str, Any]]) -> None:
    encoded = toon.encode_toon(records)
    decoded = toon.decode_toon(encoded)
    assert decoded == records
    for orig_row, dec_row in zip(records, decoded, strict=True):
        assert set(orig_row.keys()) == set(dec_row.keys())
        for k, orig_val in orig_row.items():
            assert type(dec_row[k]) is type(orig_val)


@settings(max_examples=60, deadline=None, database=None)
@given(
    str_val=st.text(
        alphabet=st.sampled_from(["a", "b", "\\", "n", "t", '"', " ", "#"]),
        min_size=0,
        max_size=32,
    ),
    int_val=st.integers(-10_000, 10_000),
    bool_val=st.booleans(),
)
def test_prop_ofs_yaml_double_quoted_escapes_preserve_backslashes(
    str_val: str, int_val: int, bool_val: bool
) -> None:
    yaml_escaped = (
        str_val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    doc_text = (
        f"apiVersion: ofs/v1\n"
        f"kind: SoftwareFactory\n"
        f"metadata:\n"
        f'  label: "{yaml_escaped}"\n'
        f"  count: {int_val}\n"
        f"  active: {'true' if bool_val else 'false'}\n"
    )
    parsed = ofs.parse_yaml_subset(doc_text)
    assert isinstance(parsed, dict)
    assert parsed["metadata"]["label"] == str_val
    assert parsed["metadata"]["count"] == int_val
    assert parsed["metadata"]["active"] is bool_val


@settings(max_examples=60, deadline=None, database=None)
@given(
    raw_md=st.text(max_size=400),
    title=st.from_regex(r"[A-Za-z][A-Za-z0-9 -]{2,24}", fullmatch=True),
)
def test_prop_okf_frontmatter_total_and_valid_standard(raw_md: str, title: str) -> None:
    # Arbitrary input never raises unhandled exceptions
    res_any = okf.validate_okf_document(raw_md)
    assert isinstance(res_any.valid, bool)

    valid_doc = (
        f"---\n"
        f"type: Standard\n"
        f'title: "{title}"\n'
        f'description: "Clean specification."\n'
        f"status: stable\n"
        f"---\n\n"
        f"# {title}\n\nBody text.\n"
    )
    fm, body = okf.parse_frontmatter(valid_doc)
    assert fm["title"] == title
    assert title in body


@settings(max_examples=60, deadline=None, database=None)
@given(
    cycle_len=st.integers(min_value=1, max_value=5),
    payload_str=st.text(max_size=120),
)
def test_prop_quipu_attestation_tamper_detection_and_multihop_ref_cycles(
    cycle_len: int, payload_str: str
) -> None:
    att = quipu.attest_payload("ledger", {"body": payload_str})
    assert quipu.verify_attestation(att, {"body": payload_str}) is True
    assert quipu.verify_attestation(att, {"body": payload_str + "!"}) is False

    # Directed $ref cycle of length 1..5 MUST be rejected by QLAW_12
    blocks = {
        f"node_{i}": {"$ref": f"#/blocks/node_{(i + 1) % cycle_len}"}
        for i in range(cycle_len)
    }
    res = quipu.verify_quipu_v21_document({"quipu_version": "2.1", "blocks": blocks})
    assert res["valid"] is False
    assert any("QLAW_12" in str(err) for err in json.dumps(res).splitlines())


@settings(max_examples=60, deadline=None, database=None)
@given(
    alias_a=st.sampled_from(["src/mod.py", "./src/mod.py", "src/sub/../mod.py", "src//mod.py"]),
    alias_b=st.sampled_from(["src/mod.py", "./src/mod.py", "src/sub/../mod.py", "src/*"]),
)
def test_prop_qloom_bernstein_symmetry_and_normalized_alias_conflict(
    alias_a: str, alias_b: str
) -> None:
    t_a = qloom.WeaveTask(task_id="worker_a", write_set=frozenset({alias_a}))
    t_b = qloom.WeaveTask(task_id="worker_b", write_set=frozenset({alias_b}))

    ab = qloom.check_bernstein_disjoint([t_a, t_b])
    ba = qloom.check_bernstein_disjoint([t_b, t_a])
    assert len(ab) == len(ba)
    assert len(ab) >= 1
    assert qloom.verify_weave([t_a, t_b]).valid is False
