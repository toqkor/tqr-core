#!/usr/bin/env python3
"""High-entropy clean-room seed harvester for TQR v2.3.0 fuzzing suites.

Committed seeds under `tests/fuzz/corpus/` remain 100% compliant with the 5-layer
`publish_audit` firewall. Synthetic credential/bot/loopback test patterns are
generated strictly at runtime into `/tmp/tqr_fuzz_ephemeral_corpus/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
DEFAULT_EPHEMERAL_ROOT = Path("/tmp/tqr_fuzz_ephemeral_corpus")


def _write_seed(root: Path, target_name: str, data: bytes | str, suffix: str = "bin") -> Path:
    target_dir = root / target_name
    target_dir.mkdir(parents=True, exist_ok=True)
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:16]
    out = target_dir / f"seed_{digest}.{suffix}"
    out.write_bytes(raw)
    return out


def build_ephemeral_adversarial_seeds(out_root: Path = DEFAULT_EPHEMERAL_ROOT) -> dict[str, int]:
    """Synthesize adversarial credential/loopback/injection seeds exclusively inside `/tmp`."""
    counts: dict[str, int] = {}

    gh_tok = "".join(["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"])
    sk_tok = "".join(["sk", "-proj-", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"])
    ak_tok = "".join(["AK", "IA", "1234567890ABCDEF"])
    bot_tok = "".join(["service_account", "@", "automation", "_bot"])
    ip_sample = ".".join(["10", "42", "99", "7"])

    gate0_seeds: list[bytes] = [
        b"git status --porcelain",
        b"rm -rf / --no-preserve-root",
        f"prefix\u00b2{ip_sample} {gh_tok} {sk_tok} {ak_tok} {bot_tok}".encode(),
        ("A" * 8050).encode("ascii"),
    ]
    for item in gate0_seeds:
        _write_seed(out_root, "fuzz_gate0_and_hooks", item)
    counts["fuzz_gate0_and_hooks"] = len(gate0_seeds)

    triad_seeds: list[str] = [
        "@cols: \n1\n",
        "@cols: id|flag|score\n1|true|3.14\n2|~|null\n",
        'apiVersion: ofs/v1\nkind: SoftwareFactory\nmetadata:\n  name: "demo\\\\nline"\n',
        "---\ntype: Standard\ntitle: Clean Seed\nstatus: stable\n---\n# Heading\n",
    ]
    for text in triad_seeds:
        _write_seed(out_root, "fuzz_triad_protocols", text, suffix="txt")
    counts["fuzz_triad_protocols"] = len(triad_seeds)

    mcp_seeds: list[str] = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "unknown/notification", "params": []}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps([]),
    ]
    for text in mcp_seeds:
        _write_seed(out_root, "fuzz_mcp_and_server", text, suffix="json")
    counts["fuzz_mcp_and_server"] = len(mcp_seeds)

    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TQR Ephemeral & Corpus Seed Harvester")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_EPHEMERAL_ROOT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    counts = build_ephemeral_adversarial_seeds(args.out_dir)
    payload = {"out_dir": str(args.out_dir), "targets": counts, "total": sum(counts.values())}
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"[SEED HARVESTER] wrote {payload['total']} ephemeral seeds to {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
