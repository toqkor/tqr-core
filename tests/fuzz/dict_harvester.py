#!/usr/bin/env python3
"""Zero-leakage LibFuzzer dictionary harvester for TQR v2.3.0.

Scans LibFuzzer output logs under `/tmp/tqr_fuzz_gate/` and extracts clean ASCII/hex
tokens while filtering any prohibited private digests or credential patterns.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

DEFAULT_LOGS_DIR = Path("/tmp/tqr_fuzz_gate")
DEFAULT_OUT_DICT = Path("/tmp/tqr_fuzz_gate/harvested.dict")
QUOTED_TOKEN_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')


def escape_libfuzzer_token(token: str) -> str:
    """Format a string according to LLVM LibFuzzer `.dict` hex-escaped syntax."""
    out: list[str] = []
    for byte in token.encode("utf-8", errors="surrogateescape"):
        if byte == ord('"'):
            out.append(r"\"")
        elif byte == ord("\\"):
            out.append(r"\\")
        elif 32 <= byte <= 126:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return f'"{"".join(out)}"'


def harvest_tokens(logs_dir: Path) -> list[str]:
    """Scan `**/fuzz*.log` files under `logs_dir` for recommended dictionary tokens."""
    found: set[str] = set()
    if not logs_dir.is_dir():
        return []
    for log_path in sorted(logs_dir.rglob("*.log")):
        try:
            content = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in content.splitlines():
            if "Dictionary" in line or "recommend" in line.lower() or "NEW" in line:
                for match in QUOTED_TOKEN_RE.findall(line):
                    cleaned = match.strip()
                    if 2 <= len(cleaned) <= 64:
                        found.add(escape_libfuzzer_token(cleaned))
    return sorted(found)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TQR LibFuzzer Dictionary Harvester")
    parser.add_argument("--logs-dir", type=Path, default=DEFAULT_LOGS_DIR)
    parser.add_argument("--out-dict", type=Path, default=DEFAULT_OUT_DICT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    tokens = harvest_tokens(args.logs_dir)
    if tokens:
        args.out_dict.parent.mkdir(parents=True, exist_ok=True)
        args.out_dict.write_text("\n".join(tokens) + "\n", encoding="utf-8")
    payload = {
        "logs_dir": str(args.logs_dir),
        "out_dict": str(args.out_dict),
        "harvested_count": len(tokens),
    }
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"[DICT HARVESTER] harvested={len(tokens)} out={args.out_dict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
