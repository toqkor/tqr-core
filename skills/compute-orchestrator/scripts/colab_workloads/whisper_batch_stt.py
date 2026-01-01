#!/usr/bin/env python3
"""Batch faster-whisper GPU transcription runner for TQR multimodal workloads."""

from __future__ import annotations

import argparse
import importlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


def _bootstrap_deps() -> None:
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise FileNotFoundError("uv executable not found on PATH")
    subprocess.run(
        [uv_bin, "pip", "install", "--system", "faster-whisper"],
        shell=False,
        stdin=subprocess.DEVNULL,
        timeout=300,
        check=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Batch faster-whisper STT on Colab GPU")
    parser.add_argument("--input", required=True, help="Audio/video file or directory")
    parser.add_argument("--output-jsonl", required=True, help="Output JSONL transcript path")
    parser.add_argument("--model", default="large-v3-turbo")
    parser.add_argument("--language", default="en")
    parser.add_argument("--bootstrap-deps", action="store_true")
    args = parser.parse_args(argv)

    if args.bootstrap_deps:
        _bootstrap_deps()

    fw_mod: Any = importlib.import_module("faster_whisper")

    src = Path(args.input)
    media_ext = {".mp3", ".wav", ".m4a", ".flac", ".ogg", ".mp4", ".webm", ".mkv"}
    files = (
        [src]
        if src.is_file()
        else sorted(p for p in src.iterdir() if p.is_file() and p.suffix.lower() in media_ext)
    )

    try:
        torch: Any = importlib.import_module("torch")

        has_cuda = bool(torch.cuda.is_available())
    except ImportError:
        has_cuda = False
    device = "cuda" if has_cuda else "cpu"
    compute_type = "float16" if has_cuda else "float32"
    model = fw_mod.WhisperModel(args.model, device=device, compute_type=compute_type)
    out_path = Path(args.output_jsonl)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    total_segments = 0

    with out_path.open("w", encoding="utf-8") as out_fh:
        for media in files:
            segments, info = model.transcribe(str(media), language=args.language)
            for seg in segments:
                total_segments += 1
                row = {
                    "file": media.name,
                    "language": info.language,
                    "start": round(float(seg.start), 2),
                    "end": round(float(seg.end), 2),
                    "text": str(seg.text).strip(),
                }
                out_fh.write(json.dumps(row, ensure_ascii=True) + "\n")

    print(
        json.dumps(
            {
                "files": len(files),
                "segments": total_segments,
                "model": args.model,
                "output_jsonl": str(out_path),
            },
            ensure_ascii=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
