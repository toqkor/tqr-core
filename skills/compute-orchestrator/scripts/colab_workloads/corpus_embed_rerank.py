#!/usr/bin/env python3
"""Dense multilingual reference corpus embedding runner for Google Colab."""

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
        [uv_bin, "pip", "install", "--system", "sentence-transformers", "numpy"],
        shell=False,
        stdin=subprocess.DEVNULL,
        timeout=300,
        check=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dense corpus embedding on Colab GPU")
    parser.add_argument("--input-jsonl", required=True, help="JSONL with {'id', 'text'} rows")
    parser.add_argument("--output-npz", required=True, help="Output compressed .npz vector file")
    parser.add_argument("--model", default="BAAI/bge-m3", help="HuggingFace embedding model")
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--bootstrap-deps", action="store_true")
    args = parser.parse_args(argv)

    if args.bootstrap_deps:
        _bootstrap_deps()

    np: Any = importlib.import_module("numpy")
    torch: Any = importlib.import_module("torch")
    st_mod: Any = importlib.import_module("sentence_transformers")

    ids: list[str] = []
    texts: list[str] = []
    with Path(args.input_jsonl).open("r", encoding="utf-8") as fh:
        for line in fh:
            cleaned = line.strip()
            if not cleaned:
                continue
            row = json.loads(cleaned)
            ids.append(str(row["id"]))
            texts.append(str(row["text"]))

    device = "cuda" if torch.cuda.is_available() else "cpu"
    model = st_mod.SentenceTransformer(args.model, device=device)
    embeddings = model.encode(
        texts,
        batch_size=args.batch_size,
        normalize_embeddings=True,
        show_progress_bar=False,
        convert_to_numpy=True,
    )

    out_path = Path(args.output_npz)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        out_path,
        ids=np.array(ids, dtype=str),
        embeddings=embeddings.astype(np.float16),
    )

    summary = {
        "device": device,
        "model": args.model,
        "count": len(ids),
        "dim": int(embeddings.shape[1]) if embeddings.ndim == 2 else 0,
        "output_npz": str(out_path),
    }
    print(json.dumps(summary, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
