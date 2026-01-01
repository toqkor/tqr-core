#!/usr/bin/env python3
"""Batch Docling GPU OCR runner for Google Colab."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


def _bootstrap_docling() -> None:
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise FileNotFoundError("uv executable not found on PATH")
    subprocess.run(
        [uv_bin, "pip", "install", "--system", "docling"],
        shell=False,
        stdin=subprocess.DEVNULL,
        timeout=300,
        check=True,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Batch Docling GPU OCR on Colab")
    parser.add_argument("--input-dir", required=True, help="Directory of PDF/image files")
    parser.add_argument("--output-dir", required=True, help="Output directory for Markdown + receipt")
    parser.add_argument("--ocr", dest="ocr", action="store_true", default=True)
    parser.add_argument("--no-ocr", dest="ocr", action="store_false")
    parser.add_argument("--bootstrap-deps", action="store_true", help="Install docling via uv")
    args = parser.parse_args(argv)

    if args.bootstrap_deps:
        _bootstrap_docling()

    base_models: Any = importlib.import_module("docling.datamodel.base_models")
    pipe_opts_mod: Any = importlib.import_module("docling.datamodel.pipeline_options")
    conv_mod: Any = importlib.import_module("docling.document_converter")

    in_dir = Path(args.input_dir)
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pdf_opts = pipe_opts_mod.PdfPipelineOptions(do_ocr=args.ocr)
    converter = conv_mod.DocumentConverter(
        format_options={
            base_models.InputFormat.PDF: conv_mod.PdfFormatOption(pipeline_options=pdf_opts)
        }
    )

    extensions = {".pdf", ".png", ".jpg", ".jpeg", ".tif", ".tiff"}
    files = sorted(p for p in in_dir.iterdir() if p.is_file() and p.suffix.lower() in extensions)
    results: list[dict[str, Any]] = []

    for src in files:
        conv = converter.convert(str(src))
        md = str(conv.document.export_to_markdown())
        dst = out_dir / f"{src.stem}.md"
        dst.write_text(md, encoding="utf-8")
        results.append(
            {
                "source": src.name,
                "output": dst.name,
                "chars": len(md),
                "sha256": _sha256_file(dst),
            }
        )

    receipt = {"count": len(results), "ocr": args.ocr, "files": results}
    receipt_path = out_dir / "docling_receipt.json"
    receipt_path.write_text(json.dumps(receipt, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps(receipt, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
