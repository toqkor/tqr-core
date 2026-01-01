#!/usr/bin/env python3
"""Vectorized PyTorch CUDA Monte Carlo simulation and throughput benchmark."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
from pathlib import Path
from typing import Any


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Vectorized GPU Monte Carlo benchmark")
    parser.add_argument("--paths", type=int, default=250_000)
    parser.add_argument("--steps", type=int, default=252)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output-json", default="")
    args = parser.parse_args(argv)

    torch: Any = importlib.import_module("torch")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.manual_seed(args.seed)
    t0 = time.perf_counter()

    dt = 1.0 / max(args.steps, 1)
    drift = 0.07 * dt
    vol = 0.22 * (dt**0.5)
    shocks = torch.randn((args.paths, args.steps), device=device, dtype=torch.float32)
    log_returns = drift + vol * shocks
    terminal = torch.exp(log_returns.sum(dim=1))

    if device.type == "cuda":
        torch.cuda.synchronize()
    elapsed_s = time.perf_counter() - t0

    q05, q50, q95 = torch.quantile(
        terminal, torch.tensor([0.05, 0.50, 0.95], device=device)
    ).tolist()

    report = {
        "device": torch.cuda.get_device_name(0) if device.type == "cuda" else "cpu",
        "paths": args.paths,
        "steps": args.steps,
        "elapsed_s": round(elapsed_s, 4),
        "samples_per_sec": round((args.paths * args.steps) / max(elapsed_s, 1e-6), 0),
        "mean": round(float(terminal.mean().item()), 5),
        "p05": round(float(q05), 5),
        "p50": round(float(q50), 5),
        "p95": round(float(q95), 5),
    }

    if args.output_json:
        out = Path(args.output_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=True, indent=2), encoding="utf-8")

    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
