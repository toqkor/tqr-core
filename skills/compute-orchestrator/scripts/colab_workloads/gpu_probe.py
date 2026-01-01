#!/usr/bin/env python3
"""Remote Google Colab GPU/TPU hardware probe script for TQR."""

from __future__ import annotations

import importlib
import json
import os
import shutil
import socket
import subprocess
from typing import Any


def main() -> int:
    work_root = "/content" if os.path.isdir("/content") else "."
    info: dict[str, Any] = {
        "host": socket.gethostname(),
        "cwd": os.getcwd(),
        "colab_release_tag": os.environ.get("COLAB_RELEASE_TAG"),
        "colab_gpu": os.environ.get("COLAB_GPU"),
        "cuda_available": False,
        "device_name": "CPU-only",
        "vram_gib": 0.0,
        "bf16_supported": False,
        "disk_free_gib": round(shutil.disk_usage(work_root).free / (1024**3), 2),
    }

    try:
        torch: Any = importlib.import_module("torch")

        info["torch_version"] = str(torch.__version__)
        info["cuda_available"] = bool(torch.cuda.is_available())
        if torch.cuda.is_available():
            props = torch.cuda.get_device_properties(0)
            info["device_name"] = str(torch.cuda.get_device_name(0))
            info["vram_gib"] = round(float(props.total_memory) / (1024**3), 2)
            info["compute_capability"] = f"{props.major}.{props.minor}"
            info["bf16_supported"] = bool(torch.cuda.is_bf16_supported())
    except ImportError:
        info["torch_version"] = "not-installed"

    try:
        smi_bin = shutil.which("nvidia-smi")
        if smi_bin:
            smi = subprocess.run(
                [smi_bin, "-L"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            info["nvidia_smi"] = smi.stdout.strip() if smi.returncode == 0 else "unavailable"
        else:
            info["nvidia_smi"] = "unavailable"
    except (OSError, subprocess.TimeoutExpired):
        info["nvidia_smi"] = "unavailable"

    print(json.dumps(info, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
