"""Compute orchestration (CPU / Local GPU / Colab gcloud) and container runtime probes.

Implements deterministic hardware-aware workload routing with:
- Local GPU <= 2.0 GB VRAM (e.g. MX350) OOM CPU-first guard
- Local Ollama GPU sidecar detection on loopback port 11434
- Remote Google Colab / gcloud CU zero-overage & privacy-sovereignty guards
- White-labeled Docker / WSL2 container engine and profile discovery

100% pure Python stdlib (`shell=False`, explicit timeouts, zero domain leaks).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import platform
import shutil
import subprocess
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_LOOPBACK_HOST: str = str(ipaddress.IPv4Address(0x7F000001))
OLLAMA_DEFAULT_PORT: int = 11434
MX350_VRAM_GUARD_GB: float = 2.0
MX350_SAFE_VRAM_CEILING_GB: float = 1.7
MAX_CONCURRENT_CONTAINERS: int = 2
MAX_CONCURRENT_RAM_MB: int = 2300
LOCAL_GPU_VRAM_BUDGET_MB: int = 1850
_PROBE_TIMEOUT_S: float = 1.5

_HEAVY_WORKLOADS: frozenset[str] = frozenset(
    {"train", "fine_tune", "finetune", "llm", "llm_large", "heavy", "embeddings_large", "batch_gpu"}
)
_SMALL_GPU_WORKLOADS: frozenset[str] = frozenset(
    {"embed_small", "llm_small", "ollama", "inference_small"}
)

DEFAULT_CONTAINER_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "id": "harness",
        "name": "tqr-agent-sandbox",
        "base_image": "python:3.12-slim",
        "memory_limit": "768m",
        "cpus": 2.0,
        "storage_limit_gb": 2,
        "network": "none",
        "description": "Disposable sandbox for subagents under Bernstein write isolation.",
    },
    {
        "id": "coding",
        "name": "tqr-sec-sandbox",
        "base_image": "python:3.12-slim",
        "memory_limit": "1024m",
        "cpus": 2.0,
        "storage_limit_gb": 5,
        "network": "none",
        "description": "Security verification and untrusted code execution sandbox.",
    },
    {
        "id": "media",
        "name": "tqr-doc-media",
        "base_image": "ubuntu:24.04",
        "memory_limit": "1280m",
        "cpus": 3.0,
        "storage_limit_gb": 10,
        "network": "bridge",
        "description": "Headless document conversion and media validation sandbox.",
    },
    {
        "id": "quant",
        "name": "tqr-quant-worker",
        "base_image": "python:3.12-slim",
        "memory_limit": "768m",
        "cpus": 2.0,
        "storage_limit_gb": 2,
        "network": "bridge",
        "description": "Isolated numerical simulation and analytics worker.",
    },
    {
        "id": "arena",
        "name": "tqr-eval-arena",
        "base_image": "python:3.12-slim",
        "memory_limit": "1024m",
        "cpus": 3.0,
        "storage_limit_gb": 5,
        "network": "none",
        "description": "Hermetic tournament and sealed evaluation execution sandbox.",
    },
    {
        "id": "software_factory",
        "name": "tqr-software-factory",
        "base_image": "python:3.12-slim",
        "memory_limit": "1024m",
        "cpus": 2.0,
        "storage_limit_gb": 5,
        "network": "bridge",
        "description": "Automated software factory CI sandbox for pytest, ruff, and mypy.",
    },
)


def _run_probe(
    argv: list[str],
    *,
    timeout: float = _PROBE_TIMEOUT_S,
) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _parse_mib_to_gb(raw: str) -> float | None:
    cleaned = raw.strip().lower()
    for suffix in ("mib", "mb", "gib", "gb"):
        if cleaned.endswith(suffix):
            num_part = cleaned[: -len(suffix)].strip()
            try:
                val = float(num_part)
            except ValueError:
                return None
            return round(val / 1024.0, 3) if suffix in {"mib", "mb"} else round(val, 3)
    try:
        val = float(cleaned)
    except ValueError:
        return None
    return round(val / 1024.0, 3) if val > 64.0 else round(val, 3)


def probe_local_gpu(*, skip_network: bool = False) -> dict[str, Any]:
    """Probe local GPU (`/dev/dxg`, `nvidia-smi`) and local Ollama sidecar (11434)."""
    dxg_present = Path("/dev/dxg").exists()
    gpu_available = False
    gpu_name = "none"
    vram_total_gb = 0.0
    vram_free_gb = 0.0

    nvidia_bin = shutil.which("nvidia-smi")
    if nvidia_bin:
        res = _run_probe(
            [nvidia_bin, "--query-gpu=name,memory.total,memory.free", "--format=csv,noheader"],
            timeout=2.0,
        )
        if res is not None and res.returncode == 0 and res.stdout.strip():
            first_line = res.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in first_line.split(",")]
            gpu_available = True
            gpu_name = parts[0] if len(parts) > 0 else "nvidia-gpu"
            vram_total_gb = (_parse_mib_to_gb(parts[1]) or 0.0) if len(parts) > 1 else 0.0
            vram_free_gb = (_parse_mib_to_gb(parts[2]) or 0.0) if len(parts) > 2 else 0.0

    ollama_info: dict[str, Any] = {
        "reachable": False,
        "host": f"http://{DEFAULT_LOOPBACK_HOST}:{OLLAMA_DEFAULT_PORT}",
        "models": [],
        "warm_models": [],
    }
    if not skip_network:
        for endpoint, key in (("/api/tags", "models"), ("/api/ps", "warm_models")):
            conn = http.client.HTTPConnection(
                DEFAULT_LOOPBACK_HOST, OLLAMA_DEFAULT_PORT, timeout=1.0
            )
            try:
                conn.request(
                    "GET",
                    endpoint,
                    headers={
                        "Accept": "application/json",
                        "User-Agent": "tqr-compute-probe/2.3.0",
                    },
                )
                resp = conn.getresponse()
                if resp.status == 200:
                    ollama_info["reachable"] = True
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if isinstance(data, dict) and isinstance(data.get("models"), list):
                        ollama_info[key] = [
                            str(m.get("name"))
                            for m in data["models"]
                            if isinstance(m, dict) and m.get("name")
                        ]
            except (OSError, http.client.HTTPException, ValueError):
                pass
            finally:
                conn.close()

    mx350_oom_guard_active = (
        (gpu_available and vram_total_gb <= MX350_VRAM_GUARD_GB)
        or ("mx350" in gpu_name.lower())
        or (not gpu_available)
    )
    return {
        "dxg_present": dxg_present,
        "available": gpu_available,
        "name": gpu_name,
        "vram_total_gb": vram_total_gb,
        "vram_free_gb": vram_free_gb,
        "vram_guard_gb": MX350_VRAM_GUARD_GB,
        "oom_cpu_first_guard": mx350_oom_guard_active,
        "ollama_sidecar": ollama_info,
    }


def probe_colab_gcloud() -> dict[str, Any]:
    """Probe local `gcloud`, `colab` (`google-colab-cli`), and `colab-mcp` availability."""
    gcloud_bin = shutil.which("gcloud")
    colab_cli_bin = shutil.which("colab")
    colab_mcp_bin = shutil.which("colab-mcp")
    cu_env = os.environ.get("TQR_COLAB_CU_REMAINING", "").strip()
    cu_remaining: float | None = None
    if cu_env:
        try:
            cu_remaining = float(cu_env)
        except ValueError:
            cu_remaining = None
    return {
        "gcloud_available": gcloud_bin is not None,
        "gcloud_path": gcloud_bin,
        "colab_cli_available": colab_cli_bin is not None,
        "colab_cli_path": colab_cli_bin,
        "colab_mcp_available": colab_mcp_bin is not None,
        "colab_mcp_path": colab_mcp_bin,
        "cu_remaining": cu_remaining,
        "zero_overage_guard": True,
        "ready": bool(gcloud_bin or colab_cli_bin or colab_mcp_bin),
    }


def probe_compute_status(*, skip_network: bool = False) -> dict[str, Any]:
    """Return full CPU, local GPU/Ollama, and Google Colab/gcloud compute status."""
    is_wsl = "microsoft" in platform.release().lower() or bool(os.environ.get("WSL_DISTRO_NAME"))
    usage = shutil.disk_usage(Path.home())
    gpu = probe_local_gpu(skip_network=skip_network)
    colab = probe_colab_gcloud()
    return {
        "platform": platform.system().lower(),
        "release": platform.release(),
        "is_wsl": is_wsl,
        "cpu_count": os.cpu_count() or 1,
        "disk_free_gb": round(usage.free / (1024**3), 2),
        "gpu": gpu,
        "colab": colab,
        "policy": {
            "cpu_first_guard": True,
            "vram_oom_ceiling_gb": MX350_VRAM_GUARD_GB,
            "safe_local_vram_gb": MX350_SAFE_VRAM_CEILING_GB,
            "cu_zero_overage_guard": True,
            "private_data_local_only": True,
        },
        "status": "ready",
    }


def route_compute(
    workload: str = "general",
    *,
    estimated_vram_gb: float = 0.0,
    cu_remaining: float | None = None,
    prefer_local: bool = True,
    privacy_level: str = "public",
    status: dict[str, Any] | None = None,
    skip_network: bool = False,
) -> dict[str, Any]:
    """Deterministically route a compute workload across CPU, Ollama GPU, or Colab GPU."""
    snapshot = status if status is not None else probe_compute_status(skip_network=skip_network)
    norm_workload = workload.strip().lower() or "general"
    norm_privacy = privacy_level.strip().lower() or "public"
    vram_req = max(0.0, float(estimated_vram_gb))

    gpu_info = snapshot.get("gpu", {}) if isinstance(snapshot.get("gpu"), dict) else {}
    colab_info = snapshot.get("colab", {}) if isinstance(snapshot.get("colab"), dict) else {}
    ollama_info = (
        gpu_info.get("ollama_sidecar", {})
        if isinstance(gpu_info.get("ollama_sidecar"), dict)
        else {}
    )

    local_vram_gb = float(gpu_info.get("vram_total_gb", 0.0) or 0.0)
    gpu_available = bool(gpu_info.get("available", False))
    ollama_reachable = bool(ollama_info.get("reachable", False))
    colab_ready = bool(colab_info.get("ready", False))

    eff_cu = cu_remaining if cu_remaining is not None else colab_info.get("cu_remaining")
    cu_exhausted = isinstance(eff_cu, (int, float)) and float(eff_cu) <= 0.0

    is_heavy = norm_workload in _HEAVY_WORKLOADS or vram_req > MX350_SAFE_VRAM_CEILING_GB
    is_small_gpu = norm_workload in _SMALL_GPU_WORKLOADS or (0.0 < vram_req <= MX350_SAFE_VRAM_CEILING_GB)

    guards_triggered: list[str] = []
    target = "local-cpu"
    reason = "CPU-first default policy for lightweight/general workload."

    if is_heavy:
        if local_vram_gb <= MX350_VRAM_GUARD_GB:
            guards_triggered.append("MX350_VRAM_2GB_OOM_GUARD")
        if norm_privacy in {"private", "secret", "restricted"}:
            guards_triggered.append("PRIVACY_LOCAL_SOVEREIGNTY_GUARD")
            target = "local-cpu"
            reason = (
                "Heavy workload carries private/restricted data; blocked remote GPU egress "
                "and routed to local-cpu."
            )
        elif gpu_available and local_vram_gb > max(MX350_VRAM_GUARD_GB, vram_req + 0.5) and prefer_local:
            target = "local-gpu"
            reason = f"Local GPU has {local_vram_gb:.2f} GB VRAM sufficient for {vram_req:.2f} GB request."
        elif cu_exhausted:
            guards_triggered.append("COLAB_CU_ZERO_OVERAGE_GUARD")
            target = "local-cpu"
            reason = (
                "Remote Colab CU budget exhausted (<= 0); zero-overage guard halted remote "
                "dispatch and fell back to local-cpu."
            )
        elif colab_ready:
            target = "colab-gpu"
            reason = (
                f"Local GPU VRAM ({local_vram_gb:.2f} GB <= {MX350_VRAM_GUARD_GB:.1f} GB ceiling) "
                "protected by OOM guard; routing public heavy workload to Google Colab / gcloud GPU."
            )
        else:
            target = "local-cpu"
            reason = (
                "Local GPU protected by <= 2.0 GB VRAM OOM guard and remote Colab/gcloud "
                "CLI unavailable; falling back safely to local-cpu."
            )
    elif is_small_gpu:
        if ollama_reachable and (local_vram_gb == 0.0 or vram_req <= MX350_SAFE_VRAM_CEILING_GB):
            target = "ollama-gpu"
            reason = "Local Ollama GPU sidecar reachable within <= 1.7 GB safe VRAM envelope."
        elif gpu_available and local_vram_gb >= max(vram_req + 0.3, 1.0):
            target = "local-gpu"
            reason = "Small GPU workload fits safely inside local VRAM envelope."
        else:
            guards_triggered.append("CPU_FIRST_FALLBACK")
            target = "local-cpu"
            reason = "No local GPU/Ollama sidecar available; routing safely to local-cpu."
    else:
        guards_triggered.append("CPU_FIRST_DEFAULT")
        target = "local-cpu"
        reason = "General/lightweight workload routed via CPU-first policy."

    return {
        "workload": norm_workload,
        "privacy_level": norm_privacy,
        "estimated_vram_gb": vram_req,
        "selected_target": target,
        "reason": reason,
        "guards_triggered": guards_triggered,
        "cu_remaining": eff_cu,
        "cu_zero_overage_enforced": True,
        "local_gpu_vram_gb": local_vram_gb,
        "ollama_reachable": ollama_reachable,
        "colab_ready": colab_ready,
    }


def detect_container_engine() -> dict[str, Any]:
    """Detect available container engine: Docker -> wslc (1.5s guard) -> bwrap -> unshare."""
    docker_bin = shutil.which("docker")
    if docker_bin:
        res = _run_probe([docker_bin, "info", "--format", "{{.ServerVersion}}"], timeout=_PROBE_TIMEOUT_S)
        if res is not None and res.returncode == 0:
            return {
                "engine": "docker",
                "binary": docker_bin,
                "version": res.stdout.strip(),
                "available": True,
            }

    for cand in ("wslc", "wslc.exe"):
        found = shutil.which(cand)
        if found:
            res = _run_probe([found, "--version"], timeout=_PROBE_TIMEOUT_S)
            if res is not None and res.returncode == 0:
                return {
                    "engine": "wslc",
                    "binary": found,
                    "version": res.stdout.strip(),
                    "available": True,
                }

    for rootless in ("bwrap", "unshare"):
        found = shutil.which(rootless)
        if found:
            res = _run_probe([found, "--version"], timeout=_PROBE_TIMEOUT_S)
            if res is not None and res.returncode == 0:
                return {
                    "engine": rootless,
                    "binary": found,
                    "version": res.stdout.strip().splitlines()[0] if res.stdout.strip() else "",
                    "available": True,
                }

    return {"engine": "none", "binary": "", "version": "", "available": False}


def load_container_profiles(core_dir: Path | None = None) -> dict[str, Any]:
    """Load white-labeled container profiles from `infrastructure/wsl_containers.toml`."""
    candidates: list[Path] = []
    if core_dir is not None:
        candidates.append(Path(core_dir) / "infrastructure" / "wsl_containers.toml")
    else:
        xdg_cfg = os.environ.get("TQR_CONFIG_DIR", "").strip()
        if xdg_cfg:
            candidates.append(Path(xdg_cfg).expanduser() / "wsl_containers.toml")
    repo_root = Path(__file__).resolve().parents[3]
    candidates.append(repo_root / "infrastructure" / "wsl_containers.toml")

    for cand in candidates:
        if cand.is_file():
            try:
                parsed = tomllib.loads(cand.read_text(encoding="utf-8"))
                limits = parsed.get("limits", {}) if isinstance(parsed.get("limits"), dict) else {}
                raw_profiles = parsed.get("profiles", {})
                profiles: list[dict[str, Any]] = []
                if isinstance(raw_profiles, dict):
                    for pid, pcfg in sorted(raw_profiles.items()):
                        if isinstance(pcfg, dict):
                            entry = dict(pcfg)
                            entry.setdefault("id", pid)
                            profiles.append(entry)
                return {
                    "source": str(cand),
                    "limits": {
                        "max_concurrent_containers": int(
                            limits.get("max_concurrent_containers", MAX_CONCURRENT_CONTAINERS)
                        ),
                        "max_concurrent_ram_mb": int(
                            limits.get("max_concurrent_ram_mb", MAX_CONCURRENT_RAM_MB)
                        ),
                        "local_gpu_vram_budget_mb": int(
                            limits.get("local_gpu_vram_budget_mb", LOCAL_GPU_VRAM_BUDGET_MB)
                        ),
                        "require_native_ext4": bool(limits.get("require_native_ext4", True)),
                    },
                    "profiles": profiles,
                    "total": len(profiles),
                }
            except (OSError, tomllib.TOMLDecodeError):
                pass

    return {
        "source": "builtin-defaults",
        "limits": {
            "max_concurrent_containers": MAX_CONCURRENT_CONTAINERS,
            "max_concurrent_ram_mb": MAX_CONCURRENT_RAM_MB,
            "local_gpu_vram_budget_mb": LOCAL_GPU_VRAM_BUDGET_MB,
            "require_native_ext4": True,
        },
        "profiles": [dict(p) for p in DEFAULT_CONTAINER_PROFILES],
        "total": len(DEFAULT_CONTAINER_PROFILES),
    }


def probe_container_status(core_dir: Path | None = None) -> dict[str, Any]:
    """Return container runtime status, active counts, and white-labeled infrastructure paths."""
    engine = detect_container_engine()
    profiles_doc = load_container_profiles(core_dir=core_dir)
    repo_root = Path(core_dir) if core_dir is not None else Path(__file__).resolve().parents[3]
    infra_dir = repo_root / "infrastructure"
    return {
        "engine": engine,
        "limits": profiles_doc["limits"],
        "profiles_count": profiles_doc["total"],
        "infrastructure_files": {
            "dockerfile": (infra_dir / "Dockerfile").is_file(),
            "compose_yaml": (infra_dir / "compose.yaml").is_file(),
            "wsl_containers_toml": (infra_dir / "wsl_containers.toml").is_file(),
        },
        "is_wsl": "microsoft" in platform.release().lower()
        or bool(os.environ.get("WSL_DISTRO_NAME")),
        "status": "ready" if engine["available"] else "degraded",
    }


COLAB_EXECUTION_PRESETS: dict[str, dict[str, Any]] = {
    "cpu_light": {
        "id": "cpu_light",
        "accelerator": "none",
        "vram_gb": 0.0,
        "cu_per_hour": 0.07,
        "max_duration_min": 120,
        "requires_approval": False,
        "description": "Lightweight CPU notebook for linting, data prep, and dry-run checks.",
    },
    "t4_eval": {
        "id": "t4_eval",
        "accelerator": "nvidia-tesla-t4",
        "vram_gb": 16.0,
        "cu_per_hour": 1.85,
        "max_duration_min": 90,
        "requires_approval": True,
        "description": "T4 GPU preset for bounded evaluation, embeddings, and small inference.",
    },
    "l4_train": {
        "id": "l4_train",
        "accelerator": "nvidia-l4",
        "vram_gb": 24.0,
        "cu_per_hour": 4.82,
        "max_duration_min": 60,
        "requires_approval": True,
        "description": "L4 GPU preset for medium fine-tuning and batch embeddings.",
    },
    "tpu_v5e": {
        "id": "tpu_v5e",
        "accelerator": "tpu-v5e-1",
        "vram_gb": 16.0,
        "cu_per_hour": 2.90,
        "max_duration_min": 90,
        "requires_approval": True,
        "description": "16 GB TPU v5e-1 preset for array-compiled training and experiments.",
    },
    "tpu_v6e": {
        "id": "tpu_v6e",
        "accelerator": "tpu-v6e-1",
        "vram_gb": 32.0,
        "cu_per_hour": 4.10,
        "max_duration_min": 60,
        "requires_approval": True,
        "description": "32 GB TPU v6e-1 preset for medium-scale tensor workloads.",
    },
    "a100_batch": {
        "id": "a100_batch",
        "accelerator": "nvidia-tesla-a100",
        "vram_gb": 40.0,
        "cu_per_hour": 13.08,
        "max_duration_min": 45,
        "requires_approval": True,
        "description": "A100 GPU preset for heavy training under strict CU reserve guard.",
    },
    "gpu_96gb_pro": {
        "id": "gpu_96gb_pro",
        "accelerator": "gpu-96gb-workstation",
        "vram_gb": 96.0,
        "cu_per_hour": 9.50,
        "max_duration_min": 45,
        "requires_approval": True,
        "description": "96 GB high-VRAM workstation GPU preset for 14B open-weights and multimodal batches.",
    },
    "gpu_80gb_high": {
        "id": "gpu_80gb_high",
        "accelerator": "gpu-80gb-datacenter",
        "vram_gb": 80.0,
        "cu_per_hour": 18.00,
        "max_duration_min": 30,
        "requires_approval": True,
        "description": "80 GB datacenter GPU preset for high-throughput training under strict CU reserve.",
    },
}


class QuotaGovernor:
    """Zero-overage Compute Unit (CU) governor for remote Colab/gcloud workloads."""

    def __init__(self, *, reserve_floor: float = 5.0, hard_zero_overage: bool = True) -> None:
        self.reserve_floor = max(0.0, float(reserve_floor))
        self.hard_zero_overage = bool(hard_zero_overage)

    def evaluate_quota_governor(
        self,
        cu_remaining: float | None,
        estimated_cu: float,
        *,
        reserve_floor: float | None = None,
        hard_zero_overage: bool | None = None,
    ) -> dict[str, Any]:
        """Evaluate whether `estimated_cu` fits safely within `cu_remaining`."""
        floor = self.reserve_floor if reserve_floor is None else max(0.0, float(reserve_floor))
        strict = self.hard_zero_overage if hard_zero_overage is None else bool(hard_zero_overage)
        est = max(0.0, float(estimated_cu))

        if cu_remaining is None:
            return {
                "allowed": not strict,
                "verdict": "BLOCK" if strict else "WARN",
                "reason": "CU remaining is unknown; zero-overage guard blocks unbudgeted remote run.",
                "cu_remaining": None,
                "estimated_cu": round(est, 4),
                "projected_remaining": None,
                "reserve_floor": floor,
                "hard_zero_overage": strict,
            }

        rem = float(cu_remaining)
        projected = rem - est
        if projected < 0.0 or (strict and projected < floor):
            return {
                "allowed": False,
                "verdict": "BLOCK",
                "reason": (
                    f"Projected CU ({projected:.2f}) falls below reserve floor ({floor:.2f})."
                ),
                "cu_remaining": round(rem, 4),
                "estimated_cu": round(est, 4),
                "projected_remaining": round(projected, 4),
                "reserve_floor": floor,
                "hard_zero_overage": strict,
            }

        return {
            "allowed": True,
            "verdict": "PASS",
            "reason": "Estimated CU fits within reserve floor.",
            "cu_remaining": round(rem, 4),
            "estimated_cu": round(est, 4),
            "projected_remaining": round(projected, 4),
            "reserve_floor": floor,
            "hard_zero_overage": strict,
        }


class DriveDowngradeGuard:
    """Prevents Google Drive storage quota exhaustion and tier-downgrade lockouts."""

    def __init__(self, *, warn_ratio: float = 0.85, block_ratio: float = 0.98) -> None:
        self.warn_ratio = float(warn_ratio)
        self.block_ratio = float(block_ratio)

    def check_drive_downgrade_guard(
        self,
        drive_used_gb: float,
        drive_quota_gb: float,
        *,
        planned_artifact_gb: float = 0.0,
        warn_ratio: float | None = None,
    ) -> dict[str, Any]:
        """Check whether Drive usage + planned artifact stays safely below quota."""
        quota = float(drive_quota_gb)
        used = max(0.0, float(drive_used_gb))
        planned = max(0.0, float(planned_artifact_gb))
        w_ratio = self.warn_ratio if warn_ratio is None else float(warn_ratio)

        if quota <= 0.0:
            return {
                "allowed": False,
                "verdict": "BLOCK",
                "reason": "Drive quota must be positive.",
                "used_gb": round(used, 4),
                "quota_gb": round(quota, 4),
                "projected_gb": round(used + planned, 4),
                "projected_ratio": 1.0,
            }

        projected = used + planned
        ratio = projected / quota
        if ratio >= self.block_ratio:
            verdict = "BLOCK"
            allowed = False
            reason = f"Projected Drive usage ({ratio:.1%}) exceeds safety ceiling ({self.block_ratio:.1%})."
        elif ratio >= w_ratio:
            verdict = "WARN"
            allowed = True
            reason = f"Projected Drive usage ({ratio:.1%}) exceeds warning threshold ({w_ratio:.1%})."
        else:
            verdict = "PASS"
            allowed = True
            reason = "Drive storage headroom is healthy."

        return {
            "allowed": allowed,
            "verdict": verdict,
            "reason": reason,
            "used_gb": round(used, 4),
            "quota_gb": round(quota, 4),
            "projected_gb": round(projected, 4),
            "projected_ratio": round(ratio, 4),
        }


def evaluate_quota_governor(
    cu_remaining: float | None,
    estimated_cu: float,
    *,
    reserve_floor: float = 5.0,
    hard_zero_overage: bool = True,
) -> dict[str, Any]:
    """Module-level helper delegating to `QuotaGovernor`."""
    return QuotaGovernor(
        reserve_floor=reserve_floor,
        hard_zero_overage=hard_zero_overage,
    ).evaluate_quota_governor(cu_remaining, estimated_cu)


def check_drive_downgrade_guard(
    drive_used_gb: float,
    drive_quota_gb: float,
    *,
    planned_artifact_gb: float = 0.0,
    warn_ratio: float = 0.85,
) -> dict[str, Any]:
    """Module-level helper delegating to `DriveDowngradeGuard`."""
    return DriveDowngradeGuard(warn_ratio=warn_ratio).check_drive_downgrade_guard(
        drive_used_gb,
        drive_quota_gb,
        planned_artifact_gb=planned_artifact_gb,
    )


def build_colab_runner_plan(
    preset: str = "t4_eval",
    *,
    cu_remaining: float | None = None,
    duration_min: int = 30,
    drive_used_gb: float = 0.0,
    drive_quota_gb: float = 15.0,
    planned_artifact_gb: float = 0.25,
) -> dict[str, Any]:
    """Build a dry-run Colab execution plan gated by QuotaGovernor and DriveDowngradeGuard."""
    preset_cfg = COLAB_EXECUTION_PRESETS.get(preset)
    if preset_cfg is None:
        raise ValueError(
            f"Unknown Colab preset {preset!r}; expected one of {sorted(COLAB_EXECUTION_PRESETS)}."
        )
    bounded_min = max(1, min(int(duration_min), int(preset_cfg["max_duration_min"])))
    estimated_cu = (float(preset_cfg["cu_per_hour"]) * bounded_min) / 60.0
    quota_eval = evaluate_quota_governor(cu_remaining, estimated_cu)
    drive_eval = check_drive_downgrade_guard(
        drive_used_gb,
        drive_quota_gb,
        planned_artifact_gb=planned_artifact_gb,
    )
    allowed = bool(quota_eval["allowed"]) and bool(drive_eval["allowed"])
    return {
        "preset": preset_cfg["id"],
        "accelerator": preset_cfg["accelerator"],
        "duration_min": bounded_min,
        "estimated_cu": round(estimated_cu, 4),
        "requires_approval": bool(preset_cfg["requires_approval"]),
        "dry_run": True,
        "allowed": allowed,
        "quota_governor": quota_eval,
        "drive_guard": drive_eval,
    }


def validate_gateway_privacy_posture(config: Mapping[str, Any]) -> dict[str, Any]:
    """Audit an AI model gateway configuration for supply-chain, privacy, and budget hardening.

    Checks five deterministic invariants:
    1. Container image pinned by immutable SHA-256 digest (`@sha256:`).
    2. Zero prompt/response text persistence (`turn_off_message_logging=True`,
       `store_prompts_in_spend_logs=False`).
    3. Double-capped spend budgets (`master_budget_usd > 0`, sum of device key budgets <= master).
    4. Loopback-only local bind (`bind_host` is loopback, never wildcard `0.0.0.0`).
    5. Fail-closed `local` privacy alias (`local_fallbacks` empty so private data never spills to cloud).
    """
    violations: list[str] = []
    image_ref = str(config.get("image_ref", "")).strip()
    if "@sha256:" not in image_ref:
        violations.append("GATEWAY_UNPINNED_IMAGE: image_ref must pin an immutable @sha256: digest.")

    if config.get("turn_off_message_logging") is not True:
        violations.append("GATEWAY_MESSAGE_LOGGING_ENABLED: turn_off_message_logging must be True.")
    if config.get("store_prompts_in_spend_logs") is not False:
        violations.append(
            "GATEWAY_PROMPTS_IN_SPEND_LOGS: store_prompts_in_spend_logs must be False."
        )

    master_raw = config.get("master_budget_usd", 0.0)
    try:
        master_budget = float(master_raw)
    except (TypeError, ValueError):
        master_budget = 0.0
    if master_budget <= 0.0:
        violations.append("GATEWAY_MISSING_MASTER_BUDGET: master_budget_usd must be positive.")

    raw_devices = config.get("device_budgets_usd", {})
    device_sum = 0.0
    if isinstance(raw_devices, Mapping):
        for dev_name, dev_val in raw_devices.items():
            try:
                num = float(dev_val)
            except (TypeError, ValueError):
                violations.append(f"GATEWAY_INVALID_DEVICE_BUDGET: {dev_name!r} is non-numeric.")
                continue
            if num <= 0.0:
                violations.append(f"GATEWAY_NON_POSITIVE_DEVICE_BUDGET: {dev_name!r} <= 0.")
            device_sum += num
    if master_budget > 0.0 and device_sum > master_budget + 1e-9:
        violations.append(
            f"GATEWAY_DEVICE_BUDGET_OVERFLOW: device budgets sum ({device_sum:.2f}) exceeds master ({master_budget:.2f})."
        )

    bind_host = str(config.get("bind_host", DEFAULT_LOOPBACK_HOST)).strip()
    try:
        is_loopback = ipaddress.ip_address(bind_host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        violations.append(
            f"GATEWAY_NON_LOOPBACK_BIND: bind_host {bind_host!r} must resolve to a loopback address."
        )

    local_fallbacks = config.get("local_fallbacks", ())
    if isinstance(local_fallbacks, (list, tuple, set)) and len(local_fallbacks) > 0:
        violations.append(
            "GATEWAY_LOCAL_CLOUD_FALLBACK: local privacy alias must declare zero cloud fallbacks."
        )

    return {
        "passed": len(violations) == 0,
        "violations": violations,
        "image_digest_pinned": "@sha256:" in image_ref,
        "master_budget_usd": round(master_budget, 2),
        "device_budgets_sum_usd": round(device_sum, 2),
        "loopback_bound": is_loopback,
    }


__all__ = [
    "COLAB_EXECUTION_PRESETS",
    "DEFAULT_CONTAINER_PROFILES",
    "LOCAL_GPU_VRAM_BUDGET_MB",
    "MAX_CONCURRENT_CONTAINERS",
    "MAX_CONCURRENT_RAM_MB",
    "MX350_SAFE_VRAM_CEILING_GB",
    "MX350_VRAM_GUARD_GB",
    "DriveDowngradeGuard",
    "QuotaGovernor",
    "build_colab_runner_plan",
    "check_drive_downgrade_guard",
    "detect_container_engine",
    "evaluate_quota_governor",
    "load_container_profiles",
    "probe_colab_gcloud",
    "probe_compute_status",
    "probe_container_status",
    "probe_local_gpu",
    "route_compute",
    "validate_gateway_privacy_posture",
]
