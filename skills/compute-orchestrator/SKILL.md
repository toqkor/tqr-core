---
name: compute-orchestrator
description: Hardware-aware CPU-first, local GPU (<= 2.0 GB VRAM), and zero-overage Colab CU compute routing skill.
---

# Compute Orchestrator

Route workloads deterministically across CPU, local GPU/Ollama sidecar, disposable containers, and remote Google Colab (`gcloud` / `colab-mcp`) without VRAM OOMs or Compute Unit (CU) overages.

## Core Guards

1. **Local GPU OOM Guard (`MX350_VRAM_GUARD_GB = 2.0`)**:
   - Local GPUs with `<= 2.0 GB` VRAM (e.g. MX350) are restricted to CPU-first routing for heavy workloads (`train`, `fine_tune`, `llm_large`, `embeddings_large`, `batch_gpu`).
   - Only `embed_small`, `llm_small`, `ollama`, and `inference_small` may target the local loopback Ollama sidecar (`<bind_host>:11434`).
2. **Container Concurrency Guard**:
   - Cap concurrent sandboxes to `MAX_CONCURRENT_CONTAINERS = 2` and `MAX_CONCURRENT_RAM_MB = 2300`.
3. **Colab Quota Governor (`QuotaGovernor`)**:
   - Use `evaluate_quota_governor(cu_remaining, estimated_cu, reserve_floor=5.0, hard_zero_overage=True)`.
   - Blocks remote execution when `cu_remaining` is unknown (`None`) or projected CU drops below `reserve_floor`.
4. **Drive Downgrade Guard (`DriveDowngradeGuard`)**:
   - Use `check_drive_downgrade_guard(drive_used_gb, drive_quota_gb, planned_artifact_gb=...)`.
   - Warns at `>= 85%` projected quota and blocks at `>= 98%` to prevent storage tier lockouts.

## Presets & Dry-Run Planning

Available `COLAB_EXECUTION_PRESETS`:
- `cpu_light`: `none`, `0.07 CU/hr`, max `120 min`
- `t4_eval`: `nvidia-tesla-t4` (16 GB), `1.85 CU/hr`, max `90 min`
- `l4_train`: `nvidia-l4` (24 GB), `4.82 CU/hr`, max `60 min`
- `a100_batch`: `nvidia-tesla-a100` (40 GB), `13.08 CU/hr`, max `45 min`

Build a gated dry-run plan via `tqr.bridges.compute.build_colab_runner_plan(preset, cu_remaining=..., duration_min=..., drive_used_gb=..., drive_quota_gb=...)` before launching any remote job.

## Companion Reference & Colab Workload Scripts

- Hardware & CU decision matrix: `references/colab_gpu_matrix_and_tqr_workloads.md`
- Remote GPU environment probe: `scripts/colab_workloads/gpu_probe.py`
- Batch Docling GPU OCR runner: `scripts/colab_workloads/docling_ocr_batch.py`
- Dense corpus embedding runner: `scripts/colab_workloads/corpus_embed_rerank.py`
- Batch Whisper STT runner: `scripts/colab_workloads/whisper_batch_stt.py`
- Vectorized CUDA Monte Carlo benchmark: `scripts/colab_workloads/benchmark_monte_carlo.py`
