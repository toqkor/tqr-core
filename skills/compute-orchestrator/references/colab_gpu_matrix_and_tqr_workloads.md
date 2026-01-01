---
type: Reference
title: "Google Colab GPU/TPU Matrix & TQR Workload Upgrade Guide"
description: "Decision matrix for local <=2 GiB GPUs vs remote Google Colab GPUs/TPUs, CU burn estimates, CLI vs MCP channel guide, ToS rules, and reusable TQR GPU workloads."
tags: [tqr, colab, gpu, tpu, mx350, compute-orchestrator, reference]
status: stable
---

# Google Colab GPU/TPU Matrix & TQR Workload Guide

## 1. Google AI Ultra Economics & Session Hygiene
- **Quota:** `2,000` Compute Units (CU) / month replenishment under standard Ultra allocations.
- **Golden Rule:** At `T4 ~1.48 CU/h`, `2,000 CU/mo` buys **~1,350 GPU-hours/month** of T4 or **~200 GPU-hours/month** of A100. Always prefer **ephemeral `colab run`** (auto `new + exec + stop`) over leaving persistent sessions idle.
- **Session Leak Audit:** If Colab shows multiple active sessions (for example, `3 active sessions` burning `~1.48 CU/h` each), inspect and stop unused VMs:
  ```bash
  $HOME/.local/bin/colab sessions
  $HOME/.local/bin/colab stop -s <name>
  ```

## 2. Full Hardware & CU Burn-Rate Matrix

| Tier | Flag | VRAM / Shape | Arch / Precision | Est. CU/h | Best For |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `CPU-FIRST` | `--` | 3 WSL2 cores | x86_64 CPU | `0.00` | Rust kernels, FTS5, `pytest`, `ruff`, `orthography`, 1 non-OCR PDF |
| `GPU-MX350-BATCH` | `--` | `2 GiB` (`<=1.2` usable) | Pascal `sm_61` (`cuda_v12`) | `0.00` | `nomic-embed-text` (`<=2k`), `whisper-small-q5` (`<=10m`), PII/air-gapped |
| `AGY-CLOUD` | `--` | Cloud LLM | Frontier reasoning models | `0.00` | Interactive coding, planning, architecture |
| `COLAB-GPU-T4` | `--gpu T4` | `15 GiB` | Turing `sm_75` | `~1.48` | **Default workhorse:** Docling GPU OCR, `large-v3-turbo` STT, CUDA 12 tests |
| `COLAB-GPU-L4` | `--gpu L4` | `22.5 GiB` | Ada `sm_89` (`bf16`/`FP8`) | `~4.20` | `BAAI/bge-m3` + reranker, `LongMemEval`, `7B-14B` eval sweeps |
| `COLAB-GPU-G4` | `--gpu G4` | `~24 GiB` | Blackwell (`bf16`/`FP8`/`FP4`) | `~5.50` | Modern `vLLM`/`SGLang` inference, multimodal vision |
| `COLAB-GPU-A100` | `--gpu A100 [--high-mem]` | `40/80 GiB` HBM2e | Ampere `sm_80` | `~10.00` | QLoRA/LoRA fine-tuning, `5.4M` FAISS-GPU, Monte Carlo simulations |
| `COLAB-GPU-H100` | `--gpu H100` | `80 GiB` HBM3 | Hopper `sm_90` | `~18.00` | `70B+` sweeps, heavy FP8 training/inference |
| `COLAB-TPU-V5E1` | `--tpu v5e1` | `16 GiB` | TPU v5e-1 (XLA) | `~3.50` | Cost-efficient JAX/Flax/XLA batch jobs |
| `COLAB-TPU-V6E1` | `--tpu v6e1` | `32 GiB` | TPU v6e-1 Trillium | `~5.80` | JAX/Flax/XLA/Pallas large tensor simulations |

*Rates are planning estimates; exact rates vary dynamically by Google Colab backend load and `--high-mem` shape.*

## 3. When to Choose Local MX350 vs `colab` CLI vs `colab-mcp`

| Criterion | Local MX350 (`0 CU/h`) | `colab` CLI (`colab run`) | `colab-mcp` (Browser Bridge) |
| :--- | :--- | :--- | :--- |
| **VRAM needed** | `<= 1.2 GiB` | `1.2..80 GiB` | `1.2..80 GiB` (manual UI pick) |
| **Data sensitivity** | PII / air-gapped / secrets | Non-PII / redacted / public | Non-PII / redacted / public |
| **Latency tolerance** | Instant / local batches | `~15-25s` VM spin-up | Interactive notebook session |
| **Automation** | Fully automated | **Best for agents & CI** | Best for visual plots/exploration |
| **Auto-cleanup** | Local eviction | **Automatic** (`colab run`) | Manual Disconnect / Delete runtime |

## 4. Concrete TQR GPU Workload Presets

| TQR Workload / Corpus | Local Limit Hit | Preset & Tier | Companion Script |
| :--- | :--- | :--- | :--- |
| **Docling OCR & Scanned PDFs** (`science`, `linguistics`, and `quality` PDF archives) | Forced CPU `do_ocr=False`; `pytesseract` `>8.5 min` on large image batches | `t4_eval` (`T4`, `~1.48-1.85 CU/h`) | `scripts/colab_workloads/docling_ocr_batch.py --input-dir /content/in --output-dir /content/out --bootstrap-deps` |
| **Dense Embeddings & Cross-Encoder Reranking** (Knowledge Palace & FTS5 `science`, `linguistics`, `quality`, and `analytics` corpora) | Local `<=2 GiB` GPU stalls `25+ min` on large corpora | `l4_train` (`L4`, `~4.20-4.82 CU/h`) | `scripts/colab_workloads/corpus_embed_rerank.py --input-jsonl /content/corpus.jsonl --output-npz /content/vec.npz --bootstrap-deps` |
| **Audio/Video Batch STT** (multilingual lectures & technical archives) | Local GPU capped at `whisper-small-q5` | `t4_eval` (`T4`, `~1.48-1.85 CU/h`) | `scripts/colab_workloads/whisper_batch_stt.py --input /content/audio --output-jsonl /content/transcript.jsonl --bootstrap-deps` |
| **Monte Carlo & Numerical Simulations** (high-path stochastic, Taguchi, and FEA sweeps) | 6 GB WSL2 swap & 30s timeouts | `a100_batch` (`A100`, `~10.0-13.08 CU/h`) | `scripts/colab_workloads/benchmark_monte_carlo.py --paths 250000 --steps 252` |
| **Environment Probe** (verify remote GPU, bf16, VRAM, and disk before big runs) | `--` | `t4_eval` (`T4`, `~1.48 CU/h`) | `scripts/colab_workloads/gpu_probe.py` |

## 5. Plan-Elastic Zero-Overage Rules (`Ultra <-> Pro <-> Free`)
- **Hard `$0` Overage Guarantee:** `PreToolUse` blocks unapproved billable cloud provisioning and requires `QuotaGovernor` pre-flight validation.
- **Colab CU Reserve Floor:** When `projected_remaining < reserve_floor` (or `cu_remaining` is unknown under strict zero-overage), `QuotaGovernor` blocks paid remote GPUs and falls back to `local-cpu`.
- **DriveDowngradeGuard (Storage Quota Protection):** `DriveDowngradeGuard` warns at `>= 85%` projected Drive usage and blocks at `>= 98%` so artifact exports never lock storage accounts.

## 6. Colab ToS v6 & Sovereignty Checklist
- **Allowed:** ML/DL training & inference, OCR, embeddings, evaluation benchmarks, scientific simulations, and data processing on public/redacted data.
- **Forbidden:** Cryptocurrency mining, public proxy/tunnel abuse (`ngrok`, `frpc`, `ssh -R`), password cracking, or automated abuse.
- **Sovereignty Gate:** `privacy_level` in `{"private", "secret", "restricted"}` or paths matching `secrets/`, `credentials.env`, `.env`, or `private/` never leave the local machine.

## 7. Primary Sources
- Google Colab Terms of Service v6: `https://research.google.com/colaboratory/tos_v6.html`
- Google Colab FAQ: `https://research.google.com/colaboratory/faq.html`
- Google Colab CLI: `https://github.com/googlecolab/google-colab-cli`
- Google Colab MCP Server: `https://github.com/googlecolab/colab-mcp`
