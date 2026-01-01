---
type: How-To
title: "TQR Multi-Machine Profiles, Private PackGateway & Compute/Container Guide"
description: "Operational guide for TQR v2.3.0 covering home vs work multi-machine profiles, opaque PackGateway context codecs, standalone ext4 FTS5 vault mounts, CPU/GPU/Ollama/Colab compute routing, Docker/WSL2 containers, and zero-coupling OSS runtime plugins."
tags: [tqr, profiles, gateway, compute, containers, plugins, v2.3.0]
status: draft
generated: { by: "agent:docs-reporter", at: "2026-12-25T22:55:00Z" }
verified: []
stale_after: "2027-06-25"
ccm_layer: umbrella-docs
tqr_version: "2.3.0"
---

# Multi-Machine Profiles, Private PackGateway & Compute/Container Guide

*Diataxis register: How-To Operational Manual and Reference (`v2.3.0`).*

Running an AI agent harness across a personal workstation, a corporate work laptop, and cloud compute nodes fails when private domain packs, local cold archives, or GPU-heavy workloads leak across machine boundaries. TQR `v2.3.0` solves this with named multi-machine profiles (`home-private` vs `work-clean`), an opaque `PackGateway` (`register_context_codecs`), standalone `ext4` FTS5 vault mounts (`mode=ro&immutable=1`), hardware-aware compute routing, and containerized execution profiles.

---

## 1. Multi-Machine Profiles (`home-private` vs `work-clean`)

TQR `v2.3.0` expands `~/.config/<slug>/profiles/` to five declarative profiles so the same 26 public repositories deploy cleanly on both personal and work machines without cross-contamination:

| Profile | Mode | Private Tier Loaded? | Gateway Codecs | Primary Use Case |
| :--- | :--- | :---: | :---: | :--- |
| **`default`** | `modular` | Yes (if present locally) | Dynamic via `PackGateway` | Standard local workstation with all attached packs |
| **`home-private`** | `modular` | Yes (all local private packs) | Full private codecs enabled | Personal workstation with local private domains and cold vaults |
| **`work-clean`** | `modular` | **No** (`tier="private"` excluded) | Public/core codecs only | Work or shared machine; zero private packs, zero private skills/rules |
| **`minimal`** | `modular` | **No** (`tier="private"` excluded) | Core only | Lightweight CI runners and constrained environments |
| **`legacy-ai`** | `legacy-ai` | Legacy bridge (`mode=ro`) | N/A (`<bind_host>:8001`) | Side-by-side read-only access to preserved legacy `~/.ai` |

Switch or install with a specific profile without touching any Git repository:

```bash
# Preview headless installation for a clean work machine (excludes all private packs)
tqr install --non-interactive --profile work-clean --preset recommended --no-modify-path --dry-run --json
tqr install --non-interactive --profile work-clean --preset recommended --no-modify-path --yes

# Preview upgrading an existing home workstation with private packs and live host sync
tqr update --profile home-private --dry-run --json
tqr update --profile home-private --apply --with-live-hosts --json

# Switch profile at runtime and inspect effective configuration
tqr os switch-profile work-clean --dry-run
tqr config validate --json
```

---

## 2. Opaque `PackGateway` & `register_context_codecs` (Part of the 24 `@hookspec` Bus)

Public repositories (`tqr-core`, `tqr-genesis`, `tqr-maintenance`, `batteries/*`, `public/*`) must never import, name, or hardcode private domain codecs or plugin names. Within the `24` `@hookspec` microkernel bus, TQR `v2.3.0` provides `register_context_codecs` paired with an opaque `PackGateway` (`tqr.sdk`), alongside `register_workbench_assets`, `register_audit_extensions`, `register_plugin_lifecycle`, `register_monitored_services`, and `register_evolution_policies`:

```mermaid
flowchart LR
  Core["tqr-core (Public MIT)\nOpaque PackGateway\nregister_context_codecs"] -->|"work-clean / minimal\n0 private packs"| Fallback["Core Codecs Only\n(QUIPU 2.1, QLOOM 2.0, TOON, OKF)"]
  Core -->|"home-private / default\nDynamic Discovery"| Private["Private Quarantined Pack\n(0 remotes, local packs.lock)"]
  Private -->|"Registers ContextCodecSpec"| Core
```

* **Zero Public Coupling:** `tqr-core` discovers codecs dynamically at runtime from `active` packs in `packs.lock`. When running under `work-clean` or `minimal`, private packs are skipped cleanly with zero import errors.
* **Protocol Parity:** Core ships full `QUIPU/2.1` (`QLAW_01..12` and OpenAPI 3.1 / JSON Schema 2020-12 projection), `QLOOM/2.0` (6-plane sealing + `L4..L0` progressive projections), `TOON` (`encode_toon`/`decode_toon`), and `OKF` (`AIX-F` trust hashing).
* **Gateway Introspection:** Inspect registered codecs and gateway bindings via `GET /api/v1/os/gateway` on `<bind_host>:8010/os` or `tqr doctor --json`.

---

## 3. Standalone `ext4` FTS5 Vaults & Read-Only Cold Archives

All runtime SQLite and FTS5 databases live as standalone `ext4` files inside `~/.local/share/<slug>/indexes/` (zero symlinks into legacy `~/.ai/`, zero `-wal`/`-shm` sidecars in read-only vaults), mounted strictly with `mode=ro&immutable=1` by `VaultMountService`.

* **Drop-in Vault Configuration:** Place custom mounts in `~/.config/<slug>/conf.d/20-vaults.toml` (merged alphabetically alongside `conf.d/*vault*.toml`, with standalone `indexes_dir` taking precedence).
* **Cold Archive Isolation:** Large binary or document archives on `/mnt/<drive>` (WSL2) remain read-only cold targets; only their standalone FTS5 catalog index lives on native `ext4` for fast sub-millisecond queries via `/api/v1/vaults/search`.

```bash
# Inspect active read-only vault mounts and query across all mounted FTS5 corpora
tqr vault status --json
curl -sS "http://<bind_host>:8010/api/v1/vaults"
```

---

## 4. Compute Router (CPU / Local GPU / Ollama / Colab) & Containers

TQR `v2.3.0` adds `src/tqr/bridges/compute.py` and `tqr-core/infrastructure/` so agents route inference and heavy workloads safely within hardware limits:

### 4.1 Hardware-Aware Compute Routing (`tqr compute`)

| Target | Guardrail | Behavior |
| :--- | :--- | :--- |
| **Local CPU** | Default fallback | Executes lightweight tokenization, pure-safe Rust `tqr-core-rs` search/PPR, and FTS5 queries locally |
| **Local GPU (`<= 2 GB` VRAM)** | MX350 OOM CPU-first guard | Rejects oversized local model loads on `<= 2 GB` VRAM GPUs and routes safely to CPU or sidecar |
| **Ollama Sidecar** | `ollama-gpu` probe | Routes local LLM tasks to the detected Ollama endpoint when healthy |
| **Google Colab (`gcloud`)** | CU zero-overage & privacy guard | Blocks private/PII payloads from remote cloud compute; enforces compute-unit budget ceilings |

```bash
tqr compute status --json
tqr compute route --task embeddings --privacy public --json
curl -sS "http://<bind_host>:8010/api/v1/os/compute"
```

### 4.2 Docker & WSL2 Container Profiles (`tqr container`)

White-labeled container definitions live in `tqr-core/infrastructure/{Dockerfile,compose.yaml,wsl_containers.toml}`:

```bash
tqr container status --json
tqr container profiles --json
curl -sS "http://<bind_host>:8010/api/v1/os/containers"
```

---

## 5. Attaching Standalone OSS Runtime Plugins

Keep standalone open-source repositories outside `~/src/tqr/` untouched (`git status --porcelain` clean) while exposing their CLI, MCP tools (`<safe_id>_mcp`), and skills through `tqr-maintenance plugins`:

```bash
# Discover and attach standalone OSS tools as zero-coupling sidecars
tqr-maintenance plugins discover --json
tqr-maintenance plugins attach ~/src/projects/oss/git-cortex --apply --json
tqr-maintenance plugins attach ~/src/projects/oss/pause-effect --apply --json
tqr-maintenance plugins attach ~/src/projects/oss/rostra --apply --json
tqr-maintenance plugins attach ~/src/projects/oss/roster-engine --apply --json
tqr-maintenance plugins attach ~/src/projects/oss/taxis --apply --json

# Refresh live host projections within the <20,000-token agy customization budget
tqr update --apply --with-live-hosts --json
```

Read [CONFIGURATION_AND_PROFILES.md](CONFIGURATION_AND_PROFILES.md) for full `config.toml` and `packs.lock` schemas, and [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md) for `suspend`, `resume`, `ignore`, and `upgrade` workflows.
