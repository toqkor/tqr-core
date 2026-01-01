# TQR GitHub Publication Topology (`https://github.com/toqkor`)

*Diataxis register: Architecture Reference and Publication Governance (`v2.3.0`).*

The TQR ecosystem separates local clean-room engineering from outbound GitHub publication through a **3-tier visibility architecture** rooted at `https://github.com/toqkor`. Every exported repository stays outside the local umbrella parent (`~/src/tqr/`, where `git_monorepo = false`), carries deterministic commit history (`main` branch, `v2.3.0` tag), and clears strict five-layer publication gates before any remote push occurs.

---

## When NOT to Export or Push Directly

* **Do not push directly from live `~/src/tqr/*` working trees:** Local workspaces hold untracked scratch artifacts, local remotes, or machine state. Always stage outbound releases through `tqr-maintenance github-export --owner toqkor`.
* **Do not publish `tqr-genesis` or `tqr-maintenance` as `--public`:** Both engines remain clean-room verified locally, yet publish to GitHub strictly as `--private` repositories (`toqkor/tqr-genesis` and `toqkor/tqr-maintenance`).
* **Do not add `tqr-packs/private/*` or Flat-XDG state to any export:** All 10 quarantined private packs, `0600` secrets, SQLite WAL databases, FTS5 vaults, and immutable `~/.ai` (`AC-19`) remain strictly local with `0` GitHub remotes.

---

## 1. Three-Tier Visibility Architecture

[WORKSPACE.toml](../WORKSPACE.toml) defines `topology = "4-repo-split-visibility"` under `organization = "toqkor"` (`organization_url = "https://github.com/toqkor"`), exporting four standalone repositories while quarantining ten private packs locally:

```mermaid
flowchart TD
    subgraph local_umb["Local Source Umbrella (~/src/tqr - git_monorepo=false, 36 Repos)"]
        c_src["tqr-core (67 Python Modules + Pure-Safe Rust tqr-core-rs + ci/)"]
        p_bat["tqr-packs/batteries/ (12 Starter Batteries, Zero Binary Fonts)"]
        p_pub["tqr-packs/public/ (11 Public Domain Packs + Anonymized EXP-* / EXP-138.md)"]
        p_cat["tqr-packs/catalog.toml + packs-public-fleet.factory.yaml"]
        g_src["tqr-genesis (Bare-Stdlib Genome Compiler + ConformanceBench v2)"]
        m_src["tqr-maintenance (Intake + 8-Vector Drift/Heal + SemVer + Export)"]
        priv10["tqr-packs/private/* (10 Quarantined Private Packs, allow_public_release=false)"]
        xdg["Flat-XDG Local State (~/.config/tqr/secrets 0600, SQLite WAL DBs, FTS5 Vaults, AC-19 ~/.ai)"]
    end

    subgraph export_gate["Clean Export & Enterprise Governance Gate"]
        exp["tqr-maintenance github-export --owner toqkor (--dry-run default)"]
        audit["5-Layer publish_audit.py --strict + ci/run_ci_drift_gate.py"]
        door["battery-enterprise-hub ONE_WAY_DOOR Gate (author != verifier + Human Sign-Off)"]
        exp --> audit --> door
    end

    subgraph gh_pub["GitHub Public Tier (--public, MIT, https://github.com/toqkor)"]
        gh_core["toqkor/tqr-core (--public, MIT)"]
        gh_packs["toqkor/tqr-packs (--public, MIT, Zero private/ Packs)"]
    end

    subgraph gh_priv["GitHub Private Tier (--private, https://github.com/toqkor)"]
        gh_gen["toqkor/tqr-genesis (--private)"]
        gh_maint["toqkor/tqr-maintenance (--private)"]
    end

    subgraph local_only["Strictly Local-Only Tier (0 Remotes, Hard-Blocked from Egress)"]
        q_lock["Quarantined Locally (10 Private Packs + Secrets + WAL DBs + Immutable ~/.ai)"]
    end

    c_src --> exp
    p_bat --> exp
    p_pub --> exp
    p_cat --> exp
    g_src --> exp
    m_src --> exp

    door -->|"--public"| gh_core
    door -->|"--public"| gh_packs
    door -->|"--private"| gh_gen
    door -->|"--private"| gh_maint

    priv10 -->|"Blocked by PUBLISH_ALLOWLIST + SHA-256 Digests"| q_lock
    xdg -->|"Never Exported or Committed"| q_lock
```

### 1.1 Tier Summary Matrix (`https://github.com/toqkor`)

| Visibility Tier | GitHub Target / Scope | CLI Flag / License | Included Components | Strictly Excluded |
| :--- | :--- | :---: | :--- | :--- |
| **Tier A: GitHub Public** | `https://github.com/toqkor/tqr-core` | `--public` (`MIT`) | `67` Python modules (`66` `.py` + `py.typed`) in zero-plugin-knowledge microkernel, crate-wide `#![forbid(unsafe_code)]` Rust binary `tqr-core-rs --serve-stdio` (`12` opcodes, `0` FFI), `docs/ecosystem/` umbrella docs, `ci/run_ci_drift_gate.py`, `ci/_gate_common.py`, `.github/workflows/tqr-core-ci.yml` | Hardcoded battery/pack literals, private digests, `.so`/`.dylib` artifacts, local runtime DBs |
| **Tier A: GitHub Public** | `https://github.com/toqkor/tqr-packs` | `--public` (`MIT`) | `catalog.toml`, `packs-public-fleet.factory.yaml`, `12` Starter Batteries (`batteries/battery-*` with zero binary fonts), `11` Public Domain Packs (`public/*`, including anonymized `EXP-*` cards such as `EXP-138.md`), `.github/workflows/tqr-public-pack-ci.yml` | All `private/*` packs, `packs-private-fleet.factory.yaml`, personal paths, raw secrets |
| **Tier B: GitHub Private** | `https://github.com/toqkor/tqr-genesis` | `--private` | Bare-stdlib (`0` runtime deps) Spec-as-Source compiler (`compile_genome.py`), `5` AST `genome/*.json` lockfiles, `specs/00..08`, dual-mode `ConformanceBench v2`, `.github/workflows/tqr-genesis-drift-ci.yml` | Public `--public` remote exposure, private pack secrets, local WAL DBs |
| **Tier B: GitHub Private** | `https://github.com/toqkor/tqr-maintenance` | `--private` | Single front-door intake router, 8-vector drift/heal engine, SemVer co-evolution wave planner, `service:ecosystem-drift` & `service:evolution-homeostasis`, lossless `agy` cutover, external sidecar plugin onboarder, `export portable`, `github-export`, `.github/workflows/tqr-public-pack-ci.yml` | Public `--public` remote exposure, private pack sources, local secrets |
| **Tier C: Strictly Local-Only** | Machine-local only (`0` GitHub remotes) | Quarantined (`0` pushes) | All `10` `tqr-packs/private/*` domain packs (`allow_public_release = false`, `private_quarantined = true`), Flat-XDG `secrets/*.env` (`0600`), SQLite WAL DBs (`control_plane.sqlite3`, `observability/{logs,audit,monitoring,evolution}.sqlite3`), Read-Only FTS5 vaults (`indexes/`, `vaults/kaizen/`), and immutable `~/.ai` (`AC-19`) | Any Git remote, `PUBLISH_ALLOWLIST.toml`, `tqr-packs` export, `work-clean` / `minimal` profile activation |

---

## 2. Clean Flagship Export Workflow (`tqr-maintenance github-export`)

`tqr_maintenance.github_flagship.export_flagship_github_repos()` (invoked via `tqr-maintenance github-export` or `tqr export github`) builds all four clean repositories offline (`network_actions = 0`) with deterministic author/committer timestamps and GPG signing disabled in the staging clone.

* **Default Owner & Split Visibility:** Both `github-export` and `tqr export github` default `--owner` to `toqkor` (`DEFAULT_GITHUB_OWNER = "toqkor"`). `DEFAULT_REPO_VISIBILITIES` enforces `public` for `tqr-core` and `tqr-packs`, and `private` for `tqr-genesis` and `tqr-maintenance`.
* **Stale Legacy Cleanup:** When `--apply` runs, any stale legacy `tqr/` staging directory inside `--output-dir` is removed before exporting `tqr-core`, `tqr-genesis`, `tqr-maintenance`, and `tqr-packs`.
* **Manifest & Runbook Output:** A verified `--apply --verify` run emits `EXPORT_MANIFEST.json` (recording `"owner": "toqkor"`, deterministic Git commit SHAs, `remotes: 0`, per-repo `"visibility"`, and strict audit results) plus executable `PUSH_RUNBOOK.sh` configured with `GITHUB_OWNER="toqkor"` and exact `--public` / `--private` flags per repository.

```bash
# 1. Preview the 4-repo split-visibility export plan (dry-run default, 0 disk writes, 0 network calls)
tqr-maintenance github-export --owner toqkor --output-dir /tmp/tqr-github-flagship --json
tqr export github --owner toqkor --output-dir /tmp/tqr-github-flagship --json

# 2. Materialize clean standalone Git repos and verify all 4 exports with strict publish-audit
tqr-maintenance github-export \
  --owner toqkor \
  --output-dir /tmp/tqr-github-flagship \
  --version 2.3.0 \
  --apply \
  --verify \
  --json
```

---

## 3. Enterprise Hub `ONE_WAY_DOOR` Governance (`battery-enterprise-hub`)

Creating public repositories on GitHub, pushing release tags, and publishing open-source artifacts are irreversible external side effects. Under `battery-enterprise-hub` governance rules:

1. **Explicit `ONE_WAY_DOOR` Classification:** `github-export` never executes `gh repo create` or `git push` automatically (`network_actions = 0`). Pushing `PUSH_RUNBOOK.sh` to `https://github.com/toqkor` is a `ONE_WAY_DOOR` transition requiring `WAITING_HUMAN` (`human_approved=True`) sign-off after all automated gates pass.
2. **Independent `author != verifier` Separation:** The QA and Security Firewall verification pass runs under an independent verifier identity (`author != verifier`) prior to operator sign-off, validating `EXPORT_MANIFEST.json`, `PUSH_RUNBOOK.sh` `--public`/`--private` flags, `PUBLISH_ALLOWLIST.toml`, and `PUBLISH_RECEIPT.json`.
3. **Quarantine Invariant:** Any presence of `tqr-packs/private/*`, `packs-private-fleet.factory.yaml`, raw credentials, binary SQLite/font leaks, or Cyrillic bytes halts clearance immediately with non-zero exit status.

---

## 4. Mandatory Verification Gates

Run every verification gate below before approving the `ONE_WAY_DOOR` push runbook:

```bash
# 1. Strict 5-layer firewall audit on umbrella docs and all 26 clean-room repositories
tqr publish-audit --strict --no-require-allowlist ~/src/tqr/docs --json
python3 ~/src/tqr/ci/run_ci_drift_gate.py --json

# 2. 4-Regime Runtime Ecosystem Composition Matrix (bare core, 1-by-1 isolation, work-clean public fleet, full runtime)
python3 ~/src/tqr/ci/run_ecosystem_matrix_gate.py --json

# 3. Verify exported tqr-core, tqr-packs, tqr-genesis, and tqr-maintenance bundles in staging
tqr publish-audit --strict --require-allowlist --require-receipt /tmp/tqr-github-flagship/tqr-core --json
tqr publish-audit --strict --require-allowlist --require-receipt /tmp/tqr-github-flagship/tqr-genesis --json
tqr publish-audit --strict --require-allowlist --require-receipt /tmp/tqr-github-flagship/tqr-maintenance --json
```

Confirm `"passed": true` and `"findings_count": 0` across all exported targets, `"all_audits_passed": true` in `EXPORT_MANIFEST.json`, and `0` private directories inside `/tmp/tqr-github-flagship/tqr-packs` before running `PUSH_RUNBOOK.sh`.

---

## Related Guides

* [WORKSPACE.toml](../WORKSPACE.toml): Umbrella repository registry and `[github]` `4-repo-split-visibility` manifest
* [ECOSYSTEM_OVERVIEW.md](ECOSYSTEM_OVERVIEW.md): Five-tier architecture, `BrandProfile`, and `harness-pack/v1.1` overview
* [ARCHITECTURE_ATLAS.md](ARCHITECTURE_ATLAS.md): Full visual architecture atlas (`19` Mermaid diagrams)
* [ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md](ECOSYSTEM_MAINTENANCE_AND_EVOLUTION_GUIDE.md): Intake routing, 8-vector drift/heal, SemVer waves, and clean exports
