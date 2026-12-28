# TQR GitHub Publication Topology (`https://github.com/toqkor`)

The TQR ecosystem separates local clean-room engineering from outbound GitHub publication through a **3-tier visibility architecture** rooted at `https://github.com/toqkor`. Every exported repository stays outside the local umbrella parent (`~/src/tqr/`, where `git_monorepo = false`). Each export carries deterministic commit history (`main` branch, `v2.5.0` tags) and clears strict five-layer publication gates before any remote push occurs.

---

## When NOT to Export or Push Directly

* **Do not push directly from live `~/src/tqr/*` working trees:** Local workspaces hold untracked scratch artifacts, local remotes, or machine state. Always stage outbound releases through `tqr-maintenance github-export --owner toqkor`.
* **Do not publish `tqr-genesis` or `tqr-maintenance` as `--public`:** Both engines pass clean-room verification locally, yet publish to GitHub strictly as `--private` repositories (`toqkor/tqr-genesis` and `toqkor/tqr-maintenance`).
* **Do not add `tqr-packs/private/*` or quarantined private batteries to any export:** Quarantined packs (`private_quarantined = true`, `allow_public_release = false`), `0600` secrets, SQLite WAL databases, FTS5 vaults, and immutable `~/.ai` (`AC-19`) stay strictly local with `0` GitHub remotes.

---

## 1. Three-Tier Visibility Architecture

[WORKSPACE.toml](../WORKSPACE.toml) defines `topology = "4-repo-split-visibility"` under `organization = "toqkor"` (`organization_url = "https://github.com/toqkor"`), exporting four standalone repositories while quarantining eleven private packs locally:

```mermaid
flowchart TD
    subgraph local_umb["Local Source Umbrella (~/src/tqr - git_monorepo=false, 37 Repos)"]
        c_src["tqr-core (67 Python Modules + Pure-Safe Rust tqr-core-rs + ci/)"]
        p_bat["tqr-packs/batteries/ (12 Starter Batteries: 9x v2.5.0 + 1x v2.4.0 + 2x v2.3.0, Zero Binary Fonts)"]
        p_pub["tqr-packs/public/ (11 Public Domain Packs + directives, Zero Experience Cards)"]
        p_cat["tqr-packs/catalog.toml + packs-public-fleet.factory.yaml"]
        g_src["tqr-genesis (Bare-Stdlib Genome Compiler + ConformanceBench v2)"]
        m_src["tqr-maintenance (Intake + 8-Vector Drift/Heal + SemVer + Export)"]
        priv11["tqr-packs/private/* (11 Quarantined Private Packs incl. okf & experiences/, allow_public_release=false)"]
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
        q_lock["Quarantined Locally (11 Private Packs + Experiences + Secrets + WAL DBs + Immutable ~/.ai)"]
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

    priv11 -->|"Blocked by PUBLISH_ALLOWLIST + SHA-256 Digests"| q_lock
    xdg -->|"Never Exported or Committed"| q_lock
```

### 1.1 Tier Summary Matrix (`https://github.com/toqkor`)

| Visibility Tier | GitHub Target / Scope | CLI Flag / License | Included Components | Strictly Excluded |
| :--- | :--- | :---: | :--- | :--- |
| **Tier A: GitHub Public** | `https://github.com/toqkor/tqr-core` | `--public` (`MIT`) | `67` Python modules, `tqr-core-rs --serve-stdio` (`#![forbid(unsafe_code)]`, `0` `cdylib`/`C-ABI`), `docs/`, `ci/`, `tqr-core-ci.yml` | Hardcoded plugins, private digests, `.so`/`.dylib` artifacts, local DBs |
| **Tier A: GitHub Public** | `https://github.com/toqkor/tqr-packs` | `--public` (`MIT`) | `catalog.toml`, `packs-public-fleet.factory.yaml`, `12` batteries (`9` `v2.5.0`, `1` `v2.4.0`, `2` `v2.3.0`), `12` public packs (`6` `v2.5.0`, `6` `v2.3.0`), `tqr-public-pack-ci.yml` | All `private/*` packs, `packs-private-fleet.factory.yaml`, personal paths, secrets |
| **Tier B: GitHub Private** | `https://github.com/toqkor/tqr-genesis` | `--private` | Bare-stdlib `compile_genome.py`, `5` AST `genome/*.json` files, `specs/00..08`, `ConformanceBench v2`, drift CI | Public `--public` remote exposure, private pack secrets, local WAL DBs |
| **Tier B: GitHub Private** | `https://github.com/toqkor/tqr-maintenance` | `--private` | Intake router, 8-vector drift/heal, SemVer waves, `agy` cutover, external plugins, `export portable`, `github-export` | Public `--public` remote exposure, private pack sources, local secrets |
| **Tier C: Local-Only** | Machine-local (`0` GitHub remotes) | Quarantined (`0` pushes) | `10` `private/*` packs, quarantined private batteries, `0600` secrets, WAL DBs, FTS5 vaults, immutable `~/.ai` (`AC-19`) | Any Git remote, `PUBLISH_ALLOWLIST.toml`, `tqr-packs` export, `work-clean` profile |

---

## 2. Clean Flagship Export Workflow (`tqr-maintenance github-export`)

`tqr_maintenance.github_flagship.export_flagship_github_repos()` runs via `tqr-maintenance github-export` or `tqr export github`. It builds all four clean repositories offline (`network_actions = 0`) with deterministic author/committer timestamps and GPG signing disabled in the staging clone.

* **Default Owner & Split Visibility:** Both `github-export` and `tqr export github` default `--owner` to `toqkor` (`DEFAULT_GITHUB_OWNER = "toqkor"`). `DEFAULT_REPO_VISIBILITIES` enforces `public` for `tqr-core` and `tqr-packs`, and `private` for `tqr-genesis` and `tqr-maintenance`.
* **Quarantined Pack & Battery Filtering:** `_export_tqr_packs()` calls `is_pack_quarantined()` on every `batteries/*` and `public/*` directory. It excludes any pack with `tier == "private"`, `private_quarantined == true`, or `allow_public_release == false` and logs excluded IDs in `EXPORT_MANIFEST.json`.
* **Incremental Release Mode (`--incremental`):** Pass `--incremental` when `<output_dir>/<repo>/.git` exists to preserve `.git` (`origin`, history, tags). The exporter refreshes working-tree files, runs strict `run_publish_audit` before committing, and tags `v<version>` only when `git status --porcelain` reports changes (`changed: true`).
* **Stale Legacy Cleanup:** When `--apply` runs, the exporter removes any stale legacy `tqr/` staging directory inside `--output-dir` before exporting `tqr-core`, `tqr-genesis`, `tqr-maintenance`, and `tqr-packs`.
* **Manifest & Runbook Output:** A verified `--apply --verify` run emits `EXPORT_MANIFEST.json` and executable `PUSH_RUNBOOK.sh`. The manifest logs `"owner": "toqkor"`, `"skipped_quarantined_packs"`, deterministic SHAs, `changed`, `parent_commit`, `remotes`, `"visibility"`, and audit status; the runbook sets `--public`/`--private` flags per repository.

```bash
# 1. Preview the 4-repo split-visibility export plan (dry-run default, 0 disk writes, 0 network calls)
tqr-maintenance github-export --owner toqkor --output-dir /tmp/tqr-github-flagship --json
tqr export github --owner toqkor --output-dir /tmp/tqr-github-flagship --json

# 2. Materialize clean standalone Git repos and verify all 4 exports with strict publish-audit
tqr-maintenance github-export \
  --owner toqkor \
  --output-dir /tmp/tqr-github-flagship \
  --version 2.4.0 \
  --apply \
  --verify \
  --json

# 3. Incremental release preserving existing .git history/remotes and skipping unchanged repos
tqr-maintenance github-export \
  --owner toqkor \
  --output-dir /tmp/tqr-github-flagship \
  --version 2.4.0 \
  --apply \
  --incremental \
  --verify \
  --json
```

---

## 3. Enterprise Hub `ONE_WAY_DOOR` Governance & Job Catalog (`v2.4.0`)

Creating public repositories on GitHub, pushing release tags, and publishing open-source artifacts create irreversible external side effects. Three `v2.4.0` batteries enforce release governance: `battery-enterprise-hub`, `battery-multi-agent`, and `battery-genesis-sdk`:

1. **Outcome-First Job Catalog & SIPOC Playbooks (`battery-enterprise-hub` `v2.4.0`):** `job_catalog.py` declares `JobSpec` (`Type I..IV` tiers, `WorkHorizon`), `SipocContract`, and `PlaybookSpec` contracts. It defaults `Type I/II` work to `single_generalist_with_playbook` unless permission boundaries, holdout verification, or disjoint parallel throughput justify splitting.
2. **Handoff-Tax & Role-Boundary Auditing (`battery-multi-agent` `v2.4.0`):** `handoff_topology.py` audits sequential cross-wave handoffs (`CONWAY_VIRTUAL_EMPLOYEE_HANDOFF`). That check confirms multi-agent splits carry real boundaries rather than virtual-employee role silos.
3. **Genesis SDK Manifest Scaffolding (`battery-genesis-sdk` `v2.4.0`):** Scaffolds `harness-pack/v1.1` pack manifests (including quarantined private batteries) and runs clean-room conformance pre-checks prior to export.
4. **Explicit `ONE_WAY_DOOR` Classification:** `github-export` never executes `gh repo create` or `git push` automatically (`network_actions = 0`). Pushing `PUSH_RUNBOOK.sh` to `https://github.com/toqkor` requires `WAITING_HUMAN` (`human_approved=True`) sign-off after automated gates pass.
5. **Independent `author != verifier` Separation:** An independent verifier (`author != verifier`) validates `EXPORT_MANIFEST.json`, `PUSH_RUNBOOK.sh` visibility flags, `PUBLISH_ALLOWLIST.toml`, and `PUBLISH_RECEIPT.json` prior to operator sign-off.
6. **Quarantine Invariant:** Any `tqr-packs/private/*`, quarantined private battery, `packs-private-fleet.factory.yaml`, raw credential, binary SQLite/font leak, or Cyrillic byte halts clearance immediately with non-zero exit status.

---

## 4. Mandatory Verification Gates

Run every verification gate below before approving the `ONE_WAY_DOOR` push runbook:

```bash
# 1. Strict 5-layer firewall audit on umbrella docs and all 27 clean-room repositories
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
