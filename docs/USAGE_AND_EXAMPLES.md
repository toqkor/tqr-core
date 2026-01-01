# Usage and Runnable Examples Cookbook (`v2.3.0`)

*Diataxis register: How-To and Cookbook.*

This cookbook collects copy-pasteable Python, CLI, MCP, hook v2, Vault/Palace, FastAPI, and publication-audit recipes for `tqr-core v2.3.0`. Every runnable script inside [the examples folder](../examples/) isolates all files in `tempfile.TemporaryDirectory()`, leaving your home directory untouched.

## 1. Running the Included Zero-Mutation Python Scripts

```bash
PYTHONPATH=src python3 examples/01_custom_brand_dry_run.py
PYTHONPATH=src python3 examples/02_minimal_pack_plugin.py
PYTHONPATH=src python3 examples/03_profile_switch_and_doctor.py
```

| Script | Capabilities Demonstrated |
| :--- | :--- |
| [`01_custom_brand_dry_run.py`](../examples/01_custom_brand_dry_run.py) | `BrandProfile.for_slug()`, headless `--slug atlas` dry-run, zero-write proof, WSL2 preflight guard |
| [`02_minimal_pack_plugin.py`](../examples/02_minimal_pack_plugin.py) | `pack.toml` check, private quarantine lock, `HarnessPackSpec` plugin, dynamic MCP tool, `<= 8000c` hook |
| [`03_profile_switch_and_doctor.py`](../examples/03_profile_switch_and_doctor.py) | Isolated temp install, `tqr doctor --json`, schema check, WAL/Merkle check, profile switching, rollback |

## 2. White-Label Identity, Dual-Kernel (`tqr-core-rs` vs Python), and `PackRegistry` States

```python
from pathlib import Path
import tempfile
from tqr import BrandProfile, load_config
from tqr.kernel import get_kernel, get_kernel_backend_name
from tqr.kernel.fallback_py import FallbackPythonKernel

brand = BrandProfile.for_slug("atlas", display_name="Atlas", mode="independent-fork")
assert brand.cli_binary == "atlas"
assert brand.env_prefix == "ATLAS"

active = get_kernel()
py_fallback = FallbackPythonKernel()
leaves = ["config.toml", "identity.toml", "packs.lock"]
assert active.merkle_root(leaves) == py_fallback.merkle_root(leaves)
print("Active dual-kernel backend:", get_kernel_backend_name(active))
```

## 3. Read-Only FTS5 `VaultMountService` and Knowledge Palace v2

```python
from pathlib import Path
from tqr.vaults.service import build_readonly_sqlite_uri
from tqr.palace.graph import fsrs_schedule

# Every SQLite query uses immutable read-only URI (0 WAL/SHM writes)
uri = build_readonly_sqlite_uri(Path("/tmp/example_index.sqlite3"))
assert uri.endswith("?mode=ro&immutable=1")

# Deterministic FSRS v5 spaced-repetition review scheduling
next_state = fsrs_schedule(stability=2.5, difficulty=5.0, elapsed_days=3.0, rating=3)
assert next_state["stability"] > 0
```

## 4. Running Governance Protocols (`OKF`, `QUIPU/2.1`, `QLOOM/2.0`, `TOON`, `Gate-0`)

```python
from tqr.protocols import gate0, okf, qloom, quipu, toon

doc_md = """---
type: Reference
title: Release Gate Contract
status: draft
generated: { by: "agent:builder", at: "2026-12-25T12:00:00Z" }
verified: []
stale_after: "2027-06-25"
---
Body text.
"""
assert okf.validate_okf_document(doc_md).valid is True

att = quipu.attest_payload("release.v2_3", {"version": "2.3.0", "passed": True})
assert quipu.verify_attestation(att, {"version": "2.3.0", "passed": True}) is True

tasks = [
    qloom.WeaveTask("docs", write_set=frozenset({"docs/"})),
    qloom.WeaveTask("examples", write_set=frozenset({"examples/"})),
    qloom.WeaveTask("verify", depends_on=("docs", "examples"), read_set=frozenset({"docs/", "examples/"})),
]
assert qloom.verify_weave(tasks).valid is True

encoded_toon = toon.encode_toon([{"id": "core", "release": "2.3.0", "ok": True}])
assert toon.decode_toon(encoded_toon)[0]["release"] == "2.3.0"
assert len(gate0.enforce_hook_budget("x" * 12000, max_chars=8000)) <= 8000
```

## 5. Querying `tqr-mcp` Resources and `tqr-hook` v2

```bash
# List all 13 tqr:// MCP resources and read tqr://identity over stdio
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"resources/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"tqr://identity"}}' \
  | tqr-mcp --profile triad --shortlist

# Test tqr-hook v2 (silent {} on clean allow; --verbose shows full capability JSON)
printf '{"text":"clean deployment check"}' | tqr-hook --event PreToolUse
printf '{"text":"clean deployment check"}' | tqr-hook --event PreToolUse --verbose
```

## 6. Testing Durable SQLite OS Routes in Memory

```python
from fastapi.testclient import TestClient
from tqr.server.app import create_app

client = TestClient(create_app())
assert client.get("/health").json()["status"] == "ok"
assert "pods" in client.get("/api/v1/os/workforce/summary").json()
assert client.get("/api/v1/os/maintenance/summary").status_code == 200
```

## 7. Running the 5-Layer Publication Firewall Before Committing

```bash
tqr gate0 . --json
tqr publish-audit --strict --require-allowlist --require-receipt . --json
```

## When Not to Copy-Paste Recipes Directly Into Production

Always pass `--dry-run` before running mutating CLI commands (`paths relocate`, `rebrand`, `os rollback`, `os switch-profile`, `adapt`) against your live `~/.config/<slug>/` directory.
