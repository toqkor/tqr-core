#!/usr/bin/env python3
"""Coverage-guided greybox & Atheris fuzzer: `tqr.observability` (QUIPU Audit Chain, Redaction, 8-Format Exporter) & `tqr.evolution` (Fisher/Epistasis/Shock Governor)."""

from __future__ import annotations

import sys
import tempfile
import unittest.mock
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE_SRC = FUZZ_DIR.parents[1] / "src"
for _p in (FUZZ_DIR, CORE_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from _provider import make_provider, run_fuzz_cli  # noqa: E402

from tqr.config import load_config  # noqa: E402
from tqr.evolution import (  # noqa: E402
    GenotypeSnapshot,
    analyze_epistasis,
    classify_mutation,
    evaluate_homeostasis,
    export_evolution_report,
    fisher_adaptation_probability,
)
from tqr.observability.exporter import (  # noqa: E402
    SUPPORTED_EXPORT_FORMATS,
    export_records,
    neutralize_formula_cell,
)
from tqr.observability.formatter import format_audit_ansi, format_logs_ansi  # noqa: E402
from tqr.observability.store import (  # noqa: E402
    ObservabilityStore,
    redact_sensitive_mapping,
    redact_sensitive_text,
)
from tqr.sdk.registry import PackRegistry, create_plugin_manager  # noqa: E402

DEFAULT_SEEDS: tuple[bytes, ...] = (
    b"=CMD|' /C calc'!A0|audit|json",
    b"+SUM(1,2)|@IMPORT|csv|html|md",
    b"pack-alpha|2.3.0|cli_a|tool_a|0.25",
)


def TestOneInput(data: bytes) -> None:
    fdp = make_provider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 200))

    # 1. Secret redaction & CSV/TSV formula neutralization
    gh_tok = "".join(["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"])
    red = redact_sensitive_text(f"{text} {gh_tok}")
    assert gh_tok not in red
    mapped = redact_sensitive_mapping({"api_key": gh_tok, "note": text})
    assert gh_tok not in str(mapped)

    cell = neutralize_formula_cell(text)
    if text and text[0] in ("=", "+", "-", "@"):
        assert not cell.startswith(("=", "+", "@"))

    # 2. ObservabilityStore QUIPU audit hash chain + 8-format exporter + ANSI formatters
    with tempfile.TemporaryDirectory(prefix="tqr_fuzz_obs_") as tmp:
        root = Path(tmp)
        store = ObservabilityStore(root / "obs_state")
        store.ensure_all()
        store.log_event(
            text or "boot",
            level=fdp.PickValueInList(("DEBUG", "INFO", "WARN", "ERROR")),
            service="fuzz-svc",
            duration_ms=fdp.ConsumeFloatInRange(0.0, 500.0),
            context={"token": gh_tok, "msg": text[:64]},
        )
        store.record_audit(
            actor="fuzz-actor",
            action="mutate_check",
            target="core",
            details={"secret": gh_tok, "payload": text[:48]},
        )
        store.record_audit(
            actor="fuzz-actor",
            action="verify_step",
            target="pack",
        )
        chain_check = store.verify_audit_chain()
        assert chain_check["valid"] is True

        logs = store.query_logs(limit=10)
        audits = store.query_audit(limit=10)
        assert isinstance(format_logs_ansi(logs, color=fdp.ConsumeBool()), str)
        assert isinstance(format_audit_ansi(audits, color=fdp.ConsumeBool()), str)

        fmt = fdp.PickValueInList(SUPPORTED_EXPORT_FORMATS)
        exp = export_records(logs, fmt=fmt, kind="logs")
        assert isinstance(exp, dict)

        # 3. Evolution Fisher / Epistasis / Shock Governor / Homeostasis
        prob = fisher_adaptation_probability(
            fdp.ConsumeFloatInRange(0.0, 5.0),
            fdp.ConsumeIntInRange(1, 32),
            distance_to_optimum=fdp.ConsumeFloatInRange(0.1, 10.0),
        )
        assert 0.0 <= prob <= 1.0

        ancestral = GenotypeSnapshot(
            component_id="pack-a",
            version="2.2.0",
            cli_commands=["cmd_a", "cmd_b"],
            mcp_tools=["tool_a", "tool_b"],
            hookimpls=["register_cli_commands", "register_mcp_tools"],
        )
        kept_cli = ["cmd_a"] if fdp.ConsumeBool() else ["cmd_a", "cmd_b"]
        candidate = GenotypeSnapshot(
            component_id="pack-a",
            version="2.3.0",
            cli_commands=kept_cli,
            mcp_tools=["tool_a"] if fdp.ConsumeBool() else ["tool_a", "tool_b", "tool_c"],
            hookimpls=["register_cli_commands"],
        )
        mut_cls = classify_mutation(
            ancestral,
            candidate,
            max_shock_index=fdp.ConsumeFloatInRange(0.05, 0.8),
            dependents_count=fdp.ConsumeIntInRange(0, 8),
        )
        assert isinstance(mut_cls, dict)

        peer = GenotypeSnapshot(
            component_id="pack-b",
            version="2.3.0",
            cli_commands=["cmd_a"] if fdp.ConsumeBool() else ["cmd_unique"],
            mcp_tools=["tool_a"] if fdp.ConsumeBool() else ["tool_unique"],
        )
        epi = analyze_epistasis(
            [candidate, peer],
            reserved_cli=("doctor",),
            reserved_mcp_tools=("gate0_check",),
        )
        assert isinstance(epi, dict)

        cfg = load_config(config_dir=root / "cfg")
        cfg.data_dir = root / "evo_data"
        cfg.state_dir = root / "evo_state"
        cfg.umbrella_src_dir = root / "umbrella"
        cfg.legacy_ai_path = root / "no_legacy_ai"
        cfg.packs_search_paths = []
        reg = PackRegistry(config=cfg, pm=create_plugin_manager(), verify_lock=False)
        evo_fmt = fdp.PickValueInList(("json", "md", "html"))
        with unittest.mock.patch(
            "tqr.observability.services._probe_systemd_unit",
            return_value="inactive",
        ):
            homeo = evaluate_homeostasis(cfg, reg, persist=False)
            assert isinstance(homeo, dict)
            evo_out, _, _ = export_evolution_report(
                cfg,
                fmt=evo_fmt,
                registry=reg,
                report=homeo if fdp.ConsumeBool() else None,
            )
        assert isinstance(evo_out, str) and len(evo_out) > 0


if __name__ == "__main__":
    raise SystemExit(
        run_fuzz_cli("fuzz_observability_and_evolution", TestOneInput, DEFAULT_SEEDS)
    )
