"""Comprehensive clean-room unit tests for TQR kernel and protocol modules.

Covers:
1. tqr.kernel.fallback_py
2. tqr.kernel.fast_search
3. tqr.kernel.rust_bridge
4. tqr.kernel.fsm_pdd
5. tqr.protocols.ofs
6. tqr.protocols.okf
7. tqr.protocols.quipu
8. tqr.protocols.toon
9. tqr.protocols.qloom
10. tqr.protocols.gate0
"""

from __future__ import annotations

import builtins
import hashlib
import json
import math
import os
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
import types
import unittest
import warnings
import zipfile
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tqr.kernel import (
    FallbackPythonKernel,
    KernelBackend,
    RustKernelAdapter,
    fast_search,
    fast_search_bytes_py,
    find_rust_binary_path,
    find_rust_library_path,
    fsm_pdd,
    get_kernel,
    get_kernel_backend_name,
    is_rust_available,
    kahn_toposort_py,
    merkle_root_py,
    palace_fsrs_py,
    palace_ppr_py,
    palace_subset_py,
    pulse_rollup_py,
    redact_pii_py,
    rrf_score_py,
    rust_bridge,
    scan_bytes_py,
    sha256_hex_py,
    symbol_extract_py,
)
from tqr.protocols import gate0, ofs, okf, qloom, quipu, toon

# ---------------------------------------------------------------------------
# 1. tqr.kernel.fallback_py
# ---------------------------------------------------------------------------


class TestFallbackPy(unittest.TestCase):
    """Exhaustive tests for pure-Python dual-kernel fallback algorithms."""

    def test_scan_bytes_empty_and_multiline_and_overlaps(self) -> None:
        self.assertEqual(scan_bytes_py(b"", [b"abc"]), [])
        self.assertEqual(scan_bytes_py(b"abc", []), [])
        self.assertEqual(scan_bytes_py(b"aaa\naba", [b"", b"aa", b"ba"]), [
            (1, 0, 1),
            (1, 1, 1),
            (2, 5, 2),
        ])
        # Same offset multiple patterns sorted by (offset, pattern_idx)
        hits = scan_bytes_py(b"line1\nalpha\nbeta", [b"alp", b"alpha"])
        self.assertEqual(hits, [(0, 6, 2), (1, 6, 2)])

    def test_sha256_and_merkle_root_variants(self) -> None:
        empty_hash = hashlib.sha256(b"").hexdigest()
        self.assertEqual(sha256_hex_py(b""), empty_hash)
        self.assertEqual(merkle_root_py([]), empty_hash)

        # Single plain leaf vs single uppercase hex leaf
        leaf_hex = sha256_hex_py(b"hello")
        self.assertEqual(merkle_root_py(["hello"]), leaf_hex)
        self.assertEqual(merkle_root_py([leaf_hex.upper()]), leaf_hex)

        # Two leaves
        h1 = sha256_hex_py(b"a")
        h2 = sha256_hex_py(b"b")
        expected_2 = sha256_hex_py((h1 + h2).encode("ascii"))
        self.assertEqual(merkle_root_py(["a", "b"]), expected_2)

        # Odd number of leaves (3 -> duplicates third leaf)
        h3 = sha256_hex_py(b"c")
        p1 = sha256_hex_py((h1 + h2).encode("ascii"))
        p2 = sha256_hex_py((h3 + h3).encode("ascii"))
        expected_3 = sha256_hex_py((p1 + p2).encode("ascii"))
        self.assertEqual(merkle_root_py(["a", "b", "c"]), expected_3)

    def test_kahn_toposort_valid_duplicates_and_errors(self) -> None:
        self.assertEqual(kahn_toposort_py([], []), [])
        # Lexicographic tie-breaking + duplicate nodes + duplicate edges
        order = kahn_toposort_py(
            ["c", "a", "b", "a"],
            [("a", "c"), ("a", "c"), ("b", "c")],
        )
        self.assertEqual(order, ["a", "b", "c"])

        with self.assertRaisesRegex(ValueError, "Unknown edge source"):
            kahn_toposort_py(["a"], [("missing", "a")])

        with self.assertRaisesRegex(ValueError, "Unknown edge target"):
            kahn_toposort_py(["a"], [("a", "missing")])

        with self.assertRaisesRegex(ValueError, "Cycle detected"):
            kahn_toposort_py(["a", "b"], [("a", "b"), ("b", "a")])

    def test_rrf_score_edge_cases(self) -> None:
        self.assertEqual(rrf_score_py([]), [])
        with self.assertRaisesRegex(ValueError, "must be positive"):
            rrf_score_py([["d1"]], k=0)
        with self.assertRaisesRegex(ValueError, "must be positive"):
            rrf_score_py([["d1"]], k=-5)

        # Duplicate doc_id in same ranking is ignored; tie-breaks by doc_id
        scores = rrf_score_py([["d2", "d2", "d1"], ["d1", "d2"]], k=10)
        score_map = dict(scores)
        self.assertAlmostEqual(score_map["d2"], 1.0 / 11.0 + 1.0 / 12.0)
        self.assertAlmostEqual(score_map["d1"], 1.0 / 13.0 + 1.0 / 11.0)
        # Tie break check
        tied = rrf_score_py([["b"], ["a"]], k=60)
        self.assertEqual([doc for doc, _ in tied], ["a", "b"])

    def test_fast_search_bytes_edge_cases(self) -> None:
        self.assertEqual(fast_search_bytes_py(b"", b"a"), [])
        self.assertEqual(fast_search_bytes_py(b"abc", b""), [])
        self.assertEqual(fast_search_bytes_py(b"ab", b"abc"), [])
        self.assertEqual(fast_search_bytes_py(b"abc", b"a", max_hits=0), [])

        data = b"Alpha\nbeta\nALPHA\nalpha"
        self.assertEqual(fast_search_bytes_py(data, b"alpha", case_insensitive=False), [(17, 4)])
        self.assertEqual(
            fast_search_bytes_py(data, b"alpha", case_insensitive=True, max_hits=2),
            [(0, 1), (11, 3)],
        )

    def test_palace_ppr_graph_variants_and_errors(self) -> None:
        with self.assertRaises(ValueError):
            palace_ppr_py(["a"], [], ["a"], damping=0.0)
        with self.assertRaises(ValueError):
            palace_ppr_py(["a"], [], ["a"], damping=1.0)
        with self.assertRaises(ValueError):
            palace_ppr_py(["a"], [], ["a"], damping=float("nan"))
        with self.assertRaises(ValueError):
            palace_ppr_py(["a"], [], ["a"], max_iter=0)

        # All whitespace -> empty
        self.assertEqual(palace_ppr_py(["  ", ""], [], [" "]), [])

        # Disconnected, dangling, cycles, bidirectional, self-loop, invalid weights, empty seeds
        res = palace_ppr_py(
            ["a", "b", "c", "dangling"],
            [
                ("a", "b", 2.0, True),
                ("b", "c", 1.0, False),
                ("c", "a", 1.0, False),
                ("a", "a", 0.5, True),
                ("a", "b", 0.0, False),
                ("a", "b", -1.0, False),
                ("a", "b", float("inf"), False),
                (" ", "b", 1.0, False),
            ],
            ["a"],
            damping=0.85,
            max_iter=100,
            tol=-1.0,  # invalid tol falls back to 1e-6
        )
        self.assertEqual(len(res), 4)
        self.assertAlmostEqual(sum(score for _, score in res), 1.0, places=6)
        self.assertEqual(res[0][0], "a")

        # Empty seeds uses uniform distribution; max_iter=1 exits without tol break
        uniform_res = palace_ppr_py(["x", "y"], [("x", "y", 1.0, False)], [], max_iter=1)
        self.assertEqual(len(uniform_res), 2)
        self.assertAlmostEqual(sum(score for _, score in uniform_res), 1.0, places=6)

    def test_pulse_rollup_edge_cases(self) -> None:
        with self.assertRaises(ValueError):
            pulse_rollup_py([1.0], [0], window_secs=0.0)
        with self.assertRaises(ValueError):
            pulse_rollup_py([1.0], [0], window_secs=float("nan"))

        # Empty latencies
        total, rps, p50, p95, p99, errs = pulse_rollup_py([], [], window_secs=10.0)
        self.assertEqual((total, rps, p50, p95, p99, errs), (0, 0.0, 0.0, 0.0, 0.0, 0))

        # Finite + non-finite latencies and error flags
        total, rps, p50, p95, p99, errs = pulse_rollup_py(
            [10.0, 20.0, 30.0, 40.0, 50.0, float("nan"), float("inf")],
            [0, 1, 0, 2, 0],
            window_secs=10.0,
        )
        self.assertEqual(total, 7)
        self.assertAlmostEqual(rps, 0.7)
        self.assertAlmostEqual(p50, 30.0)
        self.assertAlmostEqual(p95, 50.0)
        self.assertAlmostEqual(p99, 50.0)
        self.assertEqual(errs, 2)

    def test_palace_subset_edge_cases(self) -> None:
        self.assertEqual(palace_subset_py([], max_items=5, max_cost=100), [])
        self.assertEqual(palace_subset_py([("a", 1.0, 10)], max_items=0, max_cost=100), [])

        items = [
            ("heavy", 10.0, 150),
            ("top1", 9.0, 60),
            ("top2", 8.0, 40),
            ("nan_score", float("nan"), -5),
            ("extra", 7.0, 10),
        ]
        # heavy skipped (150 > 100), top1 (60) + top2 (40) = 100, then max_items=2 stops
        self.assertEqual(palace_subset_py(items, max_items=2, max_cost=100), ["top1", "top2"])
        # max_cost=0 means zero budget -> empty selection; max_cost=None means unbounded cost
        self.assertEqual(palace_subset_py(items, max_items=3, max_cost=0), [])
        self.assertEqual(palace_subset_py(items, max_items=3, max_cost=None), ["heavy", "top1", "top2"])

    def test_palace_fsrs_all_ratings_and_validation(self) -> None:
        # Validation errors
        with self.assertRaises(ValueError):
            palace_fsrs_py(0.0, 5.0, 0)
        with self.assertRaises(ValueError):
            palace_fsrs_py(0.0, 5.0, 5)
        with self.assertRaises(ValueError):
            palace_fsrs_py(-1.0, 5.0, 3)
        with self.assertRaises(ValueError):
            palace_fsrs_py(float("nan"), 5.0, 3)
        with self.assertRaises(ValueError):
            palace_fsrs_py(1.0, 0.5, 3)
        with self.assertRaises(ValueError):
            palace_fsrs_py(1.0, 10.5, 3)
        with self.assertRaises(ValueError):
            palace_fsrs_py(1.0, 5.0, 3, elapsed_days=-0.1)
        with self.assertRaises(ValueError):
            palace_fsrs_py(1.0, 5.0, 3, desired_retention=0.4)
        with self.assertRaises(ValueError):
            palace_fsrs_py(1.0, 5.0, 3, desired_retention=1.0)

        # Initial reviews (stability == 0.0) across ratings 1..4
        for rating in (1, 2, 3, 4):
            ns, nd, ret, days = palace_fsrs_py(0.0, 5.0, rating)
            self.assertEqual(ret, 1.0)
            self.assertGreaterEqual(ns, 0.1)
            self.assertTrue(1.0 <= nd <= 10.0)
            self.assertGreaterEqual(days, 1)
            if rating == 1:
                self.assertEqual(days, 1)

        # Subsequent reviews (stability > 0.0) across all ratings 1..4
        ns1, _nd1, ret1, days1 = palace_fsrs_py(10.0, 5.0, 1, elapsed_days=5.0)
        self.assertEqual(days1, 1)
        self.assertLessEqual(ns1, 10.0)
        self.assertTrue(0.0 < ret1 < 1.0)

        ns2, _, _, days2 = palace_fsrs_py(10.0, 5.0, 2, elapsed_days=5.0)
        ns3, _, _, days3 = palace_fsrs_py(10.0, 5.0, 3, elapsed_days=5.0)
        ns4, _, _, days4 = palace_fsrs_py(10.0, 5.0, 4, elapsed_days=5.0)
        self.assertLess(ns2, ns3)
        self.assertLess(ns3, ns4)
        self.assertLessEqual(days2, days3)
        self.assertLessEqual(days3, days4)

        # Very high stability boundary
        ns_hi, nd_hi, _, days_hi = palace_fsrs_py(500.0, 1.0, 4, elapsed_days=100.0)
        self.assertGreater(ns_hi, 500.0)
        self.assertGreaterEqual(nd_hi, 1.0)
        self.assertGreater(days_hi, 100)

    def test_redact_pii_secrets_emails_ipv4_and_false_positives(self) -> None:
        sk_tok = "sk-" + "a1B2c3D4e5F6g7"
        ghp_tok = "gh" + "p_" + "AbCdEf0123456789xy"
        aws_tok = "AK" + "IA" + "0123456789ABCDEF"
        ip_valid = "192." + "168.10.42"
        ip_zero = "0.0.0.0"

        text = (
            f"key={sk_tok} pat={ghp_tok} aws={aws_tok} "
            f"mail=alice.dev+1@example.org host={ip_valid} zero={ip_zero} "
            f"end_aws={aws_tok}"
        )
        redacted = redact_pii_py(text)
        self.assertNotIn(sk_tok, redacted)
        self.assertNotIn(ghp_tok, redacted)
        self.assertNotIn(aws_tok, redacted)
        self.assertNotIn("alice.dev+1@example.org", redacted)
        self.assertNotIn(ip_valid, redacted)
        self.assertIn("[REDACTED_SECRET]", redacted)
        self.assertIn("[REDACTED_EMAIL]", redacted)
        self.assertIn("[REDACTED_IP]", redacted)

        # Non-matches / boundary false positives
        non_matches = [
            "prefix" + sk_tok,           # preceded by token byte
            "sk-short123",               # too short (<12)
            "gh" + "p_short",            # too short (<16)
            "AK" + "IA" + "0123456789ABCDEFextra",  # extra alnum char after 20
            "AK" + "IA" + "0123456789abcdef",       # lowercase not matched
            "user@",                     # empty domain
            "user@nodot",                # no dot in domain
            "user@.com",                 # leading dot in domain
            "user@a.b",                  # TLD len < 2
            "user@a.12",                 # non-alpha TLD
            "a1.2.3.4",                  # preceded by alnum
            ".1.2.3.4",                  # preceded by dot
            "1.2.3",                     # only 3 octets
            "1..2.3",                    # empty octet
            "256.1.1.1",                 # octet > 255
            "1234.1.1.1",                # 4 digits in octet
            "01.2.3.4",                  # leading zero
            "1.2.3.4.5",                 # trailing dot
            "1.2.3.4x",                  # trailing alnum
        ]
        for sample in non_matches:
            self.assertEqual(redact_pii_py(sample), sample, f"Unexpected redaction of {sample!r}")

    def test_symbol_extract_all_languages_and_edge_cases(self) -> None:
        src = (
            b"  async def fetch_data():\n"
            b"class WorkerNode:\n"
            b"pub(crate) fn compute_hash() {}\n"
            b"pub struct LedgerEntry {}\n"
            b"enum StateKind {}\n"
            b"trait KernelOps {}\n"
            b"export function helper_1() {}\n"
            b"default = 1\n"
            b"def 123invalid():\n"
            b"def   \n"
            b"\xff\xfe invalid utf8 line\n"
        )
        symbols = symbol_extract_py(src)
        self.assertEqual(
            symbols,
            [
                ("def", "fetch_data", 1),
                ("class", "WorkerNode", 2),
                ("fn", "compute_hash", 3),
                ("struct", "LedgerEntry", 4),
                ("enum", "StateKind", 5),
                ("trait", "KernelOps", 6),
                ("function", "helper_1", 7),
            ],
        )

    def test_fallback_python_kernel_protocol_and_all_methods(self) -> None:
        kernel = FallbackPythonKernel()
        self.assertIsInstance(kernel, KernelBackend)
        self.assertEqual(kernel.backend_name, "python")
        self.assertEqual(kernel.scan_bytes(b"hello", [b"ll"]), [(0, 2, 1)])
        self.assertEqual(len(kernel.sha256_hex(b"hi")), 64)
        self.assertEqual(len(kernel.merkle_root(["a", "b"])), 64)
        self.assertEqual(kernel.kahn_toposort(["b", "a"], [("a", "b")]), ["a", "b"])
        self.assertEqual(kernel.rrf_score([["x"]], k=10)[0][0], "x")
        self.assertEqual(kernel.fast_search_bytes(b"Hi hi", b"hi", case_insensitive=True), [(0, 1), (3, 1)])
        self.assertEqual(kernel.palace_ppr(["a"], [], ["a"])[0][0], "a")
        self.assertEqual(kernel.pulse_rollup([5.0], [1], window_secs=5.0)[0], 1)
        self.assertEqual(kernel.palace_subset([("i1", 5.0, 10)], max_items=1, max_cost=20), ["i1"])
        self.assertEqual(kernel.palace_fsrs(0.0, 5.0, 3)[2], 1.0)
        self.assertEqual(kernel.redact_pii("ok@example.com"), "[REDACTED_EMAIL]")
        self.assertEqual(kernel.symbol_extract(b"def alpha(): pass"), [("def", "alpha", 1)])


# ---------------------------------------------------------------------------
# 2. tqr.kernel.fast_search
# ---------------------------------------------------------------------------


class TestFastSearch(unittest.TestCase):
    """Comprehensive tests for bounded_fast_search, four_stage_search, and bounded_rga_search."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve() / "workspace"
        self.outside = Path(self._tmp.name).resolve() / "outside"
        self.root.mkdir(parents=True)
        self.outside.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_search_root_and_path_jail(self) -> None:
        sub = self.root / "sub"
        sub.mkdir()
        self.assertEqual(fast_search.validate_search_root(self.root, [self.root]), self.root)
        self.assertEqual(fast_search.validate_search_root(sub, [self.root]), sub)

        # Nonexistent path
        with self.assertRaises(FileNotFoundError):
            fast_search.validate_search_root(self.root / "missing.txt", [self.root])

        # Protected files (.env and blocked filenames)
        env_file = self.root / "service.env"
        env_file.write_text("KEY=VAL\n", encoding="utf-8")
        with self.assertRaises(fast_search.PathJailError):
            fast_search.validate_search_root(env_file, [self.root])

        rsa_file = self.root / "id_rsa"
        rsa_file.write_text("dummy\n", encoding="utf-8")
        with self.assertRaises(fast_search.PathJailError):
            fast_search.validate_search_root(rsa_file, [self.root])

        # .. traversal outside root
        outside_file = self.outside / "leak.txt"
        outside_file.write_text("secret\n", encoding="utf-8")
        traversal = self.root / ".." / "outside" / "leak.txt"
        with self.assertRaises(fast_search.PathJailError):
            fast_search.validate_search_root(traversal, [self.root])

        # Symlink escaping root
        link_escape = self.root / "escape_link"
        link_escape.symlink_to(outside_file)
        with self.assertRaises(fast_search.PathJailError):
            fast_search.validate_search_root(link_escape, [self.root])

    def test_is_protected_file_rules(self) -> None:
        self.assertTrue(fast_search._is_protected_file(Path("/a/id_ed25519")))
        self.assertTrue(fast_search._is_protected_file(Path("/a/app.env")))
        self.assertFalse(fast_search._is_protected_file(Path("/a/app.env.example")))
        self.assertTrue(fast_search._is_protected_file(Path("/a/Secrets/token.txt")))
        self.assertFalse(fast_search._is_protected_file(Path("/a/docs/readme.md")))

    def test_bounded_fast_search_empty_and_mocked_rg(self) -> None:
        # Empty query
        empty_res = fast_search.bounded_fast_search("   ", self.root)
        self.assertEqual(empty_res["engine"], "none")
        self.assertEqual(empty_res["count"], 0)

        # Mocked rg returning mixed valid, invalid JSON, non-match, protected, empty path, > limit
        rg_lines = [
            "not valid json",
            json.dumps({"type": "begin", "data": {}}),
            json.dumps({"type": "match", "data": {"path": {"text": ""}, "line_number": 1, "lines": {"text": "x"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "secrets" / "k.txt")}, "line_number": 1, "lines": {"text": "needle"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "a.py")}, "line_number": 3, "lines": {"text": "  needle one  \n"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "b.py")}, "line_number": 7, "lines": {"text": "needle two\n"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "c.py")}, "line_number": 9, "lines": {"text": "needle three\n"}}}),
        ]
        fake_proc = subprocess.CompletedProcess(args=["rg"], returncode=0, stdout="\n".join(rg_lines), stderr="")
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value="/usr/bin/rg"), \
             mock.patch("tqr.kernel.fast_search.subprocess.run", return_value=fake_proc) as mock_run:
            res = fast_search.bounded_fast_search("needle", self.root, limit=2, case_insensitive=False)
            self.assertEqual(res["engine"], "rg")
            self.assertEqual(res["count"], 2)
            self.assertEqual(res["hits"][0]["line"], 3)
            self.assertEqual(res["hits"][0]["snippet"], "needle one")
            # Ensure --ignore-case not added when case_insensitive=False
            called_argv = mock_run.call_args[0][0]
            self.assertNotIn("--ignore-case", called_argv)

        # rg case_insensitive=True & returncode=1 (no matches)
        empty_proc = subprocess.CompletedProcess(args=["rg"], returncode=1, stdout="", stderr="")
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value="/usr/bin/rg"), \
             mock.patch("tqr.kernel.fast_search.subprocess.run", return_value=empty_proc) as mock_run:
            res = fast_search.bounded_fast_search("needle", self.root, case_insensitive=True)
            self.assertEqual(res["engine"], "rg")
            self.assertEqual(res["count"], 0)
            self.assertIn("--ignore-case", mock_run.call_args[0][0])

        # rg TimeoutExpired -> falls back cleanly to kernel
        (self.root / "fallback.txt").write_text("find needle here\n", encoding="utf-8")
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value="/usr/bin/rg"), \
             mock.patch(
                 "tqr.kernel.fast_search.subprocess.run",
                 side_effect=subprocess.TimeoutExpired(cmd="rg", timeout=15),
             ):
            res = fast_search.bounded_fast_search("needle", self.root)
            self.assertTrue(res["engine"].startswith("kernel:"))
            self.assertEqual(res["count"], 1)

        # rg FileNotFoundError -> falls back cleanly to kernel
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value="/usr/bin/rg"), \
             mock.patch("tqr.kernel.fast_search.subprocess.run", side_effect=FileNotFoundError("no rg")):
            res = fast_search.bounded_fast_search("needle", self.root)
            self.assertTrue(res["engine"].startswith("kernel:"))
            self.assertEqual(res["count"], 1)

        # rg non-zero error code (2) -> falls back cleanly to kernel
        err_proc = subprocess.CompletedProcess(args=["rg"], returncode=2, stdout="", stderr="err")
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value="/usr/bin/rg"), \
             mock.patch("tqr.kernel.fast_search.subprocess.run", return_value=err_proc):
            res = fast_search.bounded_fast_search("needle", self.root)
            self.assertTrue(res["engine"].startswith("kernel:"))
            self.assertEqual(res["count"], 1)

    def test_bounded_fast_search_kernel_filtering_limits_and_errors(self) -> None:
        # Prepare diverse directory entries
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config.txt").write_text("needle in git\n", encoding="utf-8")
        (self.root / "secrets").mkdir()
        (self.root / "secrets" / "keys.txt").write_text("needle in secrets\n", encoding="utf-8")
        (self.root / "00_binary.bin").write_bytes(b"needle in bin")
        (self.root / "01_huge.txt").write_bytes(b"a" * (2 * 1024 * 1024 + 10) + b"needle")
        (self.root / "02_nomatch.txt").write_text("nothing to see\n", encoding="utf-8")
        (self.root / "03_unreadable.txt").write_text("needle\n", encoding="utf-8")
        (self.root / "04_f1.txt").write_text("needle line one\nneedle line two\nneedle line three\n", encoding="utf-8")
        (self.root / "05_f2.txt").write_text("NEEDLE needle same line\nneedle line two\n", encoding="utf-8")
        (self.root / "06_f3.txt").write_text("needle line one\n", encoding="utf-8")
        sym = self.root / "00_sym.txt"
        sym.symlink_to(self.root / "04_f1.txt")

        orig_read_bytes = Path.read_bytes

        def flaky_read_bytes(p: Path) -> bytes:
            if p.name == "03_unreadable.txt":
                raise OSError("permission denied")
            return orig_read_bytes(p)

        with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read_bytes):
            # limit=2 hits inner break (2 unique lines in 04_f1) then outer break before 05_f2
            res = fast_search.bounded_fast_search("needle", self.root, limit=2, use_rg=False)
            self.assertEqual(res["count"], 2)
            self.assertTrue(all(h["path"].endswith("04_f1.txt") for h in res["hits"]))

            # limit=5 spans 04_f1, 05_f2 (with duplicate same-line hits deduplicated), and 06_f3
            res5 = fast_search.bounded_fast_search("needle", self.root, limit=5, use_rg=False)
            self.assertEqual(res5["count"], 5)

        # Single-file search target
        single = fast_search.bounded_fast_search("needle", self.root / "05_f2.txt", use_rg=False)
        self.assertEqual(single["count"], 2)

    def test_discover_rga_bin_paths(self) -> None:
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value="/opt/bin/rga"):
            self.assertEqual(fast_search._discover_rga_bin(), "/opt/bin/rga")

        fake_home = self.outside / "home"
        local_rga = fake_home / ".local" / "bin" / "rga"
        local_rga.parent.mkdir(parents=True)
        local_rga.write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value=None), \
             mock.patch("tqr.kernel.fast_search.Path.home", return_value=fake_home):
            self.assertEqual(fast_search._discover_rga_bin(), str(local_rga))

        empty_home = self.outside / "empty_home"
        empty_home.mkdir()
        with mock.patch("tqr.kernel.fast_search.shutil.which", return_value=None), \
             mock.patch("tqr.kernel.fast_search.Path.home", return_value=empty_home):
            self.assertIsNone(fast_search._discover_rga_bin())

    def test_search_zip_archive_edge_cases(self) -> None:
        # remaining <= 0
        self.assertEqual(
            fast_search._search_zip_archive(self.root / "none.zip", "x", case_insensitive=True, remaining=0),
            [],
        )

        # Bad zip file
        bad_zip = self.root / "bad.zip"
        bad_zip.write_bytes(b"not a zip archive")
        self.assertEqual(
            fast_search._search_zip_archive(bad_zip, "x", case_insensitive=True, remaining=5),
            [],
        )

        # Valid zip with dir, oversized member, XML member, text member, and read error member
        good_zip = self.root / "bundle.docx"
        with zipfile.ZipFile(good_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("folder/", b"")
            zf.writestr("huge.txt", b"0" * (2 * 1024 * 1024 + 50))
            zf.writestr("doc.xml", "<p>MatchAlpha here</p>\n<p>matchalpha two</p>\n")
            zf.writestr("notes.txt", "matchalpha three\nmatchalpha four\n")
            zf.writestr("broken.txt", "matchalpha five\n")

        # Case-insensitive with limit=2 hits inner break, then outer break on next archive entry
        hits_ci = fast_search._search_zip_archive(good_zip, "matchalpha", case_insensitive=True, remaining=2)
        self.assertEqual(len(hits_ci), 2)
        self.assertIn("::doc.xml", hits_ci[0]["path"])
        self.assertNotIn("<p>", hits_ci[0]["snippet"])

        # Case-sensitive matches only lowercase lines
        hits_cs = fast_search._search_zip_archive(good_zip, "matchalpha", case_insensitive=False, remaining=10)
        self.assertEqual(len(hits_cs), 4)

        # Simulate runtime/badzip error on reading one member
        orig_open = zipfile.ZipFile.open

        def flaky_zip_open(
            zf_self: zipfile.ZipFile,
            name: str | zipfile.ZipInfo,
            mode: str = "r",
            pwd: bytes | None = None,
            *,
            force_zip64: bool = False,
        ) -> object:
            fname = name.filename if isinstance(name, zipfile.ZipInfo) else name
            if fname == "broken.txt":
                raise RuntimeError("encrypted member")
            return orig_open(zf_self, name, mode, pwd, force_zip64=force_zip64)

        with mock.patch.object(zipfile.ZipFile, "open", autospec=True, side_effect=flaky_zip_open):
            hits_err = fast_search._search_zip_archive(good_zip, "matchalpha", case_insensitive=True, remaining=10)
            self.assertEqual(len(hits_err), 4)

    def test_search_sqlite_ro_edge_cases(self) -> None:
        self.assertEqual(
            fast_search._search_sqlite_ro(self.root / "none.db", "x", case_insensitive=True, remaining=0),
            [],
        )

        # Corrupted sqlite file
        bad_db = self.root / "bad.sqlite"
        bad_db.write_bytes(b"corrupted header bytes")
        self.assertEqual(
            fast_search._search_sqlite_ro(bad_db, "x", case_insensitive=True, remaining=5),
            [],
        )

        # Valid sqlite db with multiple tables and NULL cells
        db_path = self.root / "records.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("CREATE TABLE t1 (id INTEGER, body TEXT, extra TEXT)")
            conn.execute("CREATE TABLE t2 (id INTEGER, body TEXT)")
            conn.execute("INSERT INTO t1 VALUES (1, 'TokenBeta one', NULL)")
            conn.execute("INSERT INTO t1 VALUES (2, 'tokenbeta two', 'ok')")
            conn.execute("INSERT INTO t2 VALUES (1, 'tokenbeta three')")
            conn.commit()
        finally:
            conn.close()

        # Limit=2 hits inner break in t1 and outer break before t2
        hits_2 = fast_search._search_sqlite_ro(db_path, "tokenbeta", case_insensitive=True, remaining=2)
        self.assertEqual(len(hits_2), 2)
        self.assertTrue(all("::t1" in h["path"] for h in hits_2))

        # Case-sensitive across both tables
        hits_cs = fast_search._search_sqlite_ro(db_path, "tokenbeta", case_insensitive=False, remaining=10)
        self.assertEqual(len(hits_cs), 2)

        # Table SELECT raising sqlite3.Error is skipped gracefully
        class _FlakyConn:
            def __init__(self, real: sqlite3.Connection) -> None:
                self._real = real

            def execute(self, sql: str, *args: object) -> object:
                if "FROM \"t1\"" in sql:
                    raise sqlite3.OperationalError("table locked")
                return self._real.execute(sql, *args)

            def close(self) -> None:
                self._real.close()

        real_connect = sqlite3.connect
        with mock.patch(
            "tqr.kernel.fast_search.sqlite3.connect",
            side_effect=lambda *a, **kw: _FlakyConn(real_connect(*a, **kw)),
        ):
            hits_partial = fast_search._search_sqlite_ro(db_path, "tokenbeta", case_insensitive=True, remaining=5)
            self.assertEqual(len(hits_partial), 1)
            self.assertIn("::t2", hits_partial[0]["path"])

    def test_four_stage_search_all_stages(self) -> None:
        # Stage empty
        res_empty = fast_search.four_stage_search("  ", self.root)
        self.assertEqual(res_empty["stage"], "empty")
        self.assertTrue(res_empty["short_circuited"])

        # Stage exist short-circuit (no matches + unreadable + huge + symlink + skipped dir)
        (self.root / ".git").mkdir()
        (self.root / ".git" / "skip.py").write_text("gamma\n", encoding="utf-8")
        (self.root / "clean.py").write_text("alpha beta\n", encoding="utf-8")
        (self.root / "huge.py").write_bytes(b"x" * (2 * 1024 * 1024 + 5) + b"gamma")
        (self.root / "unreadable.py").write_text("gamma\n", encoding="utf-8")
        (self.root / "sym.py").symlink_to(self.root / "clean.py")

        orig_read_bytes = Path.read_bytes

        def flaky_read(p: Path) -> bytes:
            if p.name == "unreadable.py":
                raise OSError("denied")
            return orig_read_bytes(p)

        with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read):
            res_none = fast_search.four_stage_search("gamma", self.root)
            self.assertEqual(res_none["stage"], "exist")
            self.assertFalse(res_none["exists"])
            self.assertTrue(res_none["short_circuited"])

        # Stage search with duplicate matches on same line & limit enforcement across files
        (self.root / "m1.py").write_text("gamma line1\ngamma line2\ngamma line3\n", encoding="utf-8")
        (self.root / "m2.py").write_text("gamma gamma\ngamma line2\n", encoding="utf-8")
        (self.root / "m3.py").write_text("gamma line1\n", encoding="utf-8")
        # limit=2 hits inner break in m1 then outer break before m2
        res_hit = fast_search.four_stage_search("gamma", self.root, max_files=5, limit=2)
        self.assertEqual(res_hit["stage"], "search")
        self.assertTrue(res_hit["exists"])
        self.assertFalse(res_hit["short_circuited"])
        self.assertEqual(res_hit["count"], 2)
        # limit=5 hits seen_lines dedup in m2
        res_dedup = fast_search.four_stage_search("gamma", self.root, max_files=5, limit=5)
        self.assertEqual(res_dedup["count"], 5)

    def test_bounded_rga_search_mocked_and_fallback(self) -> None:
        # Empty query
        res_empty = fast_search.bounded_rga_search("", self.root)
        self.assertEqual(res_empty["engine"], "none")

        # Mocked rga binary succeeding with mixed lines
        rga_stdout = "\n".join([
            "{broken json",
            json.dumps({"type": "summary", "data": {}}),
            json.dumps({"type": "match", "data": {"path": {"text": ""}, "line_number": 1, "lines": {"text": "q"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "app.env")}, "line_number": 1, "lines": {"text": "q"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "doc.pdf")}, "line_number": 4, "lines": {"text": "found query 1"}}}),
            json.dumps({"type": "match", "data": {"path": {"text": str(self.root / "doc2.pdf")}, "line_number": 8, "lines": {"text": "found query 2"}}}),
        ])
        ok_proc = subprocess.CompletedProcess(args=["rga"], returncode=0, stdout=rga_stdout, stderr="")
        with mock.patch("tqr.kernel.fast_search._discover_rga_bin", return_value="/usr/bin/rga"), \
             mock.patch("tqr.kernel.fast_search.subprocess.run", return_value=ok_proc):
            res_rga = fast_search.bounded_rga_search("query", self.root, limit=1, case_insensitive=True)
            self.assertEqual(res_rga["engine"], "rga")
            self.assertEqual(res_rga["count"], 1)
            self.assertEqual(res_rga["hits"][0]["line"], 4)

        # Fallback path when rga raises TimeoutExpired (scans text + zip + sqlite)
        (self.root / "plain.txt").write_text("target_kw in text\n", encoding="utf-8")
        zpath = self.root / "archive.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("inside.txt", "target_kw in zip\n")
        dpath = self.root / "store.sqlite"
        conn = sqlite3.connect(str(dpath))
        try:
            conn.execute("CREATE TABLE notes (txt TEXT)")
            conn.execute("INSERT INTO notes VALUES ('target_kw in sqlite')")
            conn.commit()
        finally:
            conn.close()

        with mock.patch("tqr.kernel.fast_search._discover_rga_bin", return_value="/usr/bin/rga"), \
             mock.patch("tqr.kernel.fast_search.shutil.which", return_value=None), \
             mock.patch(
                 "tqr.kernel.fast_search.subprocess.run",
                 side_effect=subprocess.TimeoutExpired(cmd="rga", timeout=20),
             ):
            res_fb = fast_search.bounded_rga_search("target_kw", self.root, limit=10)
            self.assertTrue(res_fb["rga_available"])
            self.assertEqual(res_fb["count"], 3)

        # Fallback path hitting bounded_limit break during archive/sqlite iteration
        with mock.patch("tqr.kernel.fast_search._discover_rga_bin", return_value=None), \
             mock.patch("tqr.kernel.fast_search.shutil.which", return_value=None):
            res_cap = fast_search.bounded_rga_search("target_kw", self.root, limit=1)
            self.assertFalse(res_cap["rga_available"])
            self.assertEqual(res_cap["count"], 1)


# ---------------------------------------------------------------------------
# 3. tqr.kernel.rust_bridge
# ---------------------------------------------------------------------------


class _FakeStdioProc:
    """In-memory mock `subprocess.Popen` implementing the `tqr-core-rs --serve-stdio` wire protocol."""

    def __init__(
        self,
        *,
        abi_version: int = 2,
        protocol_version: int = 1,
        force_status: int | None = None,
        error_payload: bytes = b"simulated error",
        fail_first_data_read: bool = False,
        bad_handshake_len: int | None = None,
        oversized_resp_len: int | None = None,
    ) -> None:
        self._abi_version = abi_version
        self._protocol_version = protocol_version
        self._force_status = force_status
        self._error_payload = error_payload
        self._fail_first_data_read = fail_first_data_read
        self._bad_handshake_len = bad_handshake_len
        self._oversized_resp_len = oversized_resp_len
        self._rx = bytearray()
        self._tx = bytearray()
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.closed_stdin = False
        self.closed_stdout = False
        self.calls: list[int] = []

        outer = self

        class _Stdin:
            def write(self, data: bytes | memoryview) -> int:
                raw = bytes(data)
                outer._rx.extend(raw)
                outer._process_available()
                return len(raw)

            def flush(self) -> None:
                return None

            def close(self) -> None:
                outer.closed_stdin = True
                if outer.returncode is None:
                    outer.returncode = 0

        class _Stdout:
            def read(self, size: int) -> bytes:
                if outer._tx:
                    take = bytes(outer._tx[:size])
                    del outer._tx[:size]
                    return take
                return b""

            def close(self) -> None:
                outer.closed_stdout = True

        self.stdin = _Stdin()
        self.stdout = _Stdout()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    @staticmethod
    def _read_u32(buf: bytes, cursor: int) -> tuple[int, int]:
        (val,) = struct.unpack_from("<I", buf, cursor)
        return val, cursor + 4

    @staticmethod
    def _read_bytes(buf: bytes, cursor: int) -> tuple[bytes, int]:
        (length,) = struct.unpack_from("<I", buf, cursor)
        cursor += 4
        return buf[cursor : cursor + length], cursor + length

    @classmethod
    def _read_str_list(cls, buf: bytes, cursor: int) -> tuple[list[str], int]:
        count, cursor = cls._read_u32(buf, cursor)
        out: list[str] = []
        for _ in range(count):
            raw, cursor = cls._read_bytes(buf, cursor)
            out.append(raw.decode("utf-8"))
        return out, cursor

    def _emit(self, status: int, payload: bytes) -> None:
        if self._oversized_resp_len is not None:
            self._tx.extend(struct.pack("<BI", 0, self._oversized_resp_len))
            return
        self._tx.extend(struct.pack("<BI", status, len(payload)))
        self._tx.extend(payload)

    def _process_available(self) -> None:
        while len(self._rx) >= 4:
            (frame_len,) = struct.unpack_from("<I", self._rx, 0)
            if len(self._rx) < 4 + frame_len:
                return
            frame = bytes(self._rx[4 : 4 + frame_len])
            del self._rx[: 4 + frame_len]
            if not frame:
                self._emit(2, b"empty frame")
                continue
            opcode = frame[0]
            payload = frame[1:]
            self.calls.append(opcode)

            if opcode == 0:
                if self._bad_handshake_len is not None:
                    self._emit(0, b"\x00" * self._bad_handshake_len)
                else:
                    self._emit(0, struct.pack("<II", self._abi_version, self._protocol_version))
                continue

            if self._fail_first_data_read:
                self._fail_first_data_read = False
                self.returncode = 1
                # Leave _tx empty so stdout.read returns EOF -> BrokenPipeError
                return

            if self._force_status is not None:
                self._emit(self._force_status, self._error_payload)
                continue

            self._dispatch_op(opcode, payload)

    def _dispatch_op(self, opcode: int, payload: bytes) -> None:
        if opcode == 1:
            data, cur = self._read_bytes(payload, 0)
            pcount, cur = self._read_u32(payload, cur)
            patterns: list[bytes] = []
            for _ in range(pcount):
                pat, cur = self._read_bytes(payload, cur)
                patterns.append(pat)
            hits = scan_bytes_py(data, patterns)
            out = [struct.pack("<Q", len(hits))]
            for pat_idx, off, ln in hits:
                out.append(struct.pack("<QQQ", pat_idx, off, ln))
            self._emit(0, b"".join(out))
        elif opcode == 2:
            self._emit(0, sha256_hex_py(payload).encode("ascii"))
        elif opcode == 3:
            leaves, _ = self._read_str_list(payload, 0)
            self._emit(0, merkle_root_py(leaves).encode("ascii"))
        elif opcode == 4:
            nodes, cur = self._read_str_list(payload, 0)
            ecount, cur = self._read_u32(payload, cur)
            edges: list[tuple[str, str]] = []
            for _ in range(ecount):
                src, cur = self._read_bytes(payload, cur)
                dst, cur = self._read_bytes(payload, cur)
                edges.append((src.decode("utf-8"), dst.decode("utf-8")))
            self._emit(0, rust_bridge._pack_str_list(kahn_toposort_py(nodes, edges)))
        elif opcode == 5:
            (k_val,) = struct.unpack_from("<Q", payload, 0)
            cur = 8
            rcount, cur = self._read_u32(payload, cur)
            rankings: list[list[str]] = []
            for _ in range(rcount):
                row, cur = self._read_str_list(payload, cur)
                rankings.append(row)
            res = rrf_score_py(rankings, k=int(k_val))
            parts = [struct.pack("<I", len(res))]
            for doc_id, score in res:
                db = doc_id.encode("utf-8")
                parts.append(struct.pack("<I", len(db)) + db + struct.pack("<d", score))
            self._emit(0, b"".join(parts))
        elif opcode == 6:
            ci, max_hits = struct.unpack_from("<BQ", payload, 0)
            cur = 9
            data, cur = self._read_bytes(payload, cur)
            needle, cur = self._read_bytes(payload, cur)
            hits = fast_search_bytes_py(data, needle, case_insensitive=bool(ci), max_hits=int(max_hits))
            parts = [struct.pack("<Q", len(hits))]
            for off, ln in hits:
                parts.append(struct.pack("<QQ", off, ln))
            self._emit(0, b"".join(parts))
        elif opcode == 7:
            damping, max_iter, tol = struct.unpack_from("<dQd", payload, 0)
            cur = 24
            nodes, cur = self._read_str_list(payload, cur)
            ecount, cur = self._read_u32(payload, cur)
            edges: list[tuple[str, str, float, bool]] = []
            for _ in range(ecount):
                s_b, cur = self._read_bytes(payload, cur)
                d_b, cur = self._read_bytes(payload, cur)
                w, b = struct.unpack_from("<dB", payload, cur)
                cur += 9
                edges.append((s_b.decode("utf-8"), d_b.decode("utf-8"), w, bool(b)))
            seeds, cur = self._read_str_list(payload, cur)
            res = palace_ppr_py(nodes, edges, seeds, damping=damping, max_iter=int(max_iter), tol=tol)
            parts = [struct.pack("<I", len(res))]
            for node, score in res:
                nb = node.encode("utf-8")
                parts.append(struct.pack("<I", len(nb)) + nb + struct.pack("<d", score))
            self._emit(0, b"".join(parts))
        elif opcode == 8:
            (win,) = struct.unpack_from("<d", payload, 0)
            cur = 8
            lcount, cur = self._read_u32(payload, cur)
            lats = list(struct.unpack_from(f"<{lcount}d", payload, cur)) if lcount else []
            cur += lcount * 8
            errs_raw, cur = self._read_bytes(payload, cur)
            res = pulse_rollup_py(lats, list(errs_raw), window_secs=win)
            self._emit(0, struct.pack("<QddddQ", *res))
        elif opcode == 9:
            max_items, max_cost = struct.unpack_from("<QQ", payload, 0)
            cur = 16
            icount, cur = self._read_u32(payload, cur)
            items: list[tuple[str, float, int]] = []
            for _ in range(icount):
                id_b, cur = self._read_bytes(payload, cur)
                score, cost = struct.unpack_from("<dQ", payload, cur)
                cur += 16
                items.append((id_b.decode("utf-8"), score, int(cost)))
            sel = palace_subset_py(items, max_items=int(max_items), max_cost=int(max_cost))
            self._emit(0, rust_bridge._pack_str_list(sel))
        elif opcode == 10:
            stab, diff, rating, elapsed, ret = struct.unpack_from("<ddBdd", payload, 0)
            res = palace_fsrs_py(stab, diff, rating, elapsed_days=elapsed, desired_retention=ret)
            self._emit(0, struct.pack("<dddQ", *res))
        elif opcode == 11:
            self._emit(0, redact_pii_py(payload.decode("utf-8")).encode("utf-8"))
        elif opcode == 12:
            syms = symbol_extract_py(payload)
            parts = [struct.pack("<I", len(syms))]
            for kind, name, ln in syms:
                kb = kind.encode("utf-8")
                nb = name.encode("utf-8")
                parts.append(struct.pack("<I", len(kb)) + kb + struct.pack("<I", len(nb)) + nb + struct.pack("<Q", ln))
            self._emit(0, b"".join(parts))


class TestRustBridge(unittest.TestCase):
    """Tests for Rust binary stdio packing/unpacking, discovery, worker lifecycle, and adapters."""

    def test_malformed_unpack_buffers_raise_runtime_error(self) -> None:
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_str_list(b"\x01")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_str_list(struct.pack("<II", 1, 99))
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_hits(b"\x01\x02")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_hits(struct.pack("<Q", 1))
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_rrf(b"\x01")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_rrf(struct.pack("<II", 1, 99))
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_search_hits(b"\x01")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_search_hits(struct.pack("<Q", 1))
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_pulse_rollup(b"short")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_fsrs_result(b"short")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_symbols(b"\x01")
        with self.assertRaises(RuntimeError):
            rust_bridge._unpack_symbols(struct.pack("<II", 1, 99))

    def test_pack_unpack_roundtrips(self) -> None:
        packed_items = rust_bridge._pack_subset_items([("id1", 3.5, 42), ("id2", 1.0, -5)])
        self.assertGreater(len(packed_items), 4)

        fsrs_buf = struct.pack("<dddQ", 3.2, 4.1, 0.95, 7)
        self.assertEqual(rust_bridge._unpack_fsrs_result(fsrs_buf), (3.2, 4.1, 0.95, 7))

        sym_buf = (
            struct.pack("<I", 1)
            + struct.pack("<I", 3) + b"def"
            + struct.pack("<I", 4) + b"demo"
            + struct.pack("<Q", 12)
        )
        self.assertEqual(rust_bridge._unpack_symbols(sym_buf), [("def", "demo", 12)])

    def test_stdio_backend_full_primitives_and_error_codes(self) -> None:
        fake_proc = _FakeStdioProc(abi_version=2, protocol_version=1)
        with mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=fake_proc):
            backend = rust_bridge._StdioPipeRustBackend(Path("/fake/tqr-core-rs"))
            try:
                self.assertEqual(backend.sha256_hex(b""), sha256_hex_py(b""))
                self.assertEqual(backend.sha256_hex(b"hello"), sha256_hex_py(b"hello"))
                self.assertEqual(backend.merkle_root(["a", "b"]), merkle_root_py(["a", "b"]))
                self.assertEqual(backend.scan_bytes(b"ab\ncd", [b"cd"]), [(0, 3, 2)])
                self.assertEqual(backend.kahn_toposort(["b", "a"], [("a", "b")]), ["a", "b"])
                self.assertEqual(backend.rrf_score([["x", "y"]], 10)[0][0], "x")
                with self.assertRaises(ValueError):
                    backend.rrf_score([["x"]], -1)

                self.assertEqual(backend.fast_search_bytes(b"Abc", b"a", True, 5), [(0, 1)])
                self.assertEqual(backend.palace_ppr(["a", "b"], [("a", "b", 1.0, True)], ["a"])[0][0], "a")
                self.assertEqual(backend.pulse_rollup([10.0, 20.0], [0, 1], 10.0)[5], 1)
                self.assertEqual(backend.palace_subset([("i1", 5.0, 10)], 2, 100), ["i1"])
                self.assertEqual(backend.palace_subset([("i1", 5.0, 10)], 2, None), ["i1"])
                self.assertEqual(backend.palace_fsrs(0.0, 5.0, 3)[2], 1.0)
                self.assertEqual(backend.redact_pii("u@example.com"), "[REDACTED_EMAIL]")
                self.assertEqual(backend.symbol_extract(b"def foo(): pass"), [("def", "foo", 1)])
                self.assertIn(0, fake_proc.calls)
            finally:
                backend.close()
                self.assertTrue(fake_proc.closed_stdin)
                self.assertTrue(fake_proc.closed_stdout)

        # Incompatible handshake ABI/protocol versions
        bad_abi = _FakeStdioProc(abi_version=99, protocol_version=1)
        with (
            mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=bad_abi),
            self.assertRaisesRegex(OSError, "Incompatible"),
        ):
            rust_bridge._StdioPipeRustBackend(Path("/fake/bad_abi"))

        bad_proto = _FakeStdioProc(abi_version=2, protocol_version=9)
        with (
            mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=bad_proto),
            self.assertRaisesRegex(OSError, "Incompatible"),
        ):
            rust_bridge._StdioPipeRustBackend(Path("/fake/bad_proto"))

        bad_len_hs = _FakeStdioProc(bad_handshake_len=3)
        with (
            mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=bad_len_hs),
            self.assertRaisesRegex(OSError, "Malformed"),
        ):
            rust_bridge._StdioPipeRustBackend(Path("/fake/bad_hs_len"))

        # Error status 1 -> ValueError; status 2 with empty payload -> RuntimeError default msg
        err1_proc = _FakeStdioProc(force_status=1, error_payload=b"bad input")
        with mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=err1_proc):
            b1 = rust_bridge._StdioPipeRustBackend(Path("/fake/e1"))
            try:
                with self.assertRaisesRegex(ValueError, "bad input"):
                    b1.sha256_hex(b"x")
            finally:
                b1.close()

        err2_proc = _FakeStdioProc(force_status=2, error_payload=b"")
        with mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=err2_proc):
            b2 = rust_bridge._StdioPipeRustBackend(Path("/fake/e2"))
            try:
                with self.assertRaisesRegex(RuntimeError, "error status 2"):
                    b2.sha256_hex(b"x")
            finally:
                b2.close()

    def test_stdio_backend_broken_pipe_retry_and_fork_guard(self) -> None:
        p1 = _FakeStdioProc(fail_first_data_read=True)
        p2 = _FakeStdioProc()
        with mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", side_effect=[p1, p2]) as mock_popen:
            backend = rust_bridge._StdioPipeRustBackend(Path("/fake/tqr-core-rs"))
            try:
                # First request fails with EOF on p1, respawns p2, and retries once cleanly.
                digest = backend.sha256_hex(b"retry-me")
                self.assertEqual(digest, sha256_hex_py(b"retry-me"))
                self.assertEqual(mock_popen.call_count, 2)
                self.assertTrue(p1.closed_stdin)

                # Simulate forked child PID -> respawns new worker without terminating parent's p2.
                p3 = _FakeStdioProc()
                with (
                    mock.patch("tqr.kernel.rust_bridge.subprocess.Popen", return_value=p3),
                    mock.patch("tqr.kernel.rust_bridge.os.getpid", return_value=os.getpid() + 99999),
                ):
                    self.assertEqual(backend.sha256_hex(b"child"), sha256_hex_py(b"child"))
                    self.assertFalse(p2.terminated)
                    self.assertFalse(p2.killed)
            finally:
                backend.close()

        # Closed backend rejects subsequent requests
        with self.assertRaisesRegex(RuntimeError, "closed"):
            backend.sha256_hex(b"after-close")

    def test_binary_names_and_find_rust_binary_path(self) -> None:
        with mock.patch("tqr.kernel.rust_bridge.sys.platform", "win32"):
            self.assertEqual(rust_bridge._binary_names()[0], "tqr-core-rs.exe")
        with mock.patch("tqr.kernel.rust_bridge.sys.platform", "linux"):
            self.assertEqual(rust_bridge._binary_names()[0], "tqr-core-rs")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bin_file = base / "tqr-core-rs"
            bin_file.write_bytes(b"fake")

            # TQR_RUST_BIN_PATH as direct file and directory
            with mock.patch.dict(os.environ, {"TQR_RUST_BIN_PATH": str(bin_file)}, clear=False):
                self.assertEqual(find_rust_binary_path(), bin_file)
                self.assertEqual(find_rust_library_path(), bin_file)
            with mock.patch.dict(os.environ, {"TQR_RUST_BIN_PATH": str(base)}, clear=False):
                self.assertEqual(find_rust_binary_path(), bin_file)

            # TQR_RUST_LIB_PATH fallback (directory and legacy file fallback to sibling binary)
            with mock.patch.dict(
                os.environ,
                {"TQR_RUST_BIN_PATH": "", "TQR_RUST_LIB_PATH": str(base)},
                clear=False,
            ):
                self.assertEqual(find_rust_binary_path(), bin_file)

            legacy_so = base / "libtqr_core_rs.so"
            legacy_so.write_bytes(b"legacy")
            with mock.patch.dict(
                os.environ,
                {"TQR_RUST_BIN_PATH": "", "TQR_RUST_LIB_PATH": str(legacy_so)},
                clear=False,
            ):
                self.assertEqual(find_rust_binary_path(), bin_file)

            # XDG_CACHE_HOME discovery + duplicate dir deduplication
            xdg_native = base / "xdg" / "tqr" / "native"
            xdg_native.mkdir(parents=True)
            xdg_bin = xdg_native / "tqr-core-rs"
            xdg_bin.write_bytes(b"fake")
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "TQR_RUST_BIN_PATH": "",
                        "TQR_RUST_LIB_PATH": "",
                        "TQR_CACHE_DIR": "",
                        "XDG_CACHE_HOME": str(base / "xdg"),
                    },
                    clear=False,
                ),
                mock.patch("tqr.kernel.rust_bridge.load_brand_profile", side_effect=OSError("no profile")),
            ):
                self.assertEqual(find_rust_binary_path(), xdg_bin)

            # Not found anywhere when all search dirs lack the binary
            empty_home = base / "no_bin_home"
            (empty_home / ".cache").mkdir(parents=True)
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "TQR_RUST_BIN_PATH": "",
                        "TQR_RUST_LIB_PATH": "",
                        "TQR_CACHE_DIR": "",
                        "XDG_CACHE_HOME": str(empty_home / ".cache"),
                    },
                    clear=False,
                ),
                mock.patch("tqr.kernel.rust_bridge.Path.home", return_value=empty_home),
                mock.patch("tqr.kernel.rust_bridge.__file__", str(empty_home / "a" / "b" / "c" / "d.py")),
                mock.patch("tqr.kernel.rust_bridge.Path.is_dir", autospec=True, side_effect=lambda p: p != Path("/usr/local/bin") and os.path.isdir(p)),
            ):
                self.assertIsNone(find_rust_binary_path())

    def test_rust_kernel_adapter_full_and_minimal_fallback(self) -> None:
        # Full native module mock
        full_mod = types.SimpleNamespace(
            scan_bytes=lambda d, p: [(0, 1, 1)],
            sha256_hex=lambda d: "a" * 64,
            merkle_root=lambda ls: "b" * 64,
            kahn_toposort=lambda n, e: list(n),
            rrf_score=lambda r, k: [("doc1", 0.5)],
            fast_search_bytes=lambda d, n, ci, mh: [(0, 1)],
            palace_ppr=lambda n, e, s, d, mi, t: [("n1", 1.0)],
            pulse_rollup=lambda lats, ef, w: (1, 1.0, 5.0, 5.0, 5.0, 0),
            palace_subset=lambda items, mi, mc: ["x"],
            palace_fsrs=lambda s, d, r, ed, dr: (3.0, 5.0, 0.9, 3),
            redact_pii=lambda text: "[CLEAN]",
            symbol_extract=lambda data: [("fn", "main", 1)],
        )
        full_adapter = RustKernelAdapter(full_mod)
        self.assertEqual(full_adapter.backend_name, "rust")
        self.assertEqual(full_adapter.scan_bytes(b"x", [b"x"]), [(0, 1, 1)])
        self.assertEqual(full_adapter.sha256_hex(b"x"), "a" * 64)
        self.assertEqual(full_adapter.merkle_root(["x"]), "b" * 64)
        self.assertEqual(full_adapter.kahn_toposort(["a"], []), ["a"])
        self.assertEqual(full_adapter.rrf_score([["doc1"]], k=60), [("doc1", 0.5)])
        self.assertEqual(full_adapter.fast_search_bytes(b"x", b"x"), [(0, 1)])
        self.assertEqual(full_adapter.palace_ppr(["n1"], [], ["n1"]), [("n1", 1.0)])
        self.assertEqual(full_adapter.pulse_rollup([5.0], [0]), (1, 1.0, 5.0, 5.0, 5.0, 0))
        self.assertEqual(full_adapter.palace_subset([("x", 1.0, 1)]), ["x"])
        self.assertEqual(full_adapter.palace_fsrs(1.0, 5.0, 3), (3.0, 5.0, 0.9, 3))
        self.assertEqual(full_adapter.redact_pii("secret"), "[CLEAN]")
        self.assertEqual(full_adapter.symbol_extract(b"fn main()"), [("fn", "main", 1)])

        # Minimal native module with only 5 required exports -> falls back to fallback_py
        min_mod = types.SimpleNamespace(
            scan_bytes=scan_bytes_py,
            sha256_hex=sha256_hex_py,
            merkle_root=merkle_root_py,
            kahn_toposort=kahn_toposort_py,
            rrf_score=lambda r, k: rrf_score_py(r, k=k),
        )
        min_adapter = RustKernelAdapter(min_mod)
        self.assertEqual(min_adapter.fast_search_bytes(b"abc", b"b"), [(1, 1)])
        self.assertEqual(min_adapter.palace_ppr(["a"], [], ["a"])[0][0], "a")
        self.assertEqual(min_adapter.pulse_rollup([2.0], [0], window_secs=2.0)[0], 1)
        self.assertEqual(min_adapter.palace_subset([("k", 2.0, 10)]), ["k"])
        self.assertEqual(min_adapter.palace_fsrs(0.0, 5.0, 3)[2], 1.0)
        self.assertEqual(min_adapter.redact_pii("x@y.org"), "[REDACTED_EMAIL]")
        self.assertEqual(min_adapter.symbol_extract(b"def g(): pass"), [("def", "g", 1)])

    def test_loader_caching_selection_and_backend_name(self) -> None:
        # _try_load_stdio_backend: None path, stat OSError, constructor OSError, cache hit
        with mock.patch("tqr.kernel.rust_bridge.find_rust_binary_path", return_value=None):
            self.assertIsNone(rust_bridge._try_load_stdio_backend())

        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "tqr-core-rs"
            fake_bin.write_bytes(b"dummy")

            # stat OSError
            with (
                mock.patch("tqr.kernel.rust_bridge.find_rust_binary_path", return_value=fake_bin),
                mock.patch.object(Path, "stat", side_effect=OSError("no stat")),
            ):
                self.assertIsNone(rust_bridge._try_load_stdio_backend())

            # _StdioPipeRustBackend raises OSError
            with (
                mock.patch("tqr.kernel.rust_bridge.find_rust_binary_path", return_value=fake_bin),
                mock.patch("tqr.kernel.rust_bridge._StdioPipeRustBackend", side_effect=OSError("bad bin")),
            ):
                self.assertIsNone(rust_bridge._try_load_stdio_backend())

            # Successful load + cache hit
            sentinel = mock.MagicMock(_closed=False)
            saved_cache = dict(rust_bridge._STDIO_CACHE)
            try:
                rust_bridge._STDIO_CACHE.clear()
                with (
                    mock.patch("tqr.kernel.rust_bridge.find_rust_binary_path", return_value=fake_bin),
                    mock.patch("tqr.kernel.rust_bridge._StdioPipeRustBackend", return_value=sentinel) as mock_ctor,
                ):
                    first = rust_bridge._try_load_stdio_backend()
                    second = rust_bridge._try_load_stdio_backend()
                    self.assertIs(first, sentinel)
                    self.assertIs(second, sentinel)
                    self.assertEqual(mock_ctor.call_count, 1)
            finally:
                rust_bridge._STDIO_CACHE.clear()
                rust_bridge._STDIO_CACHE.update(saved_cache)

        # sys.modules["tqr_core_rs"] hook injection
        fake_pyo3 = types.ModuleType("tqr_core_rs")
        fake_pyo3.scan_bytes = scan_bytes_py  # type: ignore[attr-defined]
        fake_pyo3.sha256_hex = sha256_hex_py  # type: ignore[attr-defined]
        fake_pyo3.merkle_root = merkle_root_py  # type: ignore[attr-defined]
        fake_pyo3.kahn_toposort = kahn_toposort_py  # type: ignore[attr-defined]
        fake_pyo3.rrf_score = lambda r, k: rrf_score_py(r, k=k)  # type: ignore[attr-defined]
        fake_pyo3.fast_search_bytes = fast_search_bytes_py  # type: ignore[attr-defined]
        fake_pyo3.palace_ppr = palace_ppr_py  # type: ignore[attr-defined]
        fake_pyo3.pulse_rollup = pulse_rollup_py  # type: ignore[attr-defined]
        fake_pyo3.palace_subset = palace_subset_py  # type: ignore[attr-defined]
        fake_pyo3.palace_fsrs = palace_fsrs_py  # type: ignore[attr-defined]
        fake_pyo3.redact_pii = redact_pii_py  # type: ignore[attr-defined]
        fake_pyo3.symbol_extract = symbol_extract_py  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"tqr_core_rs": fake_pyo3}):
            self.assertTrue(is_rust_available())
            with mock.patch.dict(os.environ, {"TQR_FORCE_PY_KERNEL": "0"}, clear=False):
                self.assertEqual(get_kernel(prefer_rust=True).backend_name, "rust")
            with mock.patch.dict(os.environ, {"TQR_FORCE_PY_KERNEL": "true"}, clear=False):
                self.assertEqual(get_kernel(prefer_rust=True).backend_name, "python")
            self.assertEqual(get_kernel(prefer_rust=False).backend_name, "python")

        # get_kernel_backend_name fallback to class name
        class _CustomObj:
            pass

        self.assertEqual(get_kernel_backend_name(_CustomObj()), "_customobj")  # type: ignore[arg-type]
        self.assertEqual(get_kernel_backend_name(types.SimpleNamespace(engine="wasm")), "wasm")  # type: ignore[arg-type]

    def test_live_rust_python_parity_and_zero_resource_warning(self) -> None:
        if not is_rust_available():
            self.skipTest("native Rust stdio worker binary unavailable in environment")
        py_k = FallbackPythonKernel()
        with mock.patch.dict(os.environ, {"TQR_FORCE_PY_KERNEL": "0"}, clear=False):
            rs_k = get_kernel(prefer_rust=True)
        self.assertEqual(rs_k.backend_name, "rust")
        self.assertEqual(rs_k.sha256_hex(b"parity-check"), py_k.sha256_hex(b"parity-check"))
        self.assertEqual(rs_k.merkle_root(["a", "b", "c"]), py_k.merkle_root(["a", "b", "c"]))
        self.assertEqual(rs_k.scan_bytes(b"aa\nbb\naa", [b"aa", b"bb"]), py_k.scan_bytes(b"aa\nbb\naa", [b"aa", b"bb"]))
        self.assertEqual(rs_k.kahn_toposort(["c", "a", "b"], [("a", "c"), ("b", "c")]), py_k.kahn_toposort(["c", "a", "b"], [("a", "c"), ("b", "c")]))
        self.assertEqual(rs_k.fast_search_bytes(b"Abc\nabc", b"abc", case_insensitive=True), py_k.fast_search_bytes(b"Abc\nabc", b"abc", case_insensitive=True))
        self.assertEqual(rs_k.palace_subset([("x", 9.0, 10), ("y", 5.0, 20)], max_items=2, max_cost=25), py_k.palace_subset([("x", 9.0, 10), ("y", 5.0, 20)], max_items=2, max_cost=25))
        self.assertEqual(rs_k.redact_pii("mail user@example.org"), py_k.redact_pii("mail user@example.org"))
        self.assertEqual(rs_k.symbol_extract(b"def demo(): pass\n"), py_k.symbol_extract(b"def demo(): pass\n"))

        bin_path = find_rust_binary_path()
        if bin_path is not None:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                direct = rust_bridge._StdioPipeRustBackend(bin_path)
                self.assertEqual(direct.sha256_hex(b"clean"), py_k.sha256_hex(b"clean"))
                direct.close()
            self.assertEqual([w for w in caught if issubclass(w.category, ResourceWarning)], [])


# ---------------------------------------------------------------------------
# 4. tqr.kernel.fsm_pdd
# ---------------------------------------------------------------------------


class TestFsmPdd(unittest.TestCase):
    """Tests for FSMOracle, FuzzStateMachineEngine, and ProductModel dataclasses."""

    def test_fsm_oracle_all_validation_rules(self) -> None:
        TS = fsm_pdd.TaskState
        # Empty sequence
        ok, msg = fsm_pdd.FSMOracle.validate_sequence([])
        self.assertFalse(ok)
        self.assertIn("Empty sequence", msg)

        # Entry violation
        ok, msg = fsm_pdd.FSMOracle.validate_sequence([TS.IDLE, TS.SYNTHESIS])
        self.assertFalse(ok)
        self.assertIn("Entry Violation", msg)

        # Mutation on read-only task
        ok, msg = fsm_pdd.FSMOracle.validate_sequence(
            [TS.REASONING, TS.CRITIQUE_GATE, TS.MUTATION_PREPARE, TS.SYNTHESIS],
            is_mutation_task=False,
        )
        self.assertFalse(ok)
        self.assertIn("Read-only", msg)

        # Mutation without preceding CRITIQUE_GATE
        ok, msg = fsm_pdd.FSMOracle.validate_sequence(
            [TS.REASONING, TS.MUTATION_PREPARE, TS.SYNTHESIS],
            is_mutation_task=True,
        )
        self.assertFalse(ok)
        self.assertIn("CRITIQUE_GATE", msg)

        # MEMORY_PERSIST too early
        ok, msg = fsm_pdd.FSMOracle.validate_sequence(
            [TS.REASONING, TS.MEMORY_PERSIST, TS.SANDBOX_COMPUTE, TS.SYNTHESIS],
        )
        self.assertFalse(ok)
        self.assertIn("Order Violation", msg)

        # Closure violation
        ok, msg = fsm_pdd.FSMOracle.validate_sequence([TS.REASONING, TS.SANDBOX_COMPUTE])
        self.assertFalse(ok)
        self.assertIn("Closure Violation", msg)

        # Valid sequences closing in SYNTHESIS, MEMORY_PERSIST, CRITIQUE_GATE
        self.assertEqual(
            fsm_pdd.FSMOracle.validate_sequence(
                [TS.REASONING, TS.CRITIQUE_GATE, TS.MUTATION_PREPARE, TS.MEMORY_PERSIST, TS.SYNTHESIS],
                is_mutation_task=True,
            ),
            (True, "VALID_SEQUENCE"),
        )
        self.assertTrue(fsm_pdd.FSMOracle.validate_sequence([TS.DOC_RESOLUTION, TS.CRITIQUE_GATE])[0])
        self.assertTrue(fsm_pdd.FSMOracle.validate_sequence([TS.SANDBOX_COMPUTE, TS.MEMORY_PERSIST])[0])

    def test_progress_equilibrium_regress_and_harmonic(self) -> None:
        TS = fsm_pdd.TaskState
        ok, margin, status = fsm_pdd.FSMOracle.evaluate_progress_equilibrium([TS.SYNTHESIS], 5000)
        self.assertFalse(ok)
        self.assertLess(margin, 0.0)
        self.assertIn("REGRESS", status)

        ok2, margin2, status2 = fsm_pdd.FSMOracle.evaluate_progress_equilibrium(
            [TS.REASONING, TS.DOC_RESOLUTION, TS.SANDBOX_COMPUTE, TS.CRITIQUE_GATE],
            -100,
        )
        self.assertTrue(ok2)
        self.assertEqual(margin2, 110.0)
        self.assertEqual(status2, "HARMONIC_PROGRESS")

    def test_fuzz_state_machine_engine_intents_and_guards(self) -> None:
        engine = fsm_pdd.FuzzStateMachineEngine(seed=7)
        inv = engine.generate_fuzz_sequences(intent_type="investigation", is_mutation=False, trials=20)
        self.assertGreater(len(inv), 0)

        docs = engine.generate_fuzz_sequences(intent_type="docs_lookup", is_mutation=False, trials=20)
        self.assertGreater(len(docs), 0)

        ref_ro = engine.generate_fuzz_sequences(intent_type="refactoring", is_mutation=False, trials=20)
        self.assertTrue(all(fsm_pdd.TaskState.MUTATION_PREPARE.value not in r["sequence"] for r in ref_ro))

        ref_mut = engine.generate_fuzz_sequences(intent_type="refactoring", is_mutation=True, trials=20)
        self.assertGreater(len(ref_mut), 0)

        # Cover progress-regress filter branch inside generate_fuzz_sequences
        with mock.patch.object(
            fsm_pdd.FSMOracle,
            "evaluate_progress_equilibrium",
            return_value=(False, -5.0, "REGRESS"),
        ):
            self.assertEqual(engine.generate_fuzz_sequences(intent_type="docs_lookup", trials=5), [])

        # Cover duplicate sequence hash dedup branch inside generate_fuzz_sequences
        class _ConstHash:
            def hexdigest(self) -> str:
                return "0" * 64

        with mock.patch("tqr.kernel.fsm_pdd.hashlib.sha256", return_value=_ConstHash()):
            deduped = fsm_pdd.FuzzStateMachineEngine(seed=1).generate_fuzz_sequences(
                intent_type="refactoring", is_mutation=True, trials=40
            )
            self.assertEqual(len(deduped), 1)

    def test_pdd_models_serialization_persistence_and_validation(self) -> None:
        entity = fsm_pdd.ProductEntity("Order", "Customer order", {"id": "str"}, ["id != ''"])
        cap = fsm_pdd.ProductCapability("PlaceOrder", "Create order", ["cart"], ["order"], ["nonempty"], ["saved"])
        iface = fsm_pdd.ProductInterface("CLI", "cli", ["place"], {"type": "object"})
        journey = fsm_pdd.ProductJourney("Checkout", "buyer", ["add", "pay"], "order placed")
        rule = fsm_pdd.ProductRule("R1", "Audit", "All mutations logged", "error")

        model = fsm_pdd.ProductModel(
            name="CoreApp",
            version="1.0.0",
            description="Sample PDD model",
            entities=[entity],
            capabilities=[cap],
            interfaces=[iface],
            journeys=[journey],
            rules=[rule],
        )
        self.assertEqual(model.validate(), [])

        # Roundtrip dict + json + disk save/load
        round_json = fsm_pdd.ProductModel.from_json(model.to_json())
        self.assertEqual(round_json.to_dict(), model.to_dict())

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nested" / "model.json"
            model.save(p)
            loaded = fsm_pdd.ProductModel.load(p)
            self.assertEqual(loaded.name, "CoreApp")
            self.assertEqual(loaded.rules[0].id, "R1")

            with self.assertRaises(FileNotFoundError):
                fsm_pdd.ProductModel.load(Path(td) / "does_not_exist.json")

        # Validation errors: empty name/version, empty item id/name, duplicates
        bad_model = fsm_pdd.ProductModel(
            name="  ",
            version="",
            entities=[
                fsm_pdd.ProductEntity("", "empty"),
                fsm_pdd.ProductEntity("Dup", "first"),
                fsm_pdd.ProductEntity("Dup", "second"),
            ],
            rules=[
                fsm_pdd.ProductRule("", "EmptyId", "stmt"),
                fsm_pdd.ProductRule("R1", "First", "stmt"),
                fsm_pdd.ProductRule("R1", "Second", "stmt"),
            ],
        )
        errs = bad_model.validate()
        self.assertTrue(any("Model name" in e for e in errs))
        self.assertTrue(any("Model version" in e for e in errs))
        self.assertTrue(any("Entity has empty name" in e for e in errs))
        self.assertTrue(any("Duplicate Entity" in e for e in errs))
        self.assertTrue(any("Rule has empty id" in e for e in errs))
        self.assertTrue(any("Duplicate Rule" in e for e in errs))


# ---------------------------------------------------------------------------
# 5. tqr.protocols.ofs
# ---------------------------------------------------------------------------


class TestOfsProtocol(unittest.TestCase):
    """Tests for pure-stdlib YAML subset parser and OFS v1 / legacy validator."""

    def test_yaml_subset_parser_scalars_comments_flow_and_blocks(self) -> None:
        yaml_doc = """---
# Top comment
str_dq: "hello \\"world\\" # not comment\\n\\t\\\\" # inline comment
str_sq: 'it''s # fine' # trailing comment
unquoted_hash: foo#bar
bool_t: true
bool_f: FALSE
null_a: null
null_b: ~
empty_val:
int_val: -42
float_val: 3.14e-2
inline_list: [1, "a, \\"b\\"", 'c, d', [2, 3], {k: true}]
inline_empty_list: []
inline_map: {x: 10, "y:1": 'ok'}
inline_empty_map: {}
folded_clip: >
  line one
  line two

  para two


folded_strip: >-
  alpha
  beta
literal_keep: |+
  raw 1
  raw 2

indented_seq:
  - alpha
  - beta
same_indent_seq:
- first
-
  nested_k: nested_v
-
- id: item1
  tags: [a, b]
- id: item2
  tags: [c]
after_seq_key: done
...
"""
        parsed = ofs.parse_yaml_subset(yaml_doc)
        self.assertEqual(parsed["str_dq"], 'hello "world" # not comment\n\t\\')
        self.assertEqual(parsed["str_sq"], "it's # fine")
        self.assertEqual(parsed["unquoted_hash"], "foo#bar")
        self.assertIs(parsed["bool_t"], True)
        self.assertIs(parsed["bool_f"], False)
        self.assertIsNone(parsed["null_a"])
        self.assertIsNone(parsed["null_b"])
        self.assertIsNone(parsed["empty_val"])
        self.assertEqual(parsed["int_val"], -42)
        self.assertAlmostEqual(parsed["float_val"], 0.0314)
        self.assertEqual(parsed["inline_list"], [1, 'a, "b"', "c, d", [2, 3], {"k": True}])
        self.assertEqual(parsed["inline_empty_list"], [])
        self.assertEqual(parsed["inline_map"], {"x": 10, "y:1": "ok"})
        self.assertEqual(parsed["inline_empty_map"], {})
        self.assertIn("line one line two", parsed["folded_clip"])
        self.assertEqual(parsed["folded_strip"], "alpha beta")
        self.assertTrue(parsed["literal_keep"].startswith("raw 1\nraw 2"))
        self.assertEqual(parsed["indented_seq"], ["alpha", "beta"])
        self.assertEqual(parsed["same_indent_seq"][0], "first")
        self.assertEqual(parsed["same_indent_seq"][1], {"nested_k": "nested_v"})
        self.assertIsNone(parsed["same_indent_seq"][2])
        self.assertEqual(parsed["same_indent_seq"][3], {"id": "item1", "tags": ["a", "b"]})
        self.assertEqual(parsed["same_indent_seq"][4], {"id": "item2", "tags": ["c"]})
        self.assertEqual(parsed["after_seq_key"], "done")

        # Empty document, top-level scalar, top-level sequence, key at EOF, mapping-in-seq at EOF, empty folded para
        self.assertEqual(ofs.parse_yaml_subset("# only comment\n"), {})
        self.assertEqual(ofs.parse_yaml_subset("42\n"), 42)
        self.assertEqual(ofs.parse_yaml_subset("- a\n- b\n"), ["a", "b"])
        self.assertEqual(ofs.parse_yaml_subset("- k: 1\n"), [{"k": 1}])
        self.assertEqual(ofs.parse_yaml_subset("eof_key:\n"), {"eof_key": None})
        self.assertEqual(
            ofs.parse_yaml_subset("k: >-\n  a\n\n\n  b\n"),
            {"k": "a\n\nb"},
        )
        # Quoted keys (double with escape and single with colon) inside _split_key_value
        self.assertEqual(ofs._split_key_value('"a\\"b": 1'), ('a\\"b', "1"))
        self.assertEqual(ofs._split_key_value("'a:b': 2"), ("a:b", "2"))
        self.assertIsNone(ofs._split_key_value(": missing_key"))
        self.assertIsNone(ofs._split_key_value("http://example.com"))
        self.assertIsNone(ofs._parse_scalar("   "))
        self.assertEqual(ofs._parse_node(["   "], 0, 0), (None, 0))

    def test_yaml_subset_parser_error_cases(self) -> None:
        bad_inputs = [
            "a: [1, 2",               # unclosed inline sequence
            "a: {x: 1",               # unclosed inline mapping
            "a: {not_a_kv}",          # invalid inline mapping entry
            'a: "unclosed',           # unclosed double quote
            "a: 'unclosed",           # unclosed single quote
            "a: [1, 'unclosed]",      # unbalanced in _split_top_level
            "\ta: 1",                 # tab indentation
            "items:\n  - a\n    - b", # unexpected indentation in sequence
            "items:\n  - k: 1\n    - bad",     # sequence inside mapping item
            "items:\n  - k: 1\n    not_a_kv",  # invalid mapping line inside sequence item
            "a: 1\n  b: 2",           # unexpected indentation in mapping
            "not_a_mapping_line\nsecond_line", # trailing content after scalar
            "a: 1\nnot_a_mapping",    # invalid mapping syntax
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad!r}"):
                ofs.parse_yaml_subset(bad)

        # Mapping terminating before a top-level sequence item -> trailing error
        with self.assertRaises(ValueError):
            ofs.parse_yaml_subset("a: 1\n- x\n")

    def test_load_yaml_document_pyyaml_and_fallback(self) -> None:
        self.assertEqual(ofs.load_yaml_document(""), {})
        self.assertEqual(ofs.load_yaml_document("a: 1\n"), {"a": 1})
        with self.assertRaises(ValueError):
            ofs.load_yaml_document("- just_a_list\n")
        with self.assertRaises(ValueError):
            ofs.load_yaml_document("a: [1, 2\n")

        # Fallback when PyYAML is not importable
        with mock.patch("tqr.protocols.ofs.importlib.import_module", side_effect=ImportError("no yaml")):
            self.assertEqual(ofs.load_yaml_document("k: v\n"), {"k": "v"})

    def test_validate_ofs_document_canonical_and_legacy_and_paths(self) -> None:
        valid_canonical = {
            "apiVersion": "ofs/v1",
            "kind": "SoftwareFactory",
            "metadata": {
                "name": "demo-factory",
                "private_quarantined": False,
                "allow_public_release": True,
            },
            "workers": [{"id": "w1"}],
            "stages": [{"id": "s1"}],
            "scorers": [{"id": "sc1", "type": "deterministic"}],
        }
        res = ofs.validate_ofs_document(valid_canonical)
        self.assertTrue(res["valid"])
        self.assertEqual(res["schema_format"], "ofs/v1")
        self.assertEqual(res["warnings"], [])

        # Canonical with every possible error & warning
        bad_canonical = {
            "apiVersion": "ofs/v99",
            "kind": "CustomFactory",
            "metadata": {
                "name": "",
                "private_quarantined": "yes",
                "allow_public_release": "no",
            },
            "workers": [],
            "stages": ["not-a-map", {"id": ""}],
            "scorers": [{"id": "sc1", "type": "llm"}],
        }
        res_bad = ofs.validate_ofs_document(bad_canonical)
        self.assertFalse(res_bad["valid"])
        self.assertTrue(any("apiVersion" in e for e in res_bad["errors"]))
        self.assertTrue(any("metadata.name" in e for e in res_bad["errors"]))
        self.assertTrue(any("private_quarantined must be a boolean" in e for e in res_bad["errors"]))
        self.assertTrue(any("allow_public_release must be a boolean" in e for e in res_bad["errors"]))
        self.assertTrue(any("Unrecognized OFS kind" in w for w in res_bad["warnings"]))
        self.assertTrue(any("No deterministic scorer" in w for w in res_bad["warnings"]))

        # Missing kind, missing metadata mapping, missing booleans, quarantine conflict
        res_missing_meta = ofs.validate_ofs_document({"apiVersion": "ofs/v1"})
        self.assertFalse(res_missing_meta["valid"])
        self.assertTrue(any("Missing required field: kind" in e for e in res_missing_meta["errors"]))
        self.assertTrue(any("Missing required mapping: metadata" in e for e in res_missing_meta["errors"]))
        self.assertTrue(any("Missing required boolean: metadata.private_quarantined" in e for e in res_missing_meta["errors"]))
        self.assertTrue(any("Missing required boolean: metadata.allow_public_release" in e for e in res_missing_meta["errors"]))

        conflict_doc = {
            "apiVersion": "ofs/v1",
            "kind": "FactoryFleet",
            "metadata": {
                "name": "fleet",
                "private_quarantined": True,
                "allow_public_release": True,
            },
            "workers": [{"id": "w1"}],
            "stages": [{"id": "s1"}],
            "scorers": [{"id": "sc1", "type": "deterministic"}],
        }
        res_conf = ofs.validate_ofs_document(conflict_doc)
        self.assertFalse(res_conf["valid"])
        self.assertTrue(any("Conflict:" in e for e in res_conf["errors"]))

        # Legacy flat format: valid, missing version, conflict, invalid gates, missing gates warning
        res_leg_ok = ofs.validate_ofs_document({
            "ofs_version": "0.1",
            "name": "legacy-pack",
            "private_quarantined": False,
            "allow_public_release": True,
            "deterministic_gates": ["unit_tests"],
        })
        self.assertTrue(res_leg_ok["valid"])
        self.assertEqual(res_leg_ok["schema_format"], "legacy-flat")

        res_leg_bad = ofs.validate_ofs_document({
            "private_quarantined": True,
            "allow_public_release": True,
            "deterministic_gates": "not-a-list",
        })
        self.assertFalse(res_leg_bad["valid"])
        self.assertTrue(any("ofs_version" in e for e in res_leg_bad["errors"]))
        self.assertTrue(any("Conflict:" in e for e in res_leg_bad["errors"]))
        self.assertTrue(any("deterministic_gates must be a non-empty list" in e for e in res_leg_bad["errors"]))

        res_leg_warn = ofs.validate_ofs_document({"version": "1.0"})
        self.assertTrue(res_leg_warn["valid"])
        self.assertTrue(any("No deterministic_gates" in w for w in res_leg_warn["warnings"]))

        # Path inputs (file, directory containing factory.yaml, missing file, malformed YAML file)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            self.assertFalse(ofs.validate_ofs_document(d / "missing.yaml")["valid"])

            fy = d / "factory.yaml"
            fy.write_text("ofs_version: '1.0'\ndeterministic_gates:\n  - lint\n", encoding="utf-8")
            self.assertTrue(ofs.validate_ofs_document(d)["valid"])
            self.assertTrue(ofs.validate_ofs_document(str(fy))["valid"])

            bad_fy = d / "bad.yaml"
            bad_fy.write_text("- not_a_mapping\n", encoding="utf-8")
            self.assertFalse(ofs.validate_ofs_document(bad_fy)["valid"])

        # Raw YAML string input (valid and malformed)
        self.assertTrue(ofs.validate_ofs_document("ofs_version: '1.0'\ndeterministic_gates: [a]\n")["valid"])
        self.assertFalse(ofs.validate_ofs_document("a: [unclosed\n")["valid"])


# ---------------------------------------------------------------------------
# 6. tqr.protocols.okf
# ---------------------------------------------------------------------------


class TestOkfProtocol(unittest.TestCase):
    """Tests for OKF frontmatter parsing, fallback YAML parser, and invariant checks."""

    def test_normalize_and_date_timestamp_helpers(self) -> None:
        utc_dt = datetime(2026, 4, 1, 12, 0, 0, tzinfo=UTC)
        tz_plus = datetime(2026, 4, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=2)))
        naive_dt = datetime(2026, 4, 1, 12, 0, 0)
        norm = okf._normalize_yaml_value({
            "utc": utc_dt,
            "plus": tz_plus,
            "naive": naive_dt,
            "day": date(2026, 4, 1),
            "okf_version": 0.3,
            "items": [date(2026, 4, 2)],
        })
        self.assertEqual(norm["utc"], "2026-04-01T12:00:00Z")
        self.assertEqual(norm["plus"], "2026-04-01T12:00:00+02:00")
        self.assertEqual(norm["naive"], "2026-04-01T12:00:00")
        self.assertEqual(norm["day"], "2026-04-01")
        self.assertEqual(norm["okf_version"], "0.3")
        self.assertEqual(norm["items"], ["2026-04-02"])

        self.assertTrue(okf._is_valid_iso_date("2026-04-01"))
        self.assertFalse(okf._is_valid_iso_date("2026-02-30"))
        self.assertFalse(okf._is_valid_iso_date("not-a-date"))

        self.assertTrue(okf._is_valid_iso_timestamp("2026-04-01"))
        self.assertTrue(okf._is_valid_iso_timestamp("2026-04-01T10:20:30Z"))
        self.assertFalse(okf._is_valid_iso_timestamp(""))
        self.assertFalse(okf._is_valid_iso_timestamp("2026-02-30"))
        self.assertFalse(okf._is_valid_iso_timestamp("2026-02-30T10:20:30Z"))

    def test_fallback_yaml_parser_helpers_and_import_error_path(self) -> None:
        self.assertEqual(okf._parse_scalar(""), "")
        self.assertEqual(okf._parse_scalar('"quoted"'), "quoted")
        self.assertEqual(okf._parse_scalar("'single'"), "single")
        self.assertIs(okf._parse_scalar("true"), True)
        self.assertIs(okf._parse_scalar("false"), False)
        self.assertIsNone(okf._parse_scalar("null"))
        self.assertEqual(okf._parse_scalar("[]"), [])
        self.assertEqual(okf._parse_scalar('[1, "a, b", {k: true}, [2]]'), [1, "a, b", {"k": True}, [2]])
        self.assertEqual(okf._parse_scalar("{a: 1, bad_entry, b: false}"), {"a": 1, "b": False})
        self.assertEqual(okf._parse_scalar("-12"), -12)
        self.assertIsNone(okf._parse_yaml_key_val("https://example.com"))

        block = """# comment
  stray_indented: ignored
no_colon_line
title: "Spec Doc"
empty_block:
status: stable
tags:
  - alpha
  - beta
generated:
  by: agent-a
  at: 2026-04-01T00:00:00Z
verified:
  - by: reviewer-b
    at: 2026-04-02T00:00:00Z
  -
    by: reviewer-c
    at: 2026-04-03T00:00:00Z
  -
    plain continuation text
  stray_misaligned_item
"""
        parsed = okf._fallback_parse_yaml_block(block)
        self.assertEqual(parsed["title"], "Spec Doc")
        self.assertIsNone(parsed["empty_block"])
        self.assertEqual(parsed["tags"], ["alpha", "beta"])
        self.assertEqual(parsed["generated"]["by"], "agent-a")
        self.assertEqual(parsed["verified"][0]["by"], "reviewer-b")
        self.assertEqual(parsed["verified"][1]["by"], "reviewer-c")
        self.assertEqual(parsed["verified"][2], "plain continuation text")

        # Exercise parse_frontmatter ImportError fallback
        doc = "---\ntype: guide\ntitle: Fallback\nstatus: draft\ngenerated:\n  by: a1\n  at: 2026-04-01\n---\nBody\n"
        real_import = builtins.__import__

        def block_yaml(name: str, *args: object, **kwargs: object) -> object:
            if name == "yaml":
                raise ImportError("yaml disabled")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=block_yaml):
            fm, body = okf.parse_frontmatter(doc)
            self.assertEqual(fm["title"], "Fallback")
            self.assertEqual(body, "Body\n")

    def test_parse_frontmatter_and_extract_verifiers(self) -> None:
        self.assertEqual(okf.parse_frontmatter("No frontmatter here"), ({}, "No frontmatter here"))
        self.assertEqual(okf.parse_frontmatter("---\ntitle: Unclosed\nbody"), ({}, "---\ntitle: Unclosed\nbody"))
        fm, body = okf.parse_frontmatter("---\r\ntitle: Win\r\n---\r\nBody")
        self.assertEqual(fm["title"], "Win")
        self.assertEqual(body, "Body")

        self.assertEqual(okf._extract_verifiers("rev-1"), ["rev-1"])
        self.assertEqual(okf._extract_verifiers({"by": "rev-2"}), ["rev-2"])
        self.assertEqual(okf._extract_verifiers(["rev-3", {"by": "rev-4"}]), ["rev-3", "rev-4"])

    def test_validate_okf_document_all_rules(self) -> None:
        # Missing frontmatter
        res_empty = okf.validate_okf_document("# Just markdown")
        self.assertFalse(res_empty.valid)
        self.assertIn("Missing or empty", res_empty.errors[0])

        # Valid OKF v0.3 document
        valid_md = """---
okf_version: v0.3
type: reference
title: Architecture Guide
status: stable
generated:
  by: author-agent
  at: 2026-04-01T10:00:00Z
verified:
  - by: verifier-agent
    at: 2026-04-02T11:00:00Z
stale_after: 2026-12-31
tags: [core, spec]
---
Body content.
"""
        res_ok = okf.validate_okf_document(valid_md)
        self.assertTrue(res_ok.valid)
        self.assertEqual(res_ok.frontmatter["okf_version"], "0.3")

        # Valid bundle root (okf_version without type)
        bundle_res = okf.validate_okf_frontmatter({
            "okf_version": "0.2",
            "title": "Knowledge Bundle",
            "description": "Clean bundle",
            "license": "MIT",
        })
        self.assertTrue(bundle_res.valid)

        # Violations: unsupported version, missing required fields, bad status, bad generated, bad verified.at,
        # self-verification via author fallback, invalid stale_after, invalid tags
        bad_res = okf.validate_okf_frontmatter({
            "okf_version": "9.9",
            "type": "guide",
            "title": "",
            "status": "archived",
            "generated": "not-a-dict",
            "author": "SameActor",
            "verified": [{"by": "sameactor", "at": "2026-02-30"}],
            "stale_after": "2026-02-30",
            "tags": ["ok", 123],
        })
        self.assertFalse(bad_res.valid)
        joined = "\n".join(bad_res.errors)
        self.assertIn("Unsupported okf_version", joined)
        self.assertIn("Missing required OKF field: title", joined)
        self.assertIn("Invalid OKF status", joined)
        self.assertIn("OKF generated must be a mapping", joined)
        self.assertIn("verified.at must be a valid ISO timestamp", joined)
        self.assertIn("author != verifier violated", joined)
        self.assertIn("stale_after must be a valid ISO calendar date", joined)
        self.assertIn("tags must be a list of strings", joined)

        # generated dict with missing by and invalid at
        bad_gen = okf.validate_okf_frontmatter({
            "type": "guide",
            "title": "Doc",
            "status": "review",
            "generated": {"by": "  ", "at": "bad-ts"},
        })
        self.assertFalse(bad_gen.valid)
        self.assertTrue(any("generated.by" in e for e in bad_gen.errors))
        self.assertTrue(any("generated.at" in e for e in bad_gen.errors))


# ---------------------------------------------------------------------------
# 7. tqr.protocols.quipu
# ---------------------------------------------------------------------------


class TestQuipuProtocol(unittest.TestCase):
    """Tests for QUIPU attestation, hash chain, QLAW_11/QLAW_12, and OpenAPI projection."""

    def test_attestation_and_canonical_bytes(self) -> None:
        # bytes, str, dict, list canonicalization
        self.assertEqual(len(quipu.compute_sha256(b"raw-bytes")), 64)
        self.assertEqual(len(quipu.compute_sha256("raw-str")), 64)
        self.assertEqual(
            quipu.compute_sha256({"b": 2, "a": 1}),
            quipu.compute_sha256({"a": 1, "b": 2}),
        )
        self.assertEqual(len(quipu.compute_merkle_root(["x", "y"])), 64)

        att = quipu.attest_payload(
            "artifact-1",
            {"k": "v"},
            metadata={"env": "test"},
            created_at="2026-04-01T00:00:00Z",
        )
        self.assertTrue(quipu.verify_attestation(att, {"k": "v"}))
        self.assertFalse(quipu.verify_attestation(att, {"k": "tampered"}))
        d = att.to_dict()
        self.assertEqual(d["subject"], "artifact-1")

        # Tampered merkle root fails verification
        tampered = quipu.QuipuAttestation(
            attestation_id=att.attestation_id,
            subject=att.subject,
            sha256=att.sha256,
            merkle_root="f" * 64,
            created_at=att.created_at,
            metadata=att.metadata,
        )
        self.assertFalse(quipu.verify_attestation(tampered, {"k": "v"}))

    def test_hash_chain_valid_and_corrupted(self) -> None:
        with self.assertRaises(ValueError):
            quipu.format_quipu_record(["not", "a", "dict"])  # type: ignore[arg-type]

        # Empty chain is valid
        self.assertEqual(quipu.verify_quipu_chain([]), (True, []))

        r0 = quipu.format_quipu_record({"seq": 0, "amount": 10})
        r1 = quipu.format_quipu_record({"seq": 1, "amount": 20}, prev_hash=r0["record_hash"])
        self.assertEqual(quipu.verify_quipu_chain([r0, r1]), (True, []))

        # Non-dict, wrong prev_hash, non-dict columns, missing record_hash, tampered hash
        tampered_r1 = dict(r1)
        tampered_r1["columns"] = {"seq": 1, "amount": 999}
        ok, errs = quipu.verify_quipu_chain([
            "not-a-dict",
            {"prev_hash": "bad", "columns": "not-a-dict", "record_hash": "x"},
            {"prev_hash": "bad", "columns": {"a": 1}, "record_hash": 123},
            tampered_r1,
        ])
        self.assertFalse(ok)
        self.assertTrue(any("must be a mapping" in e for e in errs))
        self.assertTrue(any("columns must be a dictionary" in e for e in errs))
        self.assertTrue(any("missing string record_hash" in e for e in errs))
        self.assertTrue(any("record_hash verification failed" in e for e in errs))

    def test_verify_quipu_v21_schema_refs_and_fallback(self) -> None:
        with self.assertRaises(TypeError):
            quipu.verify_quipu_v21_document(["not-a-map"])  # type: ignore[arg-type]

        # Valid schema-first document with $defs, @components, $ref with RFC6901 escape, @data, @records
        rec0 = quipu.format_quipu_record({"id": "rec-1"})
        valid_doc = {
            "@info": {"title": "Ledger Spec", "version": "1.0.0"},
            "$defs": {
                "Item/One": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
                "BoolTrue": True,
            },
            "@components": {
                "schemas": {
                    "TagList": {
                        "type": ["array", "null"],
                        "items": {"type": "string"},
                        "enum": [["a"], None],
                        "discriminator": {"propertyName": "kind"},
                        "$defs": {"Local": {"type": "integer"}},
                    }
                }
            },
            "@schema": {
                "type": "object",
                "properties": {
                    "item": {"$ref": "#/$defs/Item~1One"},
                },
                "required": ["item"],
                "allOf": [{"type": "object"}],
            },
            "@data": {"item": {"name": "widget"}},
            "@records": [rec0],
        }
        res_ok = quipu.verify_quipu_v21_document(valid_doc)
        self.assertTrue(res_ok["valid"], res_ok["errors"])
        self.assertIn("QLAW_03_HASH_CHAIN", res_ok["laws_checked"])
        self.assertEqual(res_ok["refs_verified"], 1)

        # Invalid @data against valid schema (with jsonschema AND with stdlib fallback)
        bad_data_doc = dict(valid_doc)
        bad_data_doc["@data"] = {}
        res_bad_data = quipu.verify_quipu_v21_document(bad_data_doc)
        self.assertFalse(res_bad_data["valid"])

        real_import = builtins.__import__

        def block_jsonschema(name: str, *args: object, **kwargs: object) -> object:
            if name == "jsonschema":
                raise ImportError("jsonschema disabled")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=block_jsonschema):
            res_fb_err = quipu.verify_quipu_v21_document(bad_data_doc)
            self.assertFalse(res_fb_err["valid"])
            self.assertTrue(any("Missing required property 'item'" in e for e in res_fb_err["errors"]))
            res_fb_ok = quipu.verify_quipu_v21_document(valid_doc)
            self.assertTrue(res_fb_ok["valid"])

        # Non-pointer local resolve check
        self.assertEqual(quipu._resolve_local_json_pointer({}, "external"), (False, None))

        # Comprehensive QLAW_11 + QLAW_12 + QLAW_03 violations
        bad_doc = {
            "@info": "not-a-dict",
            "$defs": "not-a-dict",
            "@schema": {
                "type": "bogus_type",
                "oneOf": [],
                "anyOf": [123],
                "enum": [],
                "discriminator": {"propertyName": ""},
                "properties": "not-a-dict",
            },
            "@components": {
                "schemas": {
                    "BadUnion": {"type": ["string", "invalid_t"]},
                    "BadTypeKind": {"type": 99},
                    "ExtRef": {"$ref": "https://example.com/schema.json"},
                    "Dangling": {"$ref": "#/$defs/Missing"},
                    "Cycle": {"$ref": "#/@components/schemas/Cycle"},
                }
            },
            "@records": [{"prev_hash": "wrong", "columns": {}, "record_hash": "wrong"}],
        }
        res_bad = quipu.verify_quipu_v21_document(bad_doc)
        self.assertFalse(res_bad["valid"])
        joined = "\n".join(res_bad["errors"])
        self.assertIn("@info must be an object", joined)
        self.assertIn("$defs must be a mapping", joined)
        self.assertIn("Invalid JSON Schema type", joined)
        self.assertIn("'oneOf' must be a non-empty array", joined)
        self.assertIn("must be an object or boolean", joined)
        self.assertIn("'enum' must be a non-empty array", joined)
        self.assertIn("DiscriminatorObject", joined)
        self.assertIn("'properties' must be an object", joined)
        self.assertIn("Invalid type union", joined)
        self.assertIn("must be a string or list", joined)
        self.assertIn("External or non-pointer $ref", joined)
        self.assertIn("Unresolved $ref target", joined)
        self.assertIn("Direct self-referential $ref cycle", joined)
        self.assertIn("prev_hash mismatch", joined)

        # @info mapping with empty title & version
        res_info = quipu.verify_quipu_v21_document({"@info": {"title": "", "version": ""}})
        self.assertFalse(res_info["valid"])
        self.assertEqual(len(res_info["errors"]), 2)

    def test_quipu_to_openapi_31_projection(self) -> None:
        doc = {
            "@info": {"title": "Demo API", "version": "2.1.0", "description": "Spec"},
            "$defs": {"Item": {"type": "string"}},
            "@components": {"schemas": {"Entry": {"type": "object"}}},
            "@schema": {"type": "object"},
            "@paths": {"/health": {"get": {"summary": "Health"}}},
            "@operations": {
                "skip_me": "not-a-dict",
                "createItem": {"path": "/items", "method": "POST", "summary": "Create", "description": "Desc"},
                "runCheck": {},
            },
        }
        spec = quipu.quipu_to_openapi_31(doc)
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertIn("Entry", spec["components"]["schemas"])
        self.assertIn("Item", spec["components"]["schemas"])
        self.assertIn("RootSchema", spec["components"]["schemas"])
        self.assertIn("/health", spec["paths"])
        self.assertIn("/items", spec["paths"])
        self.assertIn("/operations/runCheck", spec["paths"])


# ---------------------------------------------------------------------------
# 8. tqr.protocols.toon
# ---------------------------------------------------------------------------


class TestToonProtocol(unittest.TestCase):
    """Tests for TOON lossless encoding/decoding across all scalar/nested edge cases."""

    def test_encode_decode_lossless_roundtrip_all_types(self) -> None:
        records = [
            {
                "id": 1,
                "name": "plain",
                "ambig_bool": "true",
                "ambig_num": "42.5",
                "ambig_empty": "",
                "ambig_quote": '"quoted"',
                "ambig_arr": "[1,2]",
                "special_chars": "a|b\\c\nd\re",
                "flag_t": True,
                "flag_f": False,
                "nothing": None,
                "flt": 3.14159,
                "pos_inf": float("inf"),
                "neg_inf": float("-inf"),
                "nested_list": [1, "x|y", {"k": True}],
                "nested_dict": {"a": 1, "b": None},
                "col|pipe": "val",
            },
            {
                "id": 2,
                "name": "second",
                "flt": float("nan"),
                # Intentionally omit other keys to verify `_MISSING` (`~`) preservation
            },
        ]
        encoded = toon.encode_toon(records)
        decoded = toon.decode_toon(encoded)
        self.assertEqual(len(decoded), 2)
        self.assertEqual(decoded[0], records[0])
        self.assertEqual(decoded[1]["id"], 2)
        self.assertEqual(decoded[1]["name"], "second")
        self.assertTrue(math.isnan(decoded[1]["flt"]))
        self.assertNotIn("ambig_bool", decoded[1])

    def test_unescape_unknown_sequence_and_zero_col_and_empty(self) -> None:
        self.assertEqual(toon._unescape_cell("a\\xb\\|c\\\\d\\ne\\rf"), "a\\xb|c\\d\ne\rf")

        # Empty records and empty string
        self.assertEqual(toon.encode_toon([]), "@cols:")
        self.assertEqual(toon.decode_toon(""), [])
        self.assertEqual(toon.decode_toon("@cols:"), [])
        self.assertEqual(toon.decode_toon("@cols: a|b"), [])
        self.assertEqual(toon.decode_toon("@cols:a|b\n1|2\n"), [{"a": 1, "b": 2}])
        self.assertEqual(toon.decode_toon("@cols: a|b\r\n1|2\r\n"), [{"a": 1, "b": 2}])

        # 0-column records (list of empty dicts)
        enc_empty_dicts = toon.encode_toon([{}, {}])
        self.assertEqual(toon.decode_toon(enc_empty_dicts), [{}, {}])

    def test_encode_decode_error_conditions(self) -> None:
        with self.assertRaises(TypeError):
            toon.encode_toon("not-a-list")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            toon.encode_toon(["not-a-dict"])  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            toon.encode_toon([{"bad": {1, 2, 3}}])
        with self.assertRaises(TypeError):
            toon.decode_toon(123)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "Invalid TOON header"):
            toon.decode_toon("wrong_header\n1|2")
        with self.assertRaisesRegex(ValueError, "expected empty row"):
            toon.decode_toon("@cols:\nnon_empty_row")
        with self.assertRaisesRegex(ValueError, "expected 2 columns"):
            toon.decode_toon("@cols: a|b\nonly_one")


# ---------------------------------------------------------------------------
# 9. tqr.protocols.qloom
# ---------------------------------------------------------------------------


class TestQloomProtocol(unittest.TestCase):
    """Tests for QLOOM/2.0 DAG weave, Bernstein checks, sealing, projection, and verification."""

    def test_path_overlap_and_bernstein_conflicts(self) -> None:
        self.assertTrue(qloom._paths_overlap("a//b/", "a/b/c.py"))
        self.assertTrue(qloom._paths_overlap("/", "src/x.py"))
        self.assertFalse(qloom._paths_overlap("src/a", "src/ab"))

        t_a = qloom.WeaveTask("a", read_set=frozenset({"r1"}), write_set=frozenset({"w1", "shared"}))
        t_b = qloom.WeaveTask("b", read_set=frozenset({"w1"}), write_set=frozenset({"r1", "shared"}))
        conflicts = qloom.check_bernstein_disjoint([t_a, t_b], wave_index=0)
        ctypes_found = {c.conflict_type for c in conflicts}
        self.assertEqual(ctypes_found, {"write_write", "write_read", "read_write"})

    def test_verify_weave_empty_valid_duplicates_missing_and_cycles(self) -> None:
        # Empty weave
        empty_res = qloom.verify_weave([])
        self.assertTrue(empty_res.valid)
        self.assertEqual(empty_res.waves, ())

        # Valid 2-wave DAG
        tasks = [
            qloom.WeaveTask("t1", write_set=frozenset({"src/a.py"})),
            qloom.WeaveTask("t2", write_set=frozenset({"src/b.py"})),
            qloom.WeaveTask("t3", depends_on=("t1", "t2"), read_set=frozenset({"src/a.py", "src/b.py"})),
        ]
        res = qloom.verify_weave(tasks)
        self.assertTrue(res.valid)
        self.assertEqual(res.waves, (("t1", "t2"), ("t3",)))

        # Duplicate task_id and unknown dependency
        bad_res = qloom.verify_weave([
            qloom.WeaveTask("t1"),
            qloom.WeaveTask("t1", depends_on=("ghost",)),
        ])
        self.assertFalse(bad_res.valid)
        self.assertTrue(any("Duplicate task_id" in e for e in bad_res.errors))
        self.assertTrue(any("unknown task" in e for e in bad_res.errors))

        # Cycle in DAG
        cyc_res = qloom.verify_weave([
            qloom.WeaveTask("a", depends_on=("b",)),
            qloom.WeaveTask("b", depends_on=("a",)),
        ])
        self.assertFalse(cyc_res.valid)
        self.assertTrue(any("Cycle detected" in e for e in cyc_res.errors))

    def test_seal_projection_and_verify_qloom_packet(self) -> None:
        base_pkt = {
            "@pulse": {"status": "ok"},
            "@loom": {"notes": "context"},
            "@weave": {
                "tasks": [
                    {"task_id": "a", "write_set": ["x.py"]},
                    {"task_id": "b", "depends_on": ["a"], "read_set": ["x.py"]},
                ]
            },
            "@contracts": {"max_ms": 100},
            "@vault": {"quarantined": "sk-" + "z" * 24},
        }
        sealed = qloom.seal_qloom_packet(base_pkt)
        self.assertEqual(sealed["version"], qloom.QLOOM_VERSION)

        # Projection levels L0..L4 + invalid
        for lvl in ("l0", "L1", "L2", "L3", "L4"):
            proj = qloom.project_qloom_level(sealed, level=lvl)
            self.assertEqual(proj["projection_level"], lvl.upper())
        with self.assertRaises(ValueError):
            qloom.project_qloom_level(sealed, level="L9")

        # Valid dict & valid JSON string (note @vault secret is quarantined from Gate-0)
        self.assertTrue(qloom.verify_qloom_packet(sealed)["valid"])
        self.assertTrue(qloom.verify_qloom_packet(json.dumps(sealed))["valid"])

        # Invalid JSON syntax and non-object JSON root
        bad_json = qloom.verify_qloom_packet("{invalid json")
        self.assertFalse(bad_json["valid"])
        self.assertEqual(bad_json["findings"][0]["law"], "LAW_00_SYNTAX")

        non_obj = qloom.verify_qloom_packet("[1, 2, 3]")
        self.assertFalse(non_obj["valid"])
        self.assertEqual(non_obj["findings"][0]["law"], "LAW_00_SYNTAX")

        # Tampered seal + Gate-0 hit + @weave list with Bernstein conflict + wire ceiling exceeded
        tampered = {
            "@pulse": {"cmd": "shell" + "=True"},
            "@weave": [
                {"id": "w1", "write_set": ["shared.py"]},
                {"id": "w2", "write_set": ["shared.py"]},
            ],
            "@seal": {"algorithm": "sha256", "sha256": "0" * 64},
        }
        res_tampered = qloom.verify_qloom_packet(tampered, max_wire_chars=20)
        self.assertFalse(res_tampered["valid"])
        laws = {f["law"] for f in res_tampered["findings"]}
        self.assertIn("LAW_01_KNOT_SEAL", laws)
        self.assertIn("LAW_02_GATE0", laws)
        self.assertIn("LAW_03_BERNSTEIN_WEAVE", laws)
        self.assertIn("LAW_07_CEILING", laws)

        # @weave DAG error (cycle) inside packet
        cyc_pkt = {
            "@weave": [
                {"task_id": "x", "depends_on": ["y"]},
                {"task_id": "y", "depends_on": ["x"]},
            ]
        }
        res_cyc = qloom.verify_qloom_packet(cyc_pkt)
        self.assertFalse(res_cyc["valid"])
        self.assertTrue(any(f["law"] == "LAW_03_BERNSTEIN_WEAVE" for f in res_cyc["findings"]))


# ---------------------------------------------------------------------------
# 10. tqr.protocols.gate0
# ---------------------------------------------------------------------------


class TestGate0Protocol(unittest.TestCase):
    """Tests for Gate-0 text scanner, extra rules, and hook budget enforcer."""

    def test_scan_text_all_builtin_rules_and_to_dict(self) -> None:
        self.assertEqual(gate0.scan_text(""), [])
        self.assertEqual(gate0.scan_text("Clean ASCII report with zero issues.\n"), [])

        # BiDi (two control chars on line 1 -> deduplicated), secret, loopback, RFC1918, shell, DOM XSS
        payload = "\n".join([
            "bidi \u202e and \u202d on line one",
            "token " + "gh" + "p_" + "A" * 22,
            "key " + "-----BEGIN " + "RSA PRIVATE KEY-----",
            "addr " + "127." + "0.0.1 and " + "local" + "host and " + "10." + "0.0.5",
            "exec subprocess.run('ls', " + "shell" + "=True)",
            "sys " + "os." + "system('id')",
            "xss el." + "inner" + "HTML = user_input",
            "xss2 " + "document." + "write(x)",
        ])
        hits = gate0.scan_text(payload, allow_loopback=False)
        rule_ids = [h.rule_id for h in hits]
        self.assertEqual(rule_ids.count("CWE_1333_TROJAN_BIDI"), 1)
        self.assertIn("RULE_07_SECRET_LEAK", rule_ids)
        self.assertIn("RULE_13_NO_LOCALHOST", rule_ids)
        self.assertIn("CWE_78_SHELL_INJECTION", rule_ids)
        self.assertIn("CWE_79_DOM_XSS", rule_ids)

        # Gate0Violation.to_dict()
        as_dict = hits[0].to_dict()
        self.assertEqual(set(as_dict.keys()), {"rule_id", "message", "line", "severity"})

        # allow_loopback=True suppresses loopback/RFC1918 rule
        loopback_line = "connect " + "127." + "0.0.1 and " + "192." + "168.1.2"
        self.assertEqual(gate0.scan_text(loopback_line, allow_loopback=True), [])
        self.assertEqual(len(gate0.scan_text(loopback_line, allow_loopback=False)), 1)

    def test_scan_text_extra_rules_variants(self) -> None:
        def empty_callable(_text: str) -> list[object]:
            return []

        def mixed_callable(_text: str) -> list[object]:
            return [
                gate0.Gate0Violation("CUSTOM_DC", "from dataclass", line=1, severity="MEDIUM"),
                {"rule_id": "CUSTOM_DICT", "message": "from dict", "line": 2, "severity": "LOW"},
            ]

        extra = [
            empty_callable,
            mixed_callable,
            {"rule_id": "REGEX_STR", "pattern": r"FORBIDDEN_\d+", "message": "str regex"},
            {"rule_id": "REGEX_COMP", "pattern": re.compile(r"BAD_TOKEN"), "message": "compiled regex"},
            {"rule_id": "BAD_SPEC", "pattern": 12345},
            999,  # non-callable, non-dict ignored safely
        ]
        hits = gate0.scan_text("line1 FORBIDDEN_7\nline2 BAD_TOKEN", extra_rules=extra)
        ids = {h.rule_id for h in hits}
        self.assertEqual(ids, {"CUSTOM_DC", "CUSTOM_DICT", "REGEX_STR", "REGEX_COMP"})

    def test_enforce_hook_budget_all_modes(self) -> None:
        with self.assertRaises(ValueError):
            gate0.enforce_hook_budget("abc", max_chars=0)

        # Within budget
        self.assertEqual(gate0.enforce_hook_budget("short", max_chars=50), "short")

        # Plain text truncation with marker
        plain = "x" * 200
        trunc_plain = gate0.enforce_hook_budget(plain, max_chars=80)
        self.assertLessEqual(len(trunc_plain), 80)
        self.assertIn("[TRUNCATED", trunc_plain)

        # Plain text tiny budget (<= len(marker))
        tiny_plain = gate0.enforce_hook_budget("abcdefghij", max_chars=5)
        self.assertEqual(tiny_plain, "abcde")

        # Looks like JSON braces but malformed JSON -> falls back to text truncation
        bad_json = "{" + ("a" * 150) + "}"
        trunc_bad_json = gate0.enforce_hook_budget(bad_json, max_chars=60)
        self.assertLessEqual(len(trunc_bad_json), 60)
        self.assertIn("[TRUNCATED", trunc_bad_json)

        # Valid JSON object truncated into valid JSON envelope (with quotes forcing escape-shrink loop)
        big_json = json.dumps({"msg": 'quote"and\\slash\n' * 30})
        trunc_json = gate0.enforce_hook_budget(big_json, max_chars=120)
        self.assertLessEqual(len(trunc_json), 120)
        parsed = json.loads(trunc_json)
        self.assertTrue(parsed["truncated"])

        # Valid JSON object with tight budget -> minimal {"truncated":true}
        tight_json = gate0.enforce_hook_budget(big_json, max_chars=25)
        self.assertEqual(tight_json, '{"truncated":true}')

        # Valid JSON object with ultra-tiny budget (< len('{"truncated":true}')) -> hard slice
        ultra_tiny = gate0.enforce_hook_budget(big_json, max_chars=5)
        self.assertEqual(len(ultra_tiny), 5)


if __name__ == "__main__":
    unittest.main()
