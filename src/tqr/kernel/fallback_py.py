"""Pure-Python stdlib dual-kernel fallback implementation (AC-9)."""

from __future__ import annotations

import bisect
import hashlib
import heapq
import math
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


@runtime_checkable
class KernelBackend(Protocol):
    """Unified interface satisfied by both Rust native and Python fallback kernels."""

    backend_name: str

    def scan_bytes(
        self, data: bytes, patterns: Sequence[bytes]
    ) -> list[tuple[int, int, int]]:
        """Scan bytes for needle patterns, returning sorted (pattern_idx, byte_offset, line_no)."""
        ...

    def sha256_hex(self, data: bytes) -> str:
        """Compute lowercase hexadecimal SHA-256 digest."""
        ...

    def merkle_root(self, leaves: Sequence[str]) -> str:
        """Compute deterministic binary SHA-256 Merkle root over leaf strings or hex digests."""
        ...

    def kahn_toposort(
        self, nodes: Sequence[str], edges: Sequence[tuple[str, str]]
    ) -> list[str]:
        """Deterministically sort a DAG using Kahn's algorithm with lexicographic tie-breaking."""
        ...

    def rrf_score(
        self, rankings: Sequence[Sequence[str]], *, k: int = 60
    ) -> list[tuple[str, float]]:
        """Compute Reciprocal Rank Fusion scores sorted by (-score, doc_id)."""
        ...

    def fast_search_bytes(
        self,
        data: bytes,
        needle: bytes,
        *,
        case_insensitive: bool = False,
        max_hits: int = 100,
    ) -> list[tuple[int, int]]:
        """Fast bounded byte/text search returning (byte_offset, 1-based line) pairs."""
        ...

    def palace_ppr(
        self,
        nodes: Sequence[str],
        edges: Sequence[tuple[str, str, float, bool]],
        seeds: Sequence[str],
        *,
        damping: float = 0.85,
        max_iter: int = 50,
        tol: float = 1e-6,
    ) -> list[tuple[str, float]]:
        """Compute weighted Knowledge Palace Personalized PageRank sorted by (-score, node)."""
        ...

    def pulse_rollup(
        self,
        latencies_ms: Sequence[float],
        error_flags: Sequence[int],
        *,
        window_secs: float = 300.0,
    ) -> tuple[int, float, float, float, float, int]:
        """Compute Pulse ring telemetry rollup (total, rps, p50_ms, p95_ms, p99_ms, errors)."""
        ...

    def palace_subset(
        self,
        items: Sequence[tuple[str, float, int]],
        *,
        max_items: int = 20,
        max_cost: int | None = 2000,
    ) -> list[str]:
        """Select bounded subset of palace items (id, score, cost) within max_items and max_cost."""
        ...

    def palace_fsrs(
        self,
        stability: float,
        difficulty: float,
        rating: int,
        *,
        elapsed_days: float = 0.0,
        desired_retention: float = 0.9,
    ) -> tuple[float, float, float, int]:
        """Compute FSRS v5 schedule (next_stability, next_difficulty, retrievability, scheduled_days)."""
        ...

    def redact_pii(self, text: str) -> str:
        """Redact emails, secret tokens, and IPv4 addresses from UTF-8 text."""
        ...

    def symbol_extract(self, data: bytes) -> list[tuple[str, str, int]]:
        """Extract code symbols (kind, name, 1-based line) from source bytes."""
        ...


def scan_bytes_py(
    data: bytes, patterns: Sequence[bytes]
) -> list[tuple[int, int, int]]:
    """Domain-agnostic byte scanner returning sorted (pattern_index, byte_offset, 1-based line).

    Precomputes newline offsets once in O(N) and resolves line numbers via binary search
    in O(log L) per hit, avoiding quadratic O(N * hits) line recounting.
    """
    if not data or not patterns:
        return []

    newline_offsets: list[int] = []
    nl_pos = data.find(b"\n")
    while nl_pos != -1:
        newline_offsets.append(nl_pos)
        nl_pos = data.find(b"\n", nl_pos + 1)

    hits: list[tuple[int, int, int]] = []
    for pattern_idx, needle in enumerate(patterns):
        if not needle:
            continue
        start = 0
        while True:
            pos = data.find(needle, start)
            if pos == -1:
                break
            line_no = bisect.bisect_left(newline_offsets, pos) + 1
            hits.append((pattern_idx, pos, line_no))
            start = pos + 1
    hits.sort(key=lambda item: (item[1], item[0]))
    return hits


def sha256_hex_py(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest via hashlib."""
    return hashlib.sha256(data).hexdigest()


def merkle_root_py(leaves: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root matching tqr_core_rs bit-for-bit."""
    if not leaves:
        return sha256_hex_py(b"")

    level: list[str] = [
        leaf.lower() if _is_sha256_hex(leaf) else sha256_hex_py(leaf.encode("utf-8"))
        for leaf in leaves
    ]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            combined = (level[idx] + level[idx + 1]).encode("ascii")
            next_level.append(sha256_hex_py(combined))
        level = next_level
    return level[0]


def kahn_toposort_py(
    nodes: Sequence[str], edges: Sequence[tuple[str, str]]
) -> list[str]:
    """Lexicographically deterministic Kahn topological sort over DAG (u -> v)."""
    unique_nodes = list(dict.fromkeys(nodes))
    node_set = set(unique_nodes)
    adjacency: dict[str, set[str]] = {node: set() for node in unique_nodes}
    indegree: dict[str, int] = dict.fromkeys(unique_nodes, 0)

    for src, dst in edges:
        if src not in node_set:
            raise ValueError(f"Unknown edge source node: {src!r}")
        if dst not in node_set:
            raise ValueError(f"Unknown edge target node: {dst!r}")
        if dst not in adjacency[src]:
            adjacency[src].add(dst)
            indegree[dst] += 1

    ready: list[str] = [node for node, deg in indegree.items() if deg == 0]
    heapq.heapify(ready)

    order: list[str] = []
    while ready:
        current = heapq.heappop(ready)
        order.append(current)
        for neighbor in sorted(adjacency[current]):
            indegree[neighbor] -= 1
            if indegree[neighbor] == 0:
                heapq.heappush(ready, neighbor)

    if len(order) != len(unique_nodes):
        remaining = sorted(node for node, deg in indegree.items() if deg > 0)
        raise ValueError(f"Cycle detected in DAG involving nodes: {remaining}")
    return order


def rrf_score_py(
    rankings: Sequence[Sequence[str]], *, k: int = 60
) -> list[tuple[str, float]]:
    """Compute Reciprocal Rank Fusion over multiple ranked document ID sequences."""
    if k <= 0:
        raise ValueError(f"RRF constant k must be positive, got {k}")
    scores: dict[str, float] = {}
    for ranking in rankings:
        seen: set[str] = set()
        for rank_idx, doc_id in enumerate(ranking, start=1):
            if doc_id in seen:
                continue
            seen.add(doc_id)
            scores[doc_id] = scores.get(doc_id, 0.0) + (1.0 / (k + rank_idx))
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


def fast_search_bytes_py(
    data: bytes,
    needle: bytes,
    *,
    case_insensitive: bool = False,
    max_hits: int = 100,
) -> list[tuple[int, int]]:
    """Pure-Python bounded byte search matching `tqr_core_rs::fast_search_bytes`."""
    if not data or not needle or len(needle) > len(data) or max_hits <= 0:
        return []

    newline_offsets: list[int] = []
    nl_pos = data.find(b"\n")
    while nl_pos != -1:
        newline_offsets.append(nl_pos)
        nl_pos = data.find(b"\n", nl_pos + 1)

    haystack = data.lower() if case_insensitive else data
    target = needle.lower() if case_insensitive else needle
    hits: list[tuple[int, int]] = []
    start = 0
    while len(hits) < max_hits:
        pos = haystack.find(target, start)
        if pos == -1:
            break
        line_no = bisect.bisect_left(newline_offsets, pos) + 1
        hits.append((pos, line_no))
        start = pos + 1
    return hits


def palace_ppr_py(
    nodes: Sequence[str],
    edges: Sequence[tuple[str, str, float, bool]],
    seeds: Sequence[str],
    *,
    damping: float = 0.85,
    max_iter: int = 50,
    tol: float = 1e-6,
) -> list[tuple[str, float]]:
    """Pure-Python weighted Knowledge Palace PPR matching `tqr_core_rs::palace_ppr`."""
    if not math.isfinite(damping) or not (0.0 < damping < 1.0):
        raise ValueError(f"damping must lie in (0.0, 1.0), got {damping!r}")
    if max_iter <= 0:
        raise ValueError(f"max_iter must be >= 1, got {max_iter!r}")
    eff_tol = max(1e-12, tol) if (math.isfinite(tol) and tol > 0.0) else 1e-6

    node_set: set[str] = set()
    for n in nodes:
        t = str(n).strip()
        if t:
            node_set.add(t)
    for src, dst, _, _ in edges:
        s, d = str(src).strip(), str(dst).strip()
        if s and d:
            node_set.add(s)
            node_set.add(d)
    for s in seeds:
        t = str(s).strip()
        if t:
            node_set.add(t)

    ordered = sorted(node_set)
    node_count = len(ordered)
    if node_count == 0:
        return []

    idx_of = {name: i for i, name in enumerate(ordered)}
    adj: list[dict[int, float]] = [{} for _ in range(node_count)]
    for src, dst, weight, bidir in edges:
        if not math.isfinite(weight) or weight <= 0.0:
            continue
        u = idx_of.get(str(src).strip())
        v = idx_of.get(str(dst).strip())
        if u is not None and v is not None:
            adj[u][v] = adj[u].get(v, 0.0) + float(weight)
            if bidir and u != v:
                adj[v][u] = adj[v].get(u, 0.0) + float(weight)
    out_sums = [sum(m.values()) for m in adj]

    p = [0.0] * node_count
    for s in seeds:
        idx = idx_of.get(str(s).strip())
        if idx is not None:
            p[idx] += 1.0
    p_sum = sum(p)
    p = [val / p_sum for val in p] if p_sum > 0.0 else [1.0 / node_count] * node_count

    r = list(p)
    for _ in range(min(max_iter, 1000)):
        r_next = [0.0] * node_count
        dangling = 0.0
        for u in range(node_count):
            out_w = out_sums[u]
            if out_w <= 0.0:
                dangling += r[u]
            else:
                scale = damping * r[u] / out_w
                for v, w in adj[u].items():
                    r_next[v] += scale * w
        teleport = (1.0 - damping) + damping * dangling
        for i in range(node_count):
            r_next[i] += teleport * p[i]
        delta = sum(abs(a - b) for a, b in zip(r, r_next, strict=True))
        r = r_next
        if delta < eff_tol:
            break

    r_sum = sum(r)
    if r_sum > 0.0:
        r = [val / r_sum for val in r]
    return sorted(zip(ordered, r, strict=True), key=lambda item: (-item[1], item[0]))


def _percentile_sorted_py(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = math.floor((len(sorted_vals) - 1) * pct + 0.5)
    return float(sorted_vals[max(0, min(idx, len(sorted_vals) - 1))])


def pulse_rollup_py(
    latencies_ms: Sequence[float],
    error_flags: Sequence[int],
    *,
    window_secs: float = 300.0,
) -> tuple[int, float, float, float, float, int]:
    """Pure-Python Pulse ring rollup matching `tqr_core_rs::pulse_rollup`."""
    if not math.isfinite(window_secs) or window_secs <= 0.0:
        raise ValueError(f"window_secs must be positive, got {window_secs!r}")
    total = len(latencies_ms)
    sorted_vals = sorted(float(v) for v in latencies_ms if math.isfinite(float(v)))
    p50 = _percentile_sorted_py(sorted_vals, 0.50)
    p95 = _percentile_sorted_py(sorted_vals, 0.95)
    p99 = _percentile_sorted_py(sorted_vals, 0.99)
    rps = float(total) / float(window_secs)
    errors = sum(1 for flag in error_flags if int(flag) != 0)
    return (total, rps, p50, p95, p99, errors)


def palace_subset_py(
    items: Sequence[tuple[str, float, int]],
    *,
    max_items: int = 20,
    max_cost: int | None = 2000,
) -> list[str]:
    """Pure-Python bounded subset selector matching `tqr_core_rs::palace_subset`."""
    if max_items <= 0 or not items or (max_cost is not None and max_cost <= 0):
        return []
    ordered = sorted(
        (
            (str(item_id), float(score) if math.isfinite(float(score)) else 0.0, max(0, int(cost)))
            for item_id, score, cost in items
        ),
        key=lambda row: (-row[1], row[0]),
    )
    selected: list[str] = []
    used_cost = 0
    for item_id, _score, cost in ordered:
        if len(selected) >= max_items:
            break
        if max_cost is not None:
            if used_cost + cost > max_cost:
                continue
            used_cost += cost
        selected.append(item_id)
    return selected


def palace_fsrs_py(
    stability: float,
    difficulty: float,
    rating: int,
    *,
    elapsed_days: float = 0.0,
    desired_retention: float = 0.9,
) -> tuple[float, float, float, int]:
    """Pure-Python FSRS v5 scheduler matching `tqr_core_rs::palace_fsrs`."""
    w = (
        0.40255, 1.18385, 3.173, 15.69105, 7.1949, 0.5345, 1.4604, 0.0046,
        1.54575, 0.1192, 1.01925, 1.9395, 0.11, 0.29605, 2.2698, 0.2315,
        2.9898, 0.51655, 0.6621,
    )
    decay = -0.5
    factor = 19.0 / 81.0

    if isinstance(rating, bool) or rating not in {1, 2, 3, 4}:
        raise ValueError(
            f"FSRS rating must be 1 (Again), 2 (Hard), 3 (Good), or 4 (Easy); got {rating}"
        )
    if not math.isfinite(stability) or stability < 0.0:
        raise ValueError(f"stability must be finite and non-negative, got {stability}")
    if not math.isfinite(difficulty) or not (1.0 <= difficulty <= 10.0):
        raise ValueError(f"difficulty must lie in [1.0, 10.0], got {difficulty}")
    if not math.isfinite(elapsed_days) or elapsed_days < 0.0:
        raise ValueError(f"elapsed_days must be finite and non-negative, got {elapsed_days}")
    if not math.isfinite(desired_retention) or not (0.5 <= desired_retention < 1.0):
        raise ValueError(f"desired_retention must lie in [0.5, 1.0), got {desired_retention}")

    d0_easy = w[4] - math.exp(w[5] * 3.0) + 1.0
    if stability <= 0.0:
        retrievability = 1.0
        next_stability = w[rating - 1]
        next_difficulty = w[4] - math.exp(w[5] * float(rating - 1)) + 1.0
    else:
        retrievability = (1.0 + factor * (elapsed_days / max(stability, 0.1))) ** decay
        delta_d = -w[6] * float(rating - 3)
        linear_damped = difficulty + delta_d * ((10.0 - difficulty) / 9.0)
        next_difficulty = w[7] * d0_easy + (1.0 - w[7]) * linear_damped
        if rating == 1:
            next_stability = (
                w[11]
                * (next_difficulty ** (-w[12]))
                * (((stability + 1.0) ** w[13]) - 1.0)
                * math.exp(w[14] * (1.0 - retrievability))
            )
            next_stability = min(next_stability, stability)
        else:
            hard_penalty = w[15] if rating == 2 else 1.0
            easy_bonus = w[16] if rating == 4 else 1.0
            growth = (
                math.exp(w[8])
                * (11.0 - next_difficulty)
                * (stability ** (-w[9]))
                * (math.exp(w[10] * (1.0 - retrievability)) - 1.0)
                * hard_penalty
                * easy_bonus
            )
            next_stability = stability * (1.0 + growth)

    clamped_difficulty = max(1.0, min(10.0, next_difficulty))
    clamped_stability = max(0.1, next_stability)
    interval_factor = (desired_retention ** (1.0 / decay) - 1.0) / factor
    raw_interval = clamped_stability * interval_factor
    scheduled_days = 1 if rating == 1 else max(1, math.floor(raw_interval + 0.5))
    return (clamped_stability, clamped_difficulty, retrievability, scheduled_days)


def _is_email_local_byte(b: int) -> bool:
    return (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) or b in {46, 95, 37, 43, 45}


def _is_email_domain_byte(b: int) -> bool:
    return (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) or b in {46, 45}


def _is_token_byte(b: int) -> bool:
    return (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) or b in {95, 45}


def _is_ascii_alnum(b: int) -> bool:
    return (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122)


def _match_ipv4_at(data: bytes, start: int) -> int | None:
    if start > 0 and (_is_ascii_alnum(data[start - 1]) or data[start - 1] == 46):
        return None
    pos = start
    n = len(data)
    for octet_idx in range(4):
        if octet_idx > 0:
            if pos >= n or data[pos] != 46:
                return None
            pos += 1
        d_start = pos
        val = 0
        digits = 0
        while pos < n and 48 <= data[pos] <= 57 and digits < 3:
            val = val * 10 + (data[pos] - 48)
            pos += 1
            digits += 1
        if digits == 0 or val > 255:
            return None
        if pos < n and 48 <= data[pos] <= 57:
            return None
        if digits > 1 and data[d_start] == 48:
            return None
    if pos < n and (_is_ascii_alnum(data[pos]) or data[pos] == 46):
        return None
    return pos


def _match_secret_at(data: bytes, start: int) -> int | None:
    if start > 0 and _is_token_byte(data[start - 1]):
        return None
    n = len(data)
    if data.startswith(b"sk-", start):
        pos = start + 3
        while pos < n and _is_token_byte(data[pos]):
            pos += 1
        if pos - (start + 3) >= 12:
            return pos
    elif data.startswith(b"ghp_", start):
        pos = start + 4
        while pos < n and (
            (48 <= data[pos] <= 57) or (65 <= data[pos] <= 90) or (97 <= data[pos] <= 122)
        ):
            pos += 1
        if pos - (start + 4) >= 16:
            return pos
    elif (
        data.startswith(b"AKIA", start)
        and n - start >= 20
        and all((65 <= b <= 90) or (48 <= b <= 57) for b in data[start + 4 : start + 20])
        and (
            n - start == 20
            or not (
                (48 <= data[start + 20] <= 57)
                or (65 <= data[start + 20] <= 90)
                or (97 <= data[start + 20] <= 122)
            )
        )
    ):
        return start + 20
    return None


def _match_email_at(data: bytes, start: int) -> int | None:
    if start > 0 and _is_email_local_byte(data[start - 1]):
        return None
    pos = start
    n = len(data)
    while pos < n and _is_email_local_byte(data[pos]):
        pos += 1
    if pos == start or pos >= n or data[pos] != 64:
        return None
    pos += 1
    domain_start = pos
    while pos < n and _is_email_domain_byte(data[pos]):
        pos += 1
    if pos <= domain_start:
        return None
    domain = data[domain_start:pos]
    dot_pos = domain.rfind(b".")
    if dot_pos <= 0:
        return None
    tld = domain[dot_pos + 1 :]
    if len(tld) < 2 or not all((65 <= b <= 90) or (97 <= b <= 122) for b in tld):
        return None
    return pos


def redact_pii_py(text: str) -> str:
    """Pure-Python PII redactor matching `tqr_core_rs::redact_pii`."""
    data = text.encode("utf-8")
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        end = _match_secret_at(data, i)
        if end is not None:
            out.extend(b"[REDACTED_SECRET]")
            i = end
            continue
        end = _match_email_at(data, i)
        if end is not None:
            out.extend(b"[REDACTED_EMAIL]")
            i = end
            continue
        end = _match_ipv4_at(data, i)
        if end is not None:
            out.extend(b"[REDACTED_IP]")
            i = end
            continue
        out.append(data[i])
        i += 1
    return out.decode("utf-8", errors="replace")


def symbol_extract_py(data: bytes) -> list[tuple[str, str, int]]:
    """Pure-Python symbol extractor matching `tqr_core_rs::symbol_extract`."""
    keywords = ("def", "class", "fn", "struct", "enum", "trait", "function")
    results: list[tuple[str, str, int]] = []
    for line_no, line_bytes in enumerate(data.split(b"\n"), start=1):
        try:
            line_str = line_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        trimmed = line_str.lstrip()
        for prefix in ("async ", "pub ", "pub(crate) ", "export ", "export default "):
            if trimmed.startswith(prefix):
                trimmed = trimmed[len(prefix) :].lstrip()
        for kw in keywords:
            if trimmed.startswith(kw):
                after_kw = trimmed[len(kw) :]
                if not after_kw or not after_kw[0].isspace():
                    continue
                ident_part = after_kw.lstrip()
                if not ident_part or not (ident_part[0].isascii() and (ident_part[0].isalpha() or ident_part[0] == "_")):
                    continue
                end = 1
                while end < len(ident_part) and ident_part[end].isascii() and (ident_part[end].isalnum() or ident_part[end] == "_"):
                    end += 1
                results.append((kw, ident_part[:end], line_no))
                break
    return results


class FallbackPythonKernel:
    """100% pure-Python stdlib kernel backend (zero external dependencies)."""

    backend_name: str = "python"

    def scan_bytes(
        self, data: bytes, patterns: Sequence[bytes]
    ) -> list[tuple[int, int, int]]:
        return scan_bytes_py(data, patterns)

    def sha256_hex(self, data: bytes) -> str:
        return sha256_hex_py(data)

    def merkle_root(self, leaves: Sequence[str]) -> str:
        return merkle_root_py(leaves)

    def kahn_toposort(
        self, nodes: Sequence[str], edges: Sequence[tuple[str, str]]
    ) -> list[str]:
        return kahn_toposort_py(nodes, edges)

    def rrf_score(
        self, rankings: Sequence[Sequence[str]], *, k: int = 60
    ) -> list[tuple[str, float]]:
        return rrf_score_py(rankings, k=k)

    def fast_search_bytes(
        self,
        data: bytes,
        needle: bytes,
        *,
        case_insensitive: bool = False,
        max_hits: int = 100,
    ) -> list[tuple[int, int]]:
        return fast_search_bytes_py(
            data,
            needle,
            case_insensitive=case_insensitive,
            max_hits=max_hits,
        )

    def palace_ppr(
        self,
        nodes: Sequence[str],
        edges: Sequence[tuple[str, str, float, bool]],
        seeds: Sequence[str],
        *,
        damping: float = 0.85,
        max_iter: int = 50,
        tol: float = 1e-6,
    ) -> list[tuple[str, float]]:
        return palace_ppr_py(
            nodes,
            edges,
            seeds,
            damping=damping,
            max_iter=max_iter,
            tol=tol,
        )

    def pulse_rollup(
        self,
        latencies_ms: Sequence[float],
        error_flags: Sequence[int],
        *,
        window_secs: float = 300.0,
    ) -> tuple[int, float, float, float, float, int]:
        return pulse_rollup_py(latencies_ms, error_flags, window_secs=window_secs)

    def palace_subset(
        self,
        items: Sequence[tuple[str, float, int]],
        *,
        max_items: int = 20,
        max_cost: int | None = 2000,
    ) -> list[str]:
        return palace_subset_py(items, max_items=max_items, max_cost=max_cost)

    def palace_fsrs(
        self,
        stability: float,
        difficulty: float,
        rating: int,
        *,
        elapsed_days: float = 0.0,
        desired_retention: float = 0.9,
    ) -> tuple[float, float, float, int]:
        return palace_fsrs_py(
            stability,
            difficulty,
            rating,
            elapsed_days=elapsed_days,
            desired_retention=desired_retention,
        )

    def redact_pii(self, text: str) -> str:
        return redact_pii_py(text)

    def symbol_extract(self, data: bytes) -> list[tuple[str, str, int]]:
        return symbol_extract_py(data)
