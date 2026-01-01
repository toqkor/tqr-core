"""Knowledge Palace v2 dynamic graph, Personalized PageRank, FSRS v5, and corpus lending.

Consumes `register_palace_wings()` descriptors dynamically across active packs,
normalizes wing aliases (`-` <-> `_`), deduplicates bidirectional 8-field tunnels
by `id`, resolves `node_a`/`node_b` anchors against registered pack root paths,
computes deterministic Personalized PageRank (`ppr_traverse`), schedules memory
reviews via FSRS v5 (`fsrs_schedule`), and bridges cross-wing `corpus_lending`
search through `VaultMountService`.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tqr.kernel import get_kernel
from tqr.sdk.registry import PackRegistry
from tqr.vaults.service import VaultMountService

PALACE_SCHEMA_VERSION: str = "palace.tunnels/2.0"

# Standard FSRS v5 default 19-parameter weight vector.
DEFAULT_FSRS_WEIGHTS: tuple[float, ...] = (
    0.40255,
    1.18385,
    3.173,
    15.69105,
    7.1949,
    0.5345,
    1.4604,
    0.0046,
    1.54575,
    0.1192,
    1.01925,
    1.9395,
    0.11,
    0.29605,
    2.2698,
    0.2315,
    2.9898,
    0.51655,
    0.6621,
)

_FSRS_DECAY: float = -0.5
_FSRS_FACTOR: float = 19.0 / 81.0


def normalize_wing_id(raw: str) -> str:
    """Normalize wing identifiers generically by converting hyphens to underscores."""
    return raw.strip().lower().replace("-", "_")


def _normalize_corpus_lending(raw: Any) -> tuple[str, ...]:
    if raw is None or isinstance(raw, bool):
        return ()
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else ()
    if isinstance(raw, Sequence):
        items: list[str] = []
        for item in raw:
            text = str(item).strip()
            if text and text not in items:
                items.append(text)
        return tuple(items)
    return ()


def _normalize_str_tuple(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else ()
    if isinstance(raw, Sequence):
        out: list[str] = []
        for item in raw:
            text = str(item).strip()
            if text and text not in out:
                out.append(text)
        return tuple(out)
    return ()


@dataclass(frozen=True, slots=True)
class PalaceTunnel:
    """Normalized Knowledge Palace v2 semantic tunnel with full 8-field metadata."""

    id: str
    domain_a: str
    domain_b: str
    type: str = "conceptual_bridge"
    hall: str = ""
    weight: float = 1.0
    bidirectional: bool = True
    corpus_lending: tuple[str, ...] = ()
    boundary_object: str = ""
    node_a: str = ""
    node_b: str = ""
    description: str = ""
    schema_version: str = PALACE_SCHEMA_VERSION

    def to_dict(
        self,
        *,
        resolved_node_a: Path | None = None,
        resolved_node_b: Path | None = None,
    ) -> dict[str, Any]:
        """Serialize tunnel including canonical 8+ fields and v1 from/to compatibility keys."""
        payload: dict[str, Any] = {
            "id": self.id,
            "from": self.domain_a,
            "to": self.domain_b,
            "domain_a": self.domain_a,
            "domain_b": self.domain_b,
            "type": self.type,
            "hall": self.hall,
            "weight": round(self.weight, 6),
            "bidirectional": self.bidirectional,
            "corpus_lending": list(self.corpus_lending),
            "boundary_object": self.boundary_object,
            "node_a": self.node_a,
            "node_b": self.node_b,
            "description": self.description,
            "schema_version": self.schema_version,
        }
        if resolved_node_a is not None or self.node_a:
            payload["resolved_node_a"] = str(resolved_node_a) if resolved_node_a else None
            payload["node_a_exists"] = resolved_node_a is not None and resolved_node_a.is_file()
        if resolved_node_b is not None or self.node_b:
            payload["resolved_node_b"] = str(resolved_node_b) if resolved_node_b else None
            payload["node_b_exists"] = resolved_node_b is not None and resolved_node_b.is_file()
        return payload


@dataclass(frozen=True, slots=True)
class PalaceWing:
    """Normalized Knowledge Palace wing metadata."""

    id: str
    name: str
    pack: str = ""
    tier: str = "public"
    aliases: tuple[str, ...] = ()
    halls: tuple[str, ...] = ()
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize wing metadata to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "pack": self.pack,
            "tier": self.tier,
            "aliases": list(self.aliases),
            "halls": list(self.halls),
            "description": self.description,
        }


def fsrs_schedule(
    stability: float,
    difficulty: float,
    rating: int,
    *,
    elapsed_days: float = 0.0,
    desired_retention: float = 0.9,
) -> dict[str, Any]:
    """Schedule next spaced-repetition review deterministically using FSRS v5."""
    if rating not in {1, 2, 3, 4}:
        raise ValueError(f"FSRS rating must be 1 (Again), 2 (Hard), 3 (Good), or 4 (Easy); got {rating!r}.")
    if not math.isfinite(stability) or stability < 0.0:
        raise ValueError(f"stability must be finite and non-negative, got {stability!r}.")
    if not math.isfinite(difficulty) or not (1.0 <= difficulty <= 10.0):
        raise ValueError(f"difficulty must lie in [1.0, 10.0], got {difficulty!r}.")
    if not math.isfinite(elapsed_days) or elapsed_days < 0.0:
        raise ValueError(f"elapsed_days must be finite and non-negative, got {elapsed_days!r}.")
    if not math.isfinite(desired_retention) or not (0.5 <= desired_retention < 1.0):
        raise ValueError(f"desired_retention must lie in [0.5, 1.0), got {desired_retention!r}.")

    w = DEFAULT_FSRS_WEIGHTS
    d0_easy = w[4] - math.exp(w[5] * 3.0) + 1.0

    if stability <= 0.0:
        retrievability = 1.0
        next_stability = w[rating - 1]
        next_difficulty = w[4] - math.exp(w[5] * float(rating - 1)) + 1.0
        state = "learning" if rating == 1 else "review"
    else:
        retrievability = (1.0 + _FSRS_FACTOR * (elapsed_days / max(stability, 0.1))) ** _FSRS_DECAY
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
            state = "relearning"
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
            state = "review"

    clamped_difficulty = max(1.0, min(10.0, next_difficulty))
    clamped_stability = max(0.1, next_stability)

    interval_factor = (desired_retention ** (1.0 / _FSRS_DECAY) - 1.0) / _FSRS_FACTOR
    raw_interval = clamped_stability * interval_factor
    scheduled_days = 1 if rating == 1 else max(1, round(raw_interval))

    rating_labels = {1: "Again", 2: "Hard", 3: "Good", 4: "Easy"}
    return {
        "algorithm": "fsrs-v5",
        "rating": rating,
        "rating_label": rating_labels[rating],
        "state": state,
        "elapsed_days": round(elapsed_days, 4),
        "desired_retention": round(desired_retention, 4),
        "retrievability": round(retrievability, 6),
        "stability": round(stability, 6),
        "difficulty": round(difficulty, 6),
        "next_stability": round(clamped_stability, 6),
        "next_difficulty": round(clamped_difficulty, 6),
        "scheduled_days": int(scheduled_days),
    }


def _merge_tunnels(existing: PalaceTunnel, incoming: PalaceTunnel) -> PalaceTunnel:
    """Merge duplicate bidirectional tunnel declarations deterministically by tunnel id."""
    lending_union: list[str] = list(existing.corpus_lending)
    for corpus in incoming.corpus_lending:
        if corpus not in lending_union:
            lending_union.append(corpus)

    same_direction = (
        existing.domain_a == incoming.domain_a and existing.domain_b == incoming.domain_b
    )
    node_a = existing.node_a or (incoming.node_a if same_direction else incoming.node_b)
    node_b = existing.node_b or (incoming.node_b if same_direction else incoming.node_a)

    return PalaceTunnel(
        id=existing.id,
        domain_a=existing.domain_a or incoming.domain_a,
        domain_b=existing.domain_b or incoming.domain_b,
        type=(
            existing.type
            if existing.type != "conceptual_bridge"
            else (incoming.type or existing.type)
        ),
        hall=existing.hall or incoming.hall,
        weight=max(existing.weight, incoming.weight),
        bidirectional=existing.bidirectional or incoming.bidirectional,
        corpus_lending=tuple(lending_union),
        boundary_object=existing.boundary_object or incoming.boundary_object,
        node_a=node_a,
        node_b=node_b,
        description=existing.description or incoming.description,
        schema_version=existing.schema_version or incoming.schema_version,
    )


def _safe_candidate_file(root: Path, relpath: str) -> Path | None:
    cleaned = relpath.strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        return None
    parts = [p for p in cleaned.split("/") if p]
    if ".." in parts:
        return None
    try:
        root_resolved = root.resolve()
        candidate = (root_resolved / cleaned).resolve()
        if (candidate == root_resolved or root_resolved in candidate.parents) and candidate.is_file():
            return candidate
    except OSError:
        return None
    return None


class PalaceGraph:
    """Dynamic Knowledge Palace v2 graph with PPR traversal, anchor resolution, and FTS5 lending."""

    def __init__(
        self,
        wings: Mapping[str, PalaceWing],
        tunnels: Mapping[str, PalaceTunnel],
        *,
        alias_map: Mapping[str, str] | None = None,
        pack_roots: Mapping[str, Path] | None = None,
        vault_service: VaultMountService | None = None,
    ) -> None:
        self._wings: dict[str, PalaceWing] = dict(wings)
        self._tunnels: dict[str, PalaceTunnel] = dict(tunnels)
        self._alias_map: dict[str, str] = dict(alias_map or {})
        self._pack_roots: dict[str, Path] = {
            normalize_wing_id(k): Path(v) for k, v in (pack_roots or {}).items()
        }
        self._vault_service: VaultMountService | None = vault_service

    def canonical_wing(self, raw_id: str) -> str:
        """Resolve any raw wing identifier or alias to its canonical normalized ID."""
        norm = normalize_wing_id(raw_id)
        return self._alias_map.get(norm, norm)

    @classmethod
    def from_wings(
        cls,
        raw_wings: Sequence[Mapping[str, Any]],
        *,
        pack_roots: Mapping[str, Path] | None = None,
        vault_service: VaultMountService | None = None,
    ) -> PalaceGraph:
        """Build a deduplicated Knowledge Palace v2 graph from wing hook payloads."""
        wings_by_id: dict[str, PalaceWing] = {}
        alias_map: dict[str, str] = {}
        resolved_pack_roots: dict[str, Path] = {
            normalize_wing_id(k): Path(v) for k, v in (pack_roots or {}).items()
        }

        # Pass 1: register canonical wings and alias maps.
        for item in raw_wings:
            raw_id = str(item.get("id") or item.get("wing_id") or item.get("name") or "").strip()
            if not raw_id:
                continue
            wing_id = normalize_wing_id(raw_id)
            pack_name = str(item.get("pack") or item.get("domain") or wing_id).strip()
            pack_norm = normalize_wing_id(pack_name)
            raw_aliases: list[str] = []
            for cand in (raw_id, pack_name, *_normalize_str_tuple(item.get("aliases"))):
                cleaned_alias = cand.strip().lower()
                if cleaned_alias and cleaned_alias != wing_id and cleaned_alias not in raw_aliases:
                    raw_aliases.append(cleaned_alias)
                norm_alias = normalize_wing_id(cand)
                if norm_alias and norm_alias != wing_id and norm_alias not in raw_aliases:
                    raw_aliases.append(norm_alias)
            aliases = tuple(raw_aliases)

            alias_map[wing_id] = wing_id
            if pack_norm:
                alias_map.setdefault(pack_norm, wing_id)
            for alias in aliases:
                norm_alias = normalize_wing_id(alias)
                if norm_alias:
                    alias_map[norm_alias] = wing_id

            if wing_id in resolved_pack_roots and pack_norm:
                resolved_pack_roots.setdefault(pack_norm, resolved_pack_roots[wing_id])
            elif pack_norm in resolved_pack_roots:
                resolved_pack_roots.setdefault(wing_id, resolved_pack_roots[pack_norm])

            if wing_id not in wings_by_id:
                wings_by_id[wing_id] = PalaceWing(
                    id=wing_id,
                    name=str(item.get("name") or item.get("title") or raw_id).strip(),
                    pack=pack_name,
                    tier=str(item.get("tier") or "public").strip(),
                    aliases=aliases,
                    halls=_normalize_str_tuple(item.get("halls")),
                    description=str(item.get("description") or "").strip(),
                )

        # Pass 2: normalize and deduplicate all tunnels by id.
        tunnels_by_id: dict[str, PalaceTunnel] = {}
        for item in raw_wings:
            raw_id = str(item.get("id") or item.get("wing_id") or item.get("name") or "").strip()
            if not raw_id:
                continue
            default_from = alias_map.get(normalize_wing_id(raw_id), normalize_wing_id(raw_id))
            raw_tunnels = item.get("tunnels", [])
            if not isinstance(raw_tunnels, Sequence) or isinstance(raw_tunnels, str):
                continue

            for entry in raw_tunnels:
                parsed = cls._parse_tunnel_entry(entry, default_from, alias_map)
                if parsed is None:
                    continue
                if parsed.id in tunnels_by_id:
                    tunnels_by_id[parsed.id] = _merge_tunnels(tunnels_by_id[parsed.id], parsed)
                else:
                    tunnels_by_id[parsed.id] = parsed

        return cls(
            wings=wings_by_id,
            tunnels=tunnels_by_id,
            alias_map=alias_map,
            pack_roots=resolved_pack_roots,
            vault_service=vault_service,
        )

    @staticmethod
    def _parse_tunnel_entry(
        entry: Any,
        default_from: str,
        alias_map: Mapping[str, str],
    ) -> PalaceTunnel | None:
        def _canon(raw_dom: str) -> str:
            norm = normalize_wing_id(raw_dom)
            return alias_map.get(norm, norm)

        if isinstance(entry, str):
            target = _canon(entry)
            if not target or target == default_from:
                return None
            return PalaceTunnel(
                id=f"{default_from}->{target}",
                domain_a=default_from,
                domain_b=target,
                bidirectional=False,
            )

        if not isinstance(entry, Mapping):
            if hasattr(entry, "to_dict") and callable(entry.to_dict):
                maybe = entry.to_dict()
                if not isinstance(maybe, Mapping):
                    return None
                entry = maybe
            else:
                return None

        raw_a = str(
            entry.get("domain_a")
            or entry.get("from_wing")
            or entry.get("from_domain")
            or entry.get("from")
            or entry.get("source")
            or default_from
        ).strip()
        raw_b = str(
            entry.get("domain_b")
            or entry.get("to_wing")
            or entry.get("to_domain")
            or entry.get("to")
            or entry.get("target")
            or ""
        ).strip()
        dom_a = _canon(raw_a) if raw_a else default_from
        dom_b = _canon(raw_b)
        if not dom_a or not dom_b:
            return None

        tid = str(entry.get("id") or entry.get("tunnel_id") or f"{dom_a}->{dom_b}").strip()
        raw_weight = entry.get("weight", 1.0)
        weight = float(raw_weight) if isinstance(raw_weight, (int, float)) and raw_weight > 0 else 1.0
        raw_schema = str(entry.get("schema_version") or PALACE_SCHEMA_VERSION).strip()
        schema_ver = PALACE_SCHEMA_VERSION if raw_schema.endswith(PALACE_SCHEMA_VERSION) else raw_schema

        return PalaceTunnel(
            id=tid,
            domain_a=dom_a,
            domain_b=dom_b,
            type=str(entry.get("type") or entry.get("tunnel_type") or "conceptual_bridge").strip(),
            hall=str(entry.get("hall") or "").strip(),
            weight=weight,
            bidirectional=bool(entry.get("bidirectional", True)),
            corpus_lending=_normalize_corpus_lending(entry.get("corpus_lending")),
            boundary_object=str(entry.get("boundary_object") or "").strip(),
            node_a=str(entry.get("node_a") or "").strip(),
            node_b=str(entry.get("node_b") or "").strip(),
            description=str(entry.get("description") or "").strip(),
            schema_version=schema_ver,
        )

    @classmethod
    def from_registry(
        cls,
        registry: PackRegistry,
        *,
        vault_service: VaultMountService | None = None,
    ) -> PalaceGraph:
        """Construct PalaceGraph dynamically from all packs registered in PackRegistry."""
        pack_roots: dict[str, Path] = {}
        for pack in registry.list_packs():
            if pack.path is not None and pack.path.is_dir():
                pack_roots[normalize_wing_id(pack.name)] = pack.path

        raw_wings: list[Mapping[str, Any]] = []
        for batch in registry.pm.hook.register_palace_wings():
            if not batch:
                continue
            entries = batch if isinstance(batch, (list, tuple)) else [batch]
            for item in entries:
                if isinstance(item, Mapping):
                    raw_wings.append(item)
                elif hasattr(item, "to_dict") and callable(item.to_dict):
                    maybe = item.to_dict()
                    if isinstance(maybe, Mapping):
                        raw_wings.append(maybe)

        return cls.from_wings(
            raw_wings,
            pack_roots=pack_roots,
            vault_service=vault_service,
        )

    def resolve_anchor(self, node_path: str, wing_id: str) -> Path | None:
        """Resolve a tunnel node_a/node_b path against registered pack root directories."""
        cleaned = node_path.strip().replace("\\", "/").lstrip("/")
        if not cleaned:
            return None

        canon_wing = self.canonical_wing(wing_id)
        candidates: list[tuple[str, str]] = []

        # 1. Explicit `domains/<dom>/<rest>` prefix: check target domain pack root first.
        if cleaned.startswith("domains/"):
            after_domains = cleaned[len("domains/") :]
            if "/" in after_domains:
                path_dom_raw, rest = after_domains.split("/", 1)
                path_dom = self.canonical_wing(path_dom_raw)
                candidates.append((path_dom, rest))
                candidates.append((canon_wing, rest))
                candidates.append((canon_wing, cleaned))
                candidates.append((path_dom, cleaned))
        # 2. Cross-root `okf/<rest>` prefix: check owning wing and `okf` pack root.
        elif cleaned.startswith("okf/"):
            rest = cleaned[len("okf/") :]
            candidates.append((canon_wing, cleaned))
            candidates.append((canon_wing, rest))
            candidates.append(("okf", rest))
            candidates.append(("okf", cleaned))
        # 3. Cross-root `artifacts/<rest>` prefix: check owning wing and `artifacts` pack root.
        elif cleaned.startswith("artifacts/"):
            rest = cleaned[len("artifacts/") :]
            candidates.append((canon_wing, cleaned))
            candidates.append((canon_wing, rest))
            candidates.append(("artifacts", rest))
            candidates.append(("artifacts", cleaned))
        # 4. Pack-local path (rules/*, skills/*, methodologies/*, playbooks/*, etc.)
        else:
            candidates.append((canon_wing, cleaned))

        tried: set[tuple[str, str]] = set()
        for target_wing, rel in candidates:
            if (target_wing, rel) in tried:
                continue
            tried.add((target_wing, rel))
            root = self._pack_roots.get(target_wing)
            if root is None:
                continue
            resolved = _safe_candidate_file(root, rel)
            if resolved is not None:
                return resolved
            # Generic legacy basename fallback: `<prefix>_and_<suffix>` -> `<suffix>`.
            rel_obj = Path(rel)
            if "_and_" in rel_obj.name:
                trimmed_name = rel_obj.name.split("_and_", 1)[1]
                if trimmed_name:
                    alt_rel = (
                        f"{rel_obj.parent.as_posix()}/{trimmed_name}"
                        if rel_obj.parent.as_posix() not in {"", "."}
                        else trimmed_name
                    )
                    resolved_alt = _safe_candidate_file(root, alt_rel)
                    if resolved_alt is not None:
                        return resolved_alt
        return None

    def list_wings(self) -> list[dict[str, Any]]:
        """Return all registered wings sorted deterministically by canonical id."""
        wings_out: list[dict[str, Any]] = []
        ordered_tunnels = [self._tunnels[tid] for tid in sorted(self._tunnels)]
        for wid in sorted(self._wings):
            item = self._wings[wid].to_dict()
            incident = [
                tunnel.to_dict()
                for tunnel in ordered_tunnels
                if tunnel.domain_a == wid or (tunnel.bidirectional and tunnel.domain_b == wid)
            ]
            item["tunnels"] = incident
            item["tunnel_count"] = len(incident)
            wings_out.append(item)
        return wings_out

    def list_tunnels(self, *, resolve_anchors: bool = True) -> list[dict[str, Any]]:
        """Return deduplicated 8-field tunnel dicts sorted deterministically by id."""
        items: list[dict[str, Any]] = []
        for tid in sorted(self._tunnels):
            tunnel = self._tunnels[tid]
            res_a = (
                self.resolve_anchor(tunnel.node_a, tunnel.domain_a)
                if resolve_anchors and tunnel.node_a
                else None
            )
            res_b = (
                self.resolve_anchor(tunnel.node_b, tunnel.domain_b)
                if resolve_anchors and tunnel.node_b
                else None
            )
            items.append(tunnel.to_dict(resolved_node_a=res_a, resolved_node_b=res_b))
        return items

    def verify_anchors(self) -> dict[str, Any]:
        """Audit anchor file resolution across all registered tunnels."""
        node_a_ok = 0
        node_b_ok = 0
        missing: list[dict[str, str]] = []
        total = len(self._tunnels)
        for tid in sorted(self._tunnels):
            t = self._tunnels[tid]
            res_a = self.resolve_anchor(t.node_a, t.domain_a) if t.node_a else None
            res_b = self.resolve_anchor(t.node_b, t.domain_b) if t.node_b else None
            if res_a is not None:
                node_a_ok += 1
            elif t.node_a:
                missing.append({"tunnel_id": t.id, "endpoint": "node_a", "wing": t.domain_a, "path": t.node_a})
            if res_b is not None:
                node_b_ok += 1
            elif t.node_b:
                missing.append({"tunnel_id": t.id, "endpoint": "node_b", "wing": t.domain_b, "path": t.node_b})
        return {
            "total_tunnels": total,
            "node_a_resolved": node_a_ok,
            "node_b_resolved": node_b_ok,
            "all_resolved": len(missing) == 0 and total > 0,
            "missing_count": len(missing),
            "missing_anchors": missing,
        }

    def ppr_traverse(
        self,
        seed_wing: str,
        *,
        alpha: float = 0.85,
        iterations: int = 25,
        top_k: int = 10,
    ) -> dict[str, Any]:
        """Run deterministic weighted Personalized PageRank starting from seed_wing."""
        if not math.isfinite(alpha) or not (0.0 < alpha < 1.0):
            raise ValueError(f"alpha must lie in (0.0, 1.0), got {alpha!r}.")
        steps = max(1, min(int(iterations), 200))
        seed = self.canonical_wing(seed_wing)

        nodes_set: set[str] = set(self._wings.keys())
        for tunnel in self._tunnels.values():
            nodes_set.add(tunnel.domain_a)
            nodes_set.add(tunnel.domain_b)
        if seed:
            nodes_set.add(seed)
        nodes = sorted(nodes_set)

        if not nodes:
            return {
                "seed_wing": seed,
                "alpha": alpha,
                "iterations": steps,
                "ranked_wings": [],
                "adjacent_tunnels": [],
                "corpus_lending_targets": [],
            }

        outgoing: dict[str, dict[str, float]] = {n: {} for n in nodes}
        for tunnel in self._tunnels.values():
            w = max(0.01, float(tunnel.weight))
            outgoing[tunnel.domain_a][tunnel.domain_b] = (
                outgoing[tunnel.domain_a].get(tunnel.domain_b, 0.0) + w
            )
            if tunnel.bidirectional:
                outgoing[tunnel.domain_b][tunnel.domain_a] = (
                    outgoing[tunnel.domain_b].get(tunnel.domain_a, 0.0) + w
                )

        out_totals = {n: sum(neighbors.values()) for n, neighbors in outgoing.items()}
        personalization = (
            {n: (1.0 if n == seed else 0.0) for n in nodes}
            if seed in nodes_set
            else {n: 1.0 / len(nodes) for n in nodes}
        )
        ranks = dict(personalization)

        for _ in range(steps):
            next_ranks: dict[str, float] = {n: (1.0 - alpha) * personalization[n] for n in nodes}
            dangling_mass = sum(ranks[n] for n in nodes if out_totals[n] <= 0.0)
            if dangling_mass > 0.0:
                for n in nodes:
                    next_ranks[n] += alpha * dangling_mass * personalization[n]
            for u in nodes:
                total_w = out_totals[u]
                if total_w <= 0.0:
                    continue
                ru = ranks[u]
                for v, w in outgoing[u].items():
                    next_ranks[v] += alpha * ru * (w / total_w)
            ranks = next_ranks

        ordered = sorted(nodes, key=lambda n: (-ranks[n], n))
        bounded_k = max(1, min(int(top_k), len(ordered)))
        ranked_wings = [
            {
                "rank": idx,
                "wing": wid,
                "score": round(ranks[wid], 6),
                "is_seed": wid == seed,
            }
            for idx, wid in enumerate(ordered[:bounded_k], start=1)
        ]

        adjacent_tunnels: list[dict[str, Any]] = []
        lending_targets: list[str] = []
        for tid in sorted(self._tunnels):
            t = self._tunnels[tid]
            if t.domain_a == seed or (t.bidirectional and t.domain_b == seed):
                adjacent_tunnels.append(t.to_dict())
                for target in t.corpus_lending:
                    if target not in lending_targets:
                        lending_targets.append(target)

        return {
            "seed_wing": seed,
            "alpha": round(alpha, 4),
            "iterations": steps,
            "total_wings": len(nodes),
            "total_tunnels": len(self._tunnels),
            "ranked_wings": ranked_wings,
            "adjacent_tunnels": adjacent_tunnels,
            "corpus_lending_targets": lending_targets,
        }

    def search(
        self,
        query: str,
        *,
        seed_wing: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Search tunnel metadata and cross-wing corpus_lending FTS5 indexes."""
        bounded_limit = max(1, min(int(limit), 100))
        seed = self.canonical_wing(seed_wing) if seed_wing else None
        q_lower = query.strip().lower()

        # 1. Tunnel & wing metadata matches
        tunnel_hits: list[dict[str, Any]] = []
        lending_corpora: list[str] = []

        for tid in sorted(self._tunnels):
            t = self._tunnels[tid]
            touches_seed = (
                seed is None
                or t.domain_a == seed
                or (t.bidirectional and t.domain_b == seed)
            )
            if touches_seed:
                for corpus in t.corpus_lending:
                    if corpus not in lending_corpora:
                        lending_corpora.append(corpus)

            haystack = " ".join(
                [
                    t.id,
                    t.domain_a,
                    t.domain_b,
                    t.type,
                    t.hall,
                    t.boundary_object,
                    t.description,
                    " ".join(t.corpus_lending),
                ]
            ).lower()
            if q_lower and q_lower in haystack:
                tunnel_hits.append(t.to_dict())

        # 2. Cross-wing FTS5 search via VaultMountService
        corpus_result: dict[str, Any] = {
            "query": query,
            "mounted": False,
            "mounted_count": 0,
            "indexes_searched": [],
            "count": 0,
            "hits": [],
        }
        if self._vault_service is not None and q_lower:
            search_ids: list[str] | None = None
            if seed is not None:
                candidate_ids = [seed, *lending_corpora]
                search_ids = list(dict.fromkeys(candidate_ids))
            elif lending_corpora:
                search_ids = list(dict.fromkeys(lending_corpora))
            corpus_result = self._vault_service.search_all(
                query,
                limit=bounded_limit,
                index_ids=search_ids,
            )

        return {
            "query": query,
            "seed_wing": seed,
            "lending_corpora": lending_corpora,
            "tunnel_hits_count": len(tunnel_hits[:bounded_limit]),
            "tunnel_hits": tunnel_hits[:bounded_limit],
            "corpus_hits_count": int(corpus_result.get("count", 0)),
            "corpus_mounted": bool(corpus_result.get("mounted", False)),
            "corpus_hits": list(corpus_result.get("hits", [])),
        }

    def federated_search(
        self,
        query: str,
        *,
        corpora: Sequence[str] | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Run RRF-fused federated search across up to 6 RO FTS5 corpora."""
        return FederatedPalaceSearch(
            graph=self,
            vault_service=self._vault_service,
        ).federated_search(query, corpora=corpora, limit=limit)

    def wake_l0_l1(
        self,
        seed_wings: Sequence[str] = (),
        *,
        max_chars: int = 2000,
    ) -> dict[str, Any]:
        """Build bounded L0/L1 Palace wakeup context within `max_chars`."""
        return FederatedPalaceSearch(
            graph=self,
            vault_service=self._vault_service,
        ).wake_l0_l1(seed_wings=seed_wings, max_chars=max_chars)


class FederatedPalaceSearch:
    """Federated cross-corpus FTS5 search with RRF fusion and L0/L1 wakeup."""

    MAX_CORPORA: int = 6

    def __init__(
        self,
        graph: PalaceGraph | None = None,
        *,
        vault_service: VaultMountService | None = None,
    ) -> None:
        self._graph = graph
        self._vault_service = vault_service

    def federated_search(
        self,
        query: str,
        *,
        corpora: Sequence[str] | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Query up to 6 RO FTS5 corpora via VaultMountService and fuse with kernel.rrf_score()."""
        q_clean = query.strip()
        bounded_limit = max(1, min(int(limit), 100))
        if not q_clean or self._vault_service is None:
            return {
                "query": query,
                "corpora": [],
                "count": 0,
                "hits": [],
                "rrf_k": 60,
            }

        mounted = self._vault_service.list_mounted_indexes()
        available_ids = [
            str(item.get("index_id") or item.get("id") or "")
            for item in mounted
            if isinstance(item, dict)
        ]
        available_ids = [cid for cid in available_ids if cid]

        if corpora:
            target_corpora = [
                str(c).strip() for c in corpora if str(c).strip()
            ][: self.MAX_CORPORA]
        else:
            target_corpora = available_ids[: self.MAX_CORPORA]

        if not target_corpora:
            return {
                "query": query,
                "corpora": [],
                "count": 0,
                "hits": [],
                "rrf_k": 60,
            }

        rankings: list[list[str]] = []
        hit_by_key: dict[str, dict[str, Any]] = {}
        searched: list[str] = []

        for corpus_id in target_corpora:
            res = self._vault_service.search_index(
                corpus_id, q_clean, limit=bounded_limit
            )
            searched.append(corpus_id)
            ranking: list[str] = []
            for idx, hit in enumerate(res.get("hits", [])):
                if not isinstance(hit, dict):
                    continue
                doc_id = str(
                    hit.get("doc_id")
                    or hit.get("id")
                    or hit.get("path")
                    or hit.get("title")
                    or f"{corpus_id}:{idx}"
                )
                key = f"{corpus_id}::{doc_id}"
                ranking.append(key)
                if key not in hit_by_key:
                    enriched = dict(hit)
                    enriched.setdefault("corpus", corpus_id)
                    enriched.setdefault("doc_id", doc_id)
                    hit_by_key[key] = enriched
            if ranking:
                rankings.append(ranking)

        if not rankings:
            return {
                "query": query,
                "corpora": searched,
                "count": 0,
                "hits": [],
                "rrf_k": 60,
            }

        fused = get_kernel().rrf_score(rankings, k=60)
        fused_hits: list[dict[str, Any]] = []
        for key, score in fused[:bounded_limit]:
            entry = dict(hit_by_key.get(key, {"doc_id": key}))
            entry["rrf_score"] = round(float(score), 6)
            fused_hits.append(entry)

        return {
            "query": query,
            "corpora": searched,
            "count": len(fused_hits),
            "hits": fused_hits,
            "rrf_k": 60,
        }

    def wake_l0_l1(
        self,
        seed_wings: Sequence[str] = (),
        *,
        max_chars: int = 2000,
    ) -> dict[str, Any]:
        """Return bounded L0/L1 Palace wakeup summary within `max_chars`."""
        budget = max(128, min(int(max_chars), 20000))
        wings = self._graph.list_wings() if self._graph is not None else []
        seeds_norm = {
            normalize_wing_id(str(w)) for w in seed_wings if str(w).strip()
        }

        items: list[tuple[str, float, int]] = []
        lines_by_id: dict[str, str] = {}
        for w in wings:
            wid = str(w.get("id", ""))
            if not wid:
                continue
            score = 2.0 if wid in seeds_norm or not seeds_norm else 1.0
            halls = ", ".join(str(h) for h in w.get("halls", [])[:4])
            line = f"- {wid}: {w.get('name', wid)} [{halls}]"
            lines_by_id[wid] = line
            items.append((wid, score, len(line) + 1))

        selected_ids = get_kernel().palace_subset(
            items, max_items=max(1, len(items)), max_cost=budget
        )
        selected_lines = [lines_by_id[wid] for wid in selected_ids if wid in lines_by_id]
        summary = "\n".join(selected_lines)[:budget]
        return {
            "seed_wings": sorted(seeds_norm),
            "max_chars": budget,
            "selected_wings": selected_ids,
            "char_count": len(summary),
            "summary": summary,
        }


def build_palace_graph(
    registry: PackRegistry,
    *,
    vault_service: VaultMountService | None = None,
) -> PalaceGraph:
    """Convenience factory assembling a live Knowledge Palace v2 graph."""
    return PalaceGraph.from_registry(registry, vault_service=vault_service)


__all__ = [
    "DEFAULT_FSRS_WEIGHTS",
    "PALACE_SCHEMA_VERSION",
    "FederatedPalaceSearch",
    "PalaceGraph",
    "PalaceTunnel",
    "PalaceWing",
    "build_palace_graph",
    "fsrs_schedule",
    "normalize_wing_id",
]
