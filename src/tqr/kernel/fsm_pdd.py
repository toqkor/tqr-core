"""Generic Fuzz State Machine Engine (FSME) & Product-Driven Development (PDD) models.

Zero-domain formal task state transitions, progress-equilibrium oracle scoring,
stochastic invariant-preserving sequence generation, and Git-backed ProductModel
validation (Entities, Capabilities, Interfaces, Journeys, Rules).
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class TaskState(StrEnum):
    """Canonical formal task states for agentic execution verification."""

    IDLE = "STATE_IDLE"
    REASONING = "STATE_REASONING"
    DOC_RESOLUTION = "STATE_DOC_RESOLUTION"
    SANDBOX_COMPUTE = "STATE_SANDBOX_COMPUTE"
    CRITIQUE_GATE = "STATE_CRITIQUE_GATE"
    MUTATION_PREPARE = "STATE_MUTATION_PREPARE"
    MEMORY_PERSIST = "STATE_MEMORY_PERSIST"
    SYNTHESIS = "STATE_SYNTHESIS"


STATE_TOOL_MAPPING: dict[TaskState, list[str]] = {
    TaskState.REASONING: ["harness/plan", "harness/adjudicate"],
    TaskState.DOC_RESOLUTION: ["harness/docs_resolve", "harness/schema_lookup"],
    TaskState.SANDBOX_COMPUTE: [
        "harness/bounded_exec",
        "harness/code_graph",
        "harness/search",
    ],
    TaskState.CRITIQUE_GATE: [
        "harness/gate0",
        "harness/verify",
        "harness/progress_eval",
    ],
    TaskState.MUTATION_PREPARE: ["harness/bernstein_lock", "harness/transaction_plan"],
    TaskState.MEMORY_PERSIST: ["harness/checkpoint", "harness/vault_index"],
    TaskState.SYNTHESIS: ["harness/summary"],
}


class FSMOracle:
    """Formal verifier for task state transition sequences and progress equilibrium."""

    @staticmethod
    def validate_sequence(
        sequence: list[TaskState] | tuple[TaskState, ...],
        is_mutation_task: bool = False,
    ) -> tuple[bool, str]:
        if not sequence:
            return False, "Empty sequence Violation: sequence must contain at least one state"

        if sequence[0] not in (
            TaskState.REASONING,
            TaskState.DOC_RESOLUTION,
            TaskState.SANDBOX_COMPUTE,
        ):
            return False, f"Entry Violation: sequence cannot start with {sequence[0]}"

        if TaskState.MUTATION_PREPARE in sequence:
            if not is_mutation_task:
                return False, "Safety Violation: Read-only query cannot enter MUTATION_PREPARE"
            mut_idx = list(sequence).index(TaskState.MUTATION_PREPARE)
            if TaskState.CRITIQUE_GATE not in sequence[:mut_idx]:
                return False, "Safety Violation: MUTATION_PREPARE must be preceded by CRITIQUE_GATE"

        if TaskState.MEMORY_PERSIST in sequence:
            mem_idx = list(sequence).index(TaskState.MEMORY_PERSIST)
            if mem_idx < len(sequence) - 2:
                return (
                    False,
                    "Order Violation: MEMORY_PERSIST must occur at the tail after verification",
                )

        if sequence[-1] not in (
            TaskState.SYNTHESIS,
            TaskState.MEMORY_PERSIST,
            TaskState.CRITIQUE_GATE,
        ):
            return (
                False,
                f"Closure Violation: sequence must close with SYNTHESIS, MEMORY_PERSIST, "
                f"or CRITIQUE_GATE (got {sequence[-1]})",
            )

        return True, "VALID_SEQUENCE"

    @staticmethod
    def evaluate_progress_equilibrium(
        sequence: list[TaskState] | tuple[TaskState, ...],
        est_tokens: int,
    ) -> tuple[bool, float, str]:
        """Evaluate whether capability growth meets or exceeds consumption (L_d >= L_c)."""
        l_d = 40.0
        if TaskState.REASONING in sequence:
            l_d += 20.0
        if TaskState.CRITIQUE_GATE in sequence:
            l_d += 25.0
        if TaskState.SANDBOX_COMPUTE in sequence:
            l_d += 15.0
        if TaskState.DOC_RESOLUTION in sequence:
            l_d += 10.0

        safe_tokens = max(0, est_tokens)
        l_c = min(100.0, (safe_tokens / 1000.0) * 12.0)
        margin = round(l_d - l_c, 2)

        if l_c > l_d:
            return (
                False,
                margin,
                f"REGRESS: Consumption ({l_c:.1f}) > Capability ({l_d:.1f})",
            )
        return True, margin, "HARMONIC_PROGRESS"


class FuzzStateMachineEngine:
    """Generates, fuzzes, and ranks invariant-preserving tool execution state sequences."""

    def __init__(self, seed: int | None = 42) -> None:
        self.rng = random.Random(seed)

    def generate_fuzz_sequences(
        self,
        intent_type: str = "refactoring",
        is_mutation: bool = True,
        trials: int = 30,
    ) -> list[dict[str, Any]]:
        if intent_type == "investigation":
            canonical = [
                TaskState.REASONING,
                TaskState.SANDBOX_COMPUTE,
                TaskState.CRITIQUE_GATE,
                TaskState.SYNTHESIS,
            ]
        elif intent_type == "docs_lookup":
            canonical = [
                TaskState.DOC_RESOLUTION,
                TaskState.SANDBOX_COMPUTE,
                TaskState.SYNTHESIS,
            ]
        else:
            canonical = [
                TaskState.REASONING,
                TaskState.DOC_RESOLUTION,
                TaskState.SANDBOX_COMPUTE,
                TaskState.CRITIQUE_GATE,
                TaskState.MUTATION_PREPARE,
                TaskState.MEMORY_PERSIST,
                TaskState.SYNTHESIS,
            ]
            if not is_mutation:
                canonical = [s for s in canonical if s != TaskState.MUTATION_PREPARE]

        candidates: list[list[TaskState]] = [canonical]
        all_states = [
            TaskState.REASONING,
            TaskState.DOC_RESOLUTION,
            TaskState.SANDBOX_COMPUTE,
            TaskState.CRITIQUE_GATE,
            TaskState.MUTATION_PREPARE,
            TaskState.MEMORY_PERSIST,
            TaskState.SYNTHESIS,
        ]

        for _ in range(max(1, trials)):
            length = self.rng.randint(3, 7)
            sampled = self.rng.sample(all_states, k=min(length, len(all_states)))
            if sampled not in candidates:
                candidates.append(sampled)

        valid_results: list[dict[str, Any]] = []
        seen_hashes: set[str] = set()

        for seq in candidates:
            is_valid, reason = FSMOracle.validate_sequence(seq, is_mutation_task=is_mutation)
            if not is_valid:
                continue

            est_tokens = len(seq) * 110
            is_prog, margin, prog_status = FSMOracle.evaluate_progress_equilibrium(seq, est_tokens)
            if not is_prog:
                continue

            seq_strs = [s.value for s in seq]
            seq_hash = hashlib.sha256("->".join(seq_strs).encode("utf-8")).hexdigest()[:12]
            if seq_hash in seen_hashes:
                continue
            seen_hashes.add(seq_hash)

            tools = [STATE_TOOL_MAPPING.get(s, ["harness/noop"])[0] for s in seq]
            score = round(margin + (len(seq) * 8.5), 2)

            valid_results.append(
                {
                    "sequence": seq_strs,
                    "tool_chain": tools,
                    "est_tokens": est_tokens,
                    "progress_margin": margin,
                    "progress_status": prog_status,
                    "sequence_hash": seq_hash,
                    "score": score,
                    "oracle_verdict": reason,
                }
            )

        valid_results.sort(key=lambda x: float(x["score"]), reverse=True)
        return valid_results


# ---------------------------------------------------------------------------
# Product-Driven Development (PDD) Core Model
# ---------------------------------------------------------------------------


@dataclass
class ProductEntity:
    """Core domain entity or state object."""

    name: str
    description: str
    fields: dict[str, str] = field(default_factory=dict)
    invariants: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProductEntity:
        return cls(
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            fields=dict(data.get("fields", {})),
            invariants=list(data.get("invariants", [])),
        )


@dataclass
class ProductCapability:
    """Functional ability or behavior provided by the system."""

    name: str
    description: str
    inputs: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    postconditions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProductCapability:
        return cls(
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            inputs=list(data.get("inputs", [])),
            outputs=list(data.get("outputs", [])),
            preconditions=list(data.get("preconditions", [])),
            postconditions=list(data.get("postconditions", [])),
        )


@dataclass
class ProductInterface:
    """External interaction surface (CLI, MCP, Python API, HTTP)."""

    name: str
    protocol: str
    methods: list[str] = field(default_factory=list)
    schema_definition: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProductInterface:
        return cls(
            name=str(data.get("name", "")),
            protocol=str(data.get("protocol", "cli")),
            methods=list(data.get("methods", [])),
            schema_definition=dict(data.get("schema_definition", {})),
        )


@dataclass
class ProductJourney:
    """End-to-end user or agent operational workflow."""

    name: str
    actor: str
    steps: list[str] = field(default_factory=list)
    expected_outcome: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProductJourney:
        return cls(
            name=str(data.get("name", "")),
            actor=str(data.get("actor", "user")),
            steps=list(data.get("steps", [])),
            expected_outcome=str(data.get("expected_outcome", "")),
        )


@dataclass
class ProductRule:
    """System-level invariant or constitutional guardrail."""

    id: str
    name: str
    statement: str
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProductRule:
        return cls(
            id=str(data.get("id", "")),
            name=str(data.get("name", "")),
            statement=str(data.get("statement", "")),
            severity=str(data.get("severity", "error")),
        )


@dataclass
class ProductModel:
    """Cohesive Git-backed product definition with deterministic validation."""

    name: str
    version: str
    description: str = ""
    entities: list[ProductEntity] = field(default_factory=list)
    capabilities: list[ProductCapability] = field(default_factory=list)
    interfaces: list[ProductInterface] = field(default_factory=list)
    journeys: list[ProductJourney] = field(default_factory=list)
    rules: list[ProductRule] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "entities": [e.to_dict() for e in self.entities],
            "capabilities": [c.to_dict() for c in self.capabilities],
            "interfaces": [i.to_dict() for i in self.interfaces],
            "journeys": [j.to_dict() for j in self.journeys],
            "rules": [r.to_dict() for r in self.rules],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProductModel:
        return cls(
            name=str(data.get("name", "Unnamed")),
            version=str(data.get("version", "1.0.0")),
            description=str(data.get("description", "")),
            entities=[ProductEntity.from_dict(e) for e in data.get("entities", [])],
            capabilities=[ProductCapability.from_dict(c) for c in data.get("capabilities", [])],
            interfaces=[ProductInterface.from_dict(i) for i in data.get("interfaces", [])],
            journeys=[ProductJourney.from_dict(j) for j in data.get("journeys", [])],
            rules=[ProductRule.from_dict(r) for r in data.get("rules", [])],
        )

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=True)

    @classmethod
    def from_json(cls, raw: str) -> ProductModel:
        return cls.from_dict(json.loads(raw))

    def save(self, path: Path | str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json() + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path | str) -> ProductModel:
        target = Path(path)
        if not target.is_file():
            raise FileNotFoundError(f"Product model file not found: {target}")
        return cls.from_json(target.read_text(encoding="utf-8"))

    def validate(self) -> list[str]:
        """Validate internal consistency of the product model."""
        errors: list[str] = []
        if not self.name.strip():
            errors.append("Model name cannot be empty")
        if not self.version.strip():
            errors.append("Model version cannot be empty")

        for kind, items, attr in (
            ("Entity", self.entities, "name"),
            ("Capability", self.capabilities, "name"),
            ("Interface", self.interfaces, "name"),
            ("Journey", self.journeys, "name"),
            ("Rule", self.rules, "id"),
        ):
            seen: set[str] = set()
            for item in items:
                ident = str(getattr(item, attr, "")).strip()
                if not ident:
                    errors.append(f"{kind} has empty {attr}")
                elif ident in seen:
                    errors.append(f"Duplicate {kind} {attr}: {ident!r}")
                else:
                    seen.add(ident)
        return errors


__all__ = [
    "STATE_TOOL_MAPPING",
    "FSMOracle",
    "FuzzStateMachineEngine",
    "ProductCapability",
    "ProductEntity",
    "ProductInterface",
    "ProductJourney",
    "ProductModel",
    "ProductRule",
    "TaskState",
]
