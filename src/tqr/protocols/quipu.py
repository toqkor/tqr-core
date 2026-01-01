"""QUIPU/2.1 SHA-256 cryptographic attestation, hash-chained ledger, and schema-first verifier."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from tqr.kernel import get_kernel

GENESIS_PREV_HASH = "0" * 64
QUIPU_SCHEMA_VERSION = "QUIPU/2.1"
_VALID_JSON_TYPES: frozenset[str] = frozenset(
    {"null", "boolean", "object", "array", "number", "integer", "string"}
)


def _canonical_bytes(payload: bytes | str | dict[str, Any] | list[Any]) -> bytes:
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    """Compute scalar SHA-256 hex digest directly via OpenSSL-backed hashlib."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256(payload: bytes | str | dict[str, Any] | list[Any]) -> str:
    """Compute SHA-256 hex digest for a canonicalized payload."""
    return _sha256_hex(_canonical_bytes(payload))


def compute_merkle_root(leaves: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root using the active dual-kernel backend."""
    return get_kernel().merkle_root(leaves)


@dataclass(frozen=True, slots=True)
class QuipuAttestation:
    """Immutable SHA-256 attestation receipt for an artifact or computation."""

    attestation_id: str
    subject: str
    sha256: str
    merkle_root: str
    created_at: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attestation_id": self.attestation_id,
            "subject": self.subject,
            "sha256": self.sha256,
            "merkle_root": self.merkle_root,
            "created_at": self.created_at,
            "metadata": dict(self.metadata),
        }


def attest_payload(
    subject: str,
    payload: bytes | str | dict[str, Any] | list[Any],
    *,
    metadata: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> QuipuAttestation:
    """Create a deterministic QUIPU SHA-256 attestation for a payload."""
    digest = compute_sha256(payload)
    meta = dict(metadata) if metadata else {}
    leaves = [digest]
    if meta:
        leaves.append(compute_sha256(meta))
    root = compute_merkle_root(leaves)
    timestamp = created_at or datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return QuipuAttestation(
        attestation_id=f"quipu-{digest[:12]}",
        subject=subject,
        sha256=digest,
        merkle_root=root,
        created_at=timestamp,
        metadata=meta,
    )


def verify_attestation(
    attestation: QuipuAttestation,
    payload: bytes | str | dict[str, Any] | list[Any],
) -> bool:
    """Verify a QUIPU attestation against payload in constant time."""
    expected_digest = compute_sha256(payload)
    if not hmac.compare_digest(attestation.sha256, expected_digest):
        return False
    leaves = [expected_digest]
    if attestation.metadata:
        leaves.append(compute_sha256(attestation.metadata))
    expected_root = compute_merkle_root(leaves)
    return hmac.compare_digest(attestation.merkle_root, expected_root)


def format_quipu_record(
    columns: dict[str, Any],
    *,
    prev_hash: str = GENESIS_PREV_HASH,
) -> dict[str, Any]:
    """Create one hash-chained columnar QUIPU ledger record."""
    if not isinstance(columns, dict):
        raise ValueError("columns must be a dictionary")
    canonical_cols = _canonical_bytes(columns).decode("ascii")
    record_hash = compute_sha256(f"{prev_hash}|{canonical_cols}")
    return {
        "prev_hash": prev_hash,
        "columns": dict(columns),
        "record_hash": record_hash,
    }


def verify_quipu_chain(
    records: Sequence[Any],
    *,
    expected_genesis_prev: str = GENESIS_PREV_HASH,
) -> tuple[bool, list[str]]:
    """Verify hash-chain integrity across columnar QUIPU records in constant time."""
    errors: list[str] = []
    expected_prev = expected_genesis_prev

    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            errors.append(f"Record {idx}: must be a mapping")
            continue

        prev_hash = record.get("prev_hash")
        columns = record.get("columns")
        record_hash = record.get("record_hash")

        if not isinstance(prev_hash, str) or not hmac.compare_digest(prev_hash, expected_prev):
            errors.append(
                f"Record {idx}: prev_hash mismatch (expected {expected_prev!r}, got {prev_hash!r})"
            )
        if not isinstance(columns, dict):
            errors.append(f"Record {idx}: columns must be a dictionary")
            continue
        if not isinstance(record_hash, str):
            errors.append(f"Record {idx}: missing string record_hash")
            continue

        canonical_cols = _canonical_bytes(columns).decode("ascii")
        recomputed = compute_sha256(f"{prev_hash}|{canonical_cols}")
        if not hmac.compare_digest(record_hash, recomputed):
            errors.append(f"Record {idx}: record_hash verification failed")
        expected_prev = record_hash

    return (len(errors) == 0, errors)


# ---------------------------------------------------------------------------
# QUIPU/2.1 Schema-First Conformance (QLAW_11) & Ref Integrity (QLAW_12)
# ---------------------------------------------------------------------------


def _resolve_local_json_pointer(root: Mapping[str, Any], pointer: str) -> tuple[bool, Any]:
    if not pointer.startswith("#/"):
        return False, None
    tokens = pointer[2:].split("/")
    cursor: Any = root
    for raw_tok in tokens:
        part = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cursor, Mapping) and part in cursor:
            cursor = cursor[part]
        else:
            return False, None
    return True, cursor


def _collect_refs(node: Any, path: str = "$") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(node, Mapping):
        raw_ref = node.get("$ref")
        if isinstance(raw_ref, str):
            found.append((path, raw_ref))
        for k, v in node.items():
            if k == "$ref":
                continue
            found.extend(_collect_refs(v, f"{path}.{k}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_collect_refs(item, f"{path}[{idx}]"))
    return found


def _validate_schema_node(node: Any, loc: str, findings: list[dict[str, Any]]) -> None:
    if isinstance(node, bool):
        return
    if not isinstance(node, Mapping):
        findings.append(
            {
                "law": "QLAW_11_SCHEMA_CONFORMANCE",
                "severity": "error",
                "location": loc,
                "message": f"Schema node at {loc} must be an object or boolean.",
            }
        )
        return

    raw_type = node.get("type")
    if raw_type is not None:
        if isinstance(raw_type, str):
            if raw_type not in _VALID_JSON_TYPES:
                findings.append(
                    {
                        "law": "QLAW_11_SCHEMA_CONFORMANCE",
                        "severity": "error",
                        "location": loc,
                        "message": f"Invalid JSON Schema type {raw_type!r} at {loc}.",
                    }
                )
        elif isinstance(raw_type, list):
            if not raw_type or any(
                not isinstance(t, str) or t not in _VALID_JSON_TYPES for t in raw_type
            ):
                findings.append(
                    {
                        "law": "QLAW_11_SCHEMA_CONFORMANCE",
                        "severity": "error",
                        "location": loc,
                        "message": f"Invalid type union {raw_type!r} at {loc}.",
                    }
                )
        else:
            findings.append(
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "severity": "error",
                    "location": loc,
                    "message": f"Schema 'type' at {loc} must be a string or list.",
                }
            )

    for comb in ("oneOf", "anyOf", "allOf"):
        if comb in node:
            sub = node[comb]
            if not isinstance(sub, list) or not sub:
                findings.append(
                    {
                        "law": "QLAW_11_SCHEMA_CONFORMANCE",
                        "severity": "error",
                        "location": f"{loc}.{comb}",
                        "message": f"'{comb}' must be a non-empty array of schemas.",
                    }
                )
            else:
                for idx, entry in enumerate(sub):
                    _validate_schema_node(entry, f"{loc}.{comb}[{idx}]", findings)

    if "enum" in node and (not isinstance(node["enum"], list) or len(node["enum"]) == 0):
        findings.append(
            {
                "law": "QLAW_11_SCHEMA_CONFORMANCE",
                "severity": "error",
                "location": f"{loc}.enum",
                "message": "'enum' must be a non-empty array.",
            }
        )

    if "discriminator" in node:
        disc = node["discriminator"]
        if not isinstance(disc, Mapping) or not isinstance(disc.get("propertyName"), str) or not str(disc.get("propertyName")).strip():
            findings.append(
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "severity": "error",
                    "location": f"{loc}.discriminator",
                    "message": "DiscriminatorObject requires a non-empty string 'propertyName'.",
                }
            )

    props = node.get("properties")
    if props is not None:
        if not isinstance(props, Mapping):
            findings.append(
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "severity": "error",
                    "location": f"{loc}.properties",
                    "message": "'properties' must be an object.",
                }
            )
        else:
            for pname, pval in props.items():
                _validate_schema_node(pval, f"{loc}.properties.{pname}", findings)

    if "items" in node:
        _validate_schema_node(node["items"], f"{loc}.items", findings)

    if "$defs" in node and isinstance(node["$defs"], Mapping):
        for dname, dval in node["$defs"].items():
            _validate_schema_node(dval, f"{loc}.$defs.{dname}", findings)


def _check_instance_against_schema(
    instance: Any,
    schema: Mapping[str, Any],
    root_doc: Mapping[str, Any],
    findings: list[dict[str, Any]],
) -> None:
    try:
        jsonschema_mod: Any = __import__("jsonschema")
        validator_cls = jsonschema_mod.Draft202012Validator

        merged_schema = dict(schema)
        if "$defs" not in merged_schema and isinstance(root_doc.get("$defs"), Mapping):
            merged_schema["$defs"] = dict(root_doc["$defs"])
        if "@components" not in merged_schema and isinstance(root_doc.get("@components"), Mapping):
            merged_schema["@components"] = dict(root_doc["@components"])
        validator = validator_cls(merged_schema)
        for err in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path)):
            loc = ".".join(str(p) for p in err.absolute_path) or "@data"
            findings.append(
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "severity": "error",
                    "location": loc,
                    "message": err.message,
                }
            )
        return
    except ImportError:
        pass

    # Pure-stdlib required/property check fallback
    if isinstance(instance, Mapping) and isinstance(schema.get("required"), list):
        for req_key in schema["required"]:
            if req_key not in instance:
                findings.append(
                    {
                        "law": "QLAW_11_SCHEMA_CONFORMANCE",
                        "severity": "error",
                        "location": f"@data.{req_key}",
                        "message": f"Missing required property {req_key!r}.",
                    }
                )


def verify_quipu_v21_document(document: Mapping[str, Any]) -> dict[str, Any]:
    """Verify a QUIPU/2.1 schema-first document against QLAW_11 and QLAW_12."""
    if not isinstance(document, Mapping):
        raise TypeError("QUIPU/2.1 document must be a mapping.")

    findings: list[dict[str, Any]] = []
    laws_checked: list[str] = ["QLAW_11_SCHEMA_CONFORMANCE", "QLAW_12_REF_INTEGRITY"]

    # QLAW_11: Validate @info, @schema, $defs, @components.schemas, and optional @data
    info = document.get("@info")
    if info is not None:
        if not isinstance(info, Mapping):
            findings.append(
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "severity": "error",
                    "location": "@info",
                    "message": "@info must be an object with non-empty title and version.",
                }
            )
        else:
            for req in ("title", "version"):
                val = info.get(req)
                if not isinstance(val, str) or not val.strip():
                    findings.append(
                        {
                            "law": "QLAW_11_SCHEMA_CONFORMANCE",
                            "severity": "error",
                            "location": f"@info.{req}",
                            "message": f"@info.{req} must be a non-empty string.",
                        }
                    )

    if "@schema" in document:
        _validate_schema_node(document["@schema"], "@schema", findings)

    if "$defs" in document:
        defs = document["$defs"]
        if not isinstance(defs, Mapping):
            findings.append(
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "severity": "error",
                    "location": "$defs",
                    "message": "$defs must be a mapping of SchemaObjects.",
                }
            )
        else:
            for dname, dschema in defs.items():
                _validate_schema_node(dschema, f"$defs.{dname}", findings)

    components = document.get("@components")
    if isinstance(components, Mapping) and isinstance(components.get("schemas"), Mapping):
        for sname, sdef in components["schemas"].items():
            _validate_schema_node(sdef, f"@components.schemas.{sname}", findings)

    # QLAW_12: Resolve every $ref pointer and reject dangling/external/cyclic refs (3-color DFS)
    all_refs = _collect_refs(document)
    resolved_cache: dict[str, tuple[bool, Any]] = {}

    def _resolve_cached(ptr: str) -> tuple[bool, Any]:
        if ptr not in resolved_cache:
            resolved_cache[ptr] = _resolve_local_json_pointer(document, ptr)
        return resolved_cache[ptr]

    # 3-color DFS over local JSON pointers: 0 = unvisited, 1 = visiting (gray), 2 = done (black)
    color: dict[str, int] = {}
    cycle_for_ptr: dict[str, list[str] | None] = {}

    def _dfs_cycle(ptr: str, stack: list[str]) -> list[str] | None:
        state = color.get(ptr, 0)
        if state == 1:
            idx = stack.index(ptr) if ptr in stack else 0
            return [*stack[idx:], ptr]
        if state == 2:
            return cycle_for_ptr.get(ptr)
        color[ptr] = 1
        stack.append(ptr)
        ok_t, obj = _resolve_cached(ptr)
        found_cycle: list[str] | None = None
        if ok_t:
            for _sub_loc, nxt_ref in _collect_refs(obj, ptr):
                if not nxt_ref.startswith("#/"):
                    continue
                ok_n, _ = _resolve_cached(nxt_ref)
                if not ok_n:
                    continue
                cyc = _dfs_cycle(nxt_ref, stack)
                if cyc is not None:
                    found_cycle = cyc
                    break
        stack.pop()
        color[ptr] = 2
        cycle_for_ptr[ptr] = found_cycle
        return found_cycle

    for loc, ref_target in all_refs:
        if not ref_target.startswith("#/"):
            findings.append(
                {
                    "law": "QLAW_12_REF_INTEGRITY",
                    "severity": "error",
                    "location": loc,
                    "message": f"External or non-pointer $ref forbidden in QUIPU/2.1: {ref_target!r}.",
                }
            )
            continue
        ok_ref, _target_obj = _resolve_cached(ref_target)
        if not ok_ref:
            findings.append(
                {
                    "law": "QLAW_12_REF_INTEGRITY",
                    "severity": "error",
                    "location": loc,
                    "message": f"Unresolved $ref target {ref_target!r}.",
                }
            )
            continue
        cycle_chain = _dfs_cycle(ref_target, [])
        if cycle_chain is not None:
            chain_str = " -> ".join(cycle_chain)
            cycle_msg = (
                f"Direct self-referential $ref cycle detected ({chain_str})."
                if len(cycle_chain) == 2 and cycle_chain[0] == cycle_chain[1]
                else f"Cyclic $ref detected ({chain_str})."
            )
            findings.append(
                {
                    "law": "QLAW_12_REF_INTEGRITY",
                    "severity": "error",
                    "location": loc,
                    "message": cycle_msg,
                }
            )

    # Validate @data instance against @schema when schema has no structural errors
    if "@data" in document and isinstance(document.get("@schema"), Mapping) and not findings:
        _check_instance_against_schema(document["@data"], document["@schema"], document, findings)

    # Optionally validate hash-chained records if present
    raw_records = document.get("@records", document.get("records"))
    if isinstance(raw_records, list) and raw_records:
        laws_checked.append("QLAW_03_HASH_CHAIN")
        chain_ok, chain_errs = verify_quipu_chain(raw_records)
        if not chain_ok:
            for err_msg in chain_errs:
                findings.append(
                    {
                        "law": "QLAW_03_HASH_CHAIN",
                        "severity": "error",
                        "location": "records",
                        "message": err_msg,
                    }
                )

    errors = [str(f["message"]) for f in findings if f.get("severity") == "error"]
    return {
        "valid": len(errors) == 0,
        "version": QUIPU_SCHEMA_VERSION,
        "laws_checked": laws_checked,
        "refs_verified": len(all_refs),
        "finding_count": len(findings),
        "findings": findings,
        "errors": errors,
    }


def quipu_to_openapi_31(document: Mapping[str, Any]) -> dict[str, Any]:
    """Project a QUIPU/2.1 schema-first document to an OpenAPI 3.1.0 specification."""
    raw_info = document.get("@info")
    info: Mapping[str, Any] = raw_info if isinstance(raw_info, Mapping) else {}
    raw_comp = document.get("@components")
    components: Mapping[str, Any] = raw_comp if isinstance(raw_comp, Mapping) else {}
    schemas: dict[str, Any] = {}
    comp_schemas = components.get("schemas")
    if isinstance(comp_schemas, Mapping):
        schemas.update(dict(comp_schemas))
    raw_defs = document.get("$defs")
    if isinstance(raw_defs, Mapping):
        for key, val in raw_defs.items():
            schemas.setdefault(str(key), val)
    raw_root_schema = document.get("@schema")
    if isinstance(raw_root_schema, Mapping):
        schemas.setdefault("RootSchema", dict(raw_root_schema))

    paths: dict[str, Any] = {}
    raw_paths = document.get("@paths")
    if isinstance(raw_paths, Mapping):
        paths.update(dict(raw_paths))
    raw_ops = document.get("@operations")
    if isinstance(raw_ops, Mapping):
        for op_id, op_spec in raw_ops.items():
            if not isinstance(op_spec, Mapping):
                continue
            path_str = str(op_spec.get("path") or f"/operations/{op_id}")
            method = str(op_spec.get("method") or "post").lower()
            paths.setdefault(path_str, {})[method] = {
                "operationId": str(op_id),
                "summary": str(op_spec.get("summary") or op_id),
                "description": str(op_spec.get("description") or ""),
                "responses": {"200": {"description": "OK"}},
            }

    return {
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": str(info.get("title") or "QUIPU/2.1 Projected API"),
            "version": str(info.get("version") or "1.0.0"),
            "description": str(info.get("description") or ""),
        },
        "paths": paths,
        "components": {"schemas": schemas},
    }
