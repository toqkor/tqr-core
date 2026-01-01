"""High-level dual-mode Python SDK client (`TqrClient`) for TQR Core.

Supports:
1. Local in-process mode (zero network overhead, direct module execution).
2. Remote HTTP API mode (connects to loopback `<Display Name> OS` FastAPI server
   with explicit timeouts and browser-safe headers).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
import json
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from tqr import __version__
from tqr.config import TqrConfig, load_config, validate_config_dir
from tqr.kernel import get_kernel, get_kernel_backend_name
from tqr.kernel.fsm_pdd import FSMOracle, FuzzStateMachineEngine, ProductModel, TaskState
from tqr.palace.graph import PalaceGraph
from tqr.protocols.gate0 import enforce_hook_budget, scan_text
from tqr.protocols.qloom import WeaveTask, verify_qloom_packet, verify_weave
from tqr.protocols.quipu import (
    attest_payload,
    format_quipu_record,
    verify_attestation,
    verify_quipu_chain,
    verify_quipu_v21_document,
)
from tqr.protocols.toon import decode_toon, encode_toon
from tqr.sdk.bridges import PackBridgeHub, PackGateway
from tqr.sdk.registry import PackRegistry
from tqr.vaults.service import VaultMountService


class _Gate0Namespace:
    def __init__(self, client: TqrClient) -> None:
        self._client = client

    def scan(
        self,
        text: str,
        *,
        allow_loopback: bool = False,
        include_pack_rules: bool = True,
    ) -> dict[str, Any]:
        if self._client.is_remote:
            return self._client._post(
                "/api/v1/control-plane/hooks/simulate",
                {"event": "PreToolUse", "payload": {"text": text}},
            )
        extra_rules: list[Any] = []
        if include_pack_rules:
            extra_rules = [
                r for r in self._client.hub.gate0_rules() if not callable(r)
            ]
        hits = scan_text(
            text,
            allow_loopback=allow_loopback,
            extra_rules=extra_rules or None,
        )
        return {
            "passed": len(hits) == 0,
            "violation_count": len(hits),
            "violations": [h.to_dict() for h in hits],
        }

    def enforce_budget(self, payload: str, *, max_chars: int = 8000) -> str:
        return enforce_hook_budget(payload, max_chars=max_chars)


class _QuipuNamespace:
    def __init__(self, client: TqrClient) -> None:
        self._client = client

    def attest(
        self,
        subject: str,
        payload: bytes | str | dict[str, Any] | list[Any],
        *,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return attest_payload(subject, payload, metadata=metadata).to_dict()

    def verify_record_chain(self, records: Sequence[Any]) -> dict[str, Any]:
        valid, errors = verify_quipu_chain(records)
        return {"valid": valid, "errors": errors}

    def record(self, columns: dict[str, Any], *, prev_hash: str = "0" * 64) -> dict[str, Any]:
        return format_quipu_record(columns, prev_hash=prev_hash)

    def verify_v21(self, document: Mapping[str, Any]) -> dict[str, Any]:
        return verify_quipu_v21_document(document)

    def verify_attestation(self, attestation: Any, payload: Any) -> bool:
        return verify_attestation(attestation, payload)


class _QloomNamespace:
    def __init__(self, client: TqrClient) -> None:
        self._client = client

    def verify_weave(self, tasks: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        weave_tasks = [
            WeaveTask(
                task_id=str(item.get("task_id") or item.get("id") or f"t{idx}"),
                depends_on=tuple(str(d) for d in item.get("depends_on", [])),
                read_set=frozenset(str(r) for r in item.get("read_set", [])),
                write_set=frozenset(str(w) for w in item.get("write_set", [])),
            )
            for idx, item in enumerate(tasks, start=1)
        ]
        res = verify_weave(weave_tasks)
        return {
            "valid": res.valid,
            "topo_order": list(res.topo_order),
            "waves": [list(w) for w in res.waves],
            "conflicts": [
                {
                    "wave_index": c.wave_index,
                    "task_a": c.task_a,
                    "task_b": c.task_b,
                    "conflict_type": c.conflict_type,
                    "overlapping_paths": list(c.overlapping_paths),
                }
                for c in res.conflicts
            ],
            "errors": list(res.errors),
        }

    def verify_packet(
        self,
        packet: Mapping[str, Any] | str,
        *,
        max_wire_chars: int = 8000,
    ) -> dict[str, Any]:
        return verify_qloom_packet(packet, max_wire_chars=max_wire_chars)


class _ToonNamespace:
    def encode(self, records: list[dict[str, Any]]) -> str:
        return encode_toon(records)

    def decode(self, toon_text: str) -> list[dict[str, Any]]:
        return decode_toon(toon_text)


class _FsmNamespace:
    def validate(
        self,
        sequence: Sequence[TaskState | str],
        *,
        is_mutation_task: bool = False,
    ) -> dict[str, Any]:
        states = [s if isinstance(s, TaskState) else TaskState(str(s)) for s in sequence]
        ok, reason = FSMOracle.validate_sequence(states, is_mutation_task=is_mutation_task)
        return {"valid": ok, "verdict": reason}

    def fuzz(
        self,
        *,
        intent_type: str = "refactoring",
        is_mutation: bool = True,
        trials: int = 20,
        seed: int | None = 42,
    ) -> list[dict[str, Any]]:
        return FuzzStateMachineEngine(seed=seed).generate_fuzz_sequences(
            intent_type=intent_type,
            is_mutation=is_mutation,
            trials=trials,
        )


class _PddNamespace:
    def validate_model(self, model_or_dict: ProductModel | dict[str, Any]) -> dict[str, Any]:
        model = (
            model_or_dict
            if isinstance(model_or_dict, ProductModel)
            else ProductModel.from_dict(model_or_dict)
        )
        errors = model.validate()
        return {"valid": len(errors) == 0, "errors": errors, "name": model.name}


class _PalaceNamespace:
    def __init__(self, client: TqrClient) -> None:
        self._client = client

    def _graph(self) -> PalaceGraph:
        vault_svc = VaultMountService(config=self._client.config, registry=self._client.registry)
        return PalaceGraph.from_registry(self._client.registry, vault_service=vault_svc)

    def wings(self) -> list[dict[str, Any]]:
        if self._client.is_remote:
            return list(self._client._get("/api/v1/palace/wings").get("wings", []))
        return self._graph().list_wings()

    def traverse(self, seed_wing: str, *, alpha: float = 0.85, top_k: int = 10) -> dict[str, Any]:
        if self._client.is_remote:
            return self._client._post(
                "/api/v1/palace/traverse",
                {"seed_wing": seed_wing, "alpha": alpha, "top_k": top_k},
            )
        return self._graph().ppr_traverse(seed_wing, alpha=alpha, top_k=top_k)

    def search(self, query: str, *, seed_wing: str | None = None, limit: int = 10) -> dict[str, Any]:
        if self._client.is_remote:
            return self._client._post(
                "/api/v1/palace/search",
                {"query": query, "seed_wing": seed_wing, "limit": limit},
            )
        return self._graph().search(query, seed_wing=seed_wing, limit=limit)


class _VaultsNamespace:
    def __init__(self, client: TqrClient) -> None:
        self._client = client

    def list_indexes(self) -> list[dict[str, Any]]:
        svc = VaultMountService(config=self._client.config, registry=self._client.registry)
        return svc.list_mounted_indexes()

    def search(self, query: str, *, index_id: str | None = None, limit: int = 10) -> dict[str, Any]:
        svc = VaultMountService(config=self._client.config, registry=self._client.registry)
        if index_id:
            return svc.search_index(index_id, query, limit=limit)
        return svc.search_all(query, limit=limit)


class _PackFacadeNamespace:
    """Dynamic facade exposing pack-registered MCP tools for a domain/capability prefix."""

    def __init__(self, client: TqrClient, prefix: str) -> None:
        self._client = client
        self._prefix = prefix

    def list_tools(self) -> list[str]:
        """List registered pack tool names matching this facade prefix."""
        names: list[str] = []
        prefix_us = f"{self._prefix}_"
        prefix_hy = f"{self._prefix}-"
        for name in self._client._iter_pack_tool_handlers():
            if name.startswith((prefix_us, prefix_hy)):
                names.append(name)
        return sorted(names)

    def call(self, subtool_name: str, **kwargs: Any) -> Any:
        """Invoke `<prefix>_<subtool_name>` (or exact `subtool_name`) via `call_pack_tool`."""
        handlers = self._client._iter_pack_tool_handlers()
        prefixed = f"{self._prefix}_{subtool_name}"
        target = prefixed if prefixed in handlers else subtool_name
        return self._client.call_pack_tool(target, **kwargs)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        def _invoker(**kwargs: Any) -> Any:
            return self.call(name, **kwargs)

        _invoker.__name__ = name
        return _invoker


class TqrClient:
    """High-level white-label Python SDK client supporting local and HTTP OS modes."""

    def __init__(
        self,
        *,
        config: TqrConfig | None = None,
        config_dir: Path | None = None,
        registry: PackRegistry | None = None,
        base_url: str | None = None,
        capability_token: str | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.base_url: str | None = base_url.rstrip("/") if base_url else None
        self.capability_token: str | None = capability_token
        self.timeout: float = max(1.0, float(timeout))
        self.config: TqrConfig = (
            config if config is not None else load_config(config_dir=config_dir)
        )
        self.registry: PackRegistry = (
            registry if registry is not None else PackRegistry.discover(self.config)
        )
        self.hub = PackBridgeHub(self.registry)
        self.gateway = PackGateway(self.registry)

        self.gate0 = _Gate0Namespace(self)
        self.quipu = _QuipuNamespace(self)
        self.qloom = _QloomNamespace(self)
        self.toon = _ToonNamespace()
        self.fsm = _FsmNamespace()
        self.pdd = _PddNamespace()
        self.palace = _PalaceNamespace(self)
        self.vaults = _VaultsNamespace(self)
        self.sdd = _PackFacadeNamespace(self, "sdd")
        self.security = _PackFacadeNamespace(self, "security")
        self.workflows = _PackFacadeNamespace(self, "workflows")
        self.teams = _PackFacadeNamespace(self, "teams")
        self.factory = _PackFacadeNamespace(self, "factory")
        self.enterprise = _PackFacadeNamespace(self, "enterprise")

    def _iter_pack_tool_handlers(self) -> dict[str, Any]:
        handlers: dict[str, Any] = {}
        raw_batches = self.registry.pm.hook.register_mcp_tools()
        for batch in raw_batches:
            if not batch:
                continue
            entries = batch if isinstance(batch, (list, tuple)) else [batch]
            for item in entries:
                if not isinstance(item, Mapping):
                    continue
                name = str(item.get("name") or "").strip()
                handler = item.get("handler")
                if name and callable(handler):
                    handlers[name] = handler
        return handlers

    def call_pack_tool(self, tool_name: str, **kwargs: Any) -> Any:
        """Invoke a pack-registered MCP tool in local or remote HTTP mode."""
        if self.is_remote:
            res = self._post(
                "/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": kwargs},
                },
            )
            return res
        handlers = self._iter_pack_tool_handlers()
        handler = handlers.get(tool_name)
        if handler is None:
            raise KeyError(f"Pack tool not found: {tool_name}")
        result = handler(kwargs)
        if inspect.isawaitable(result):
            async def _await_result(awaitable_obj: Any) -> Any:
                return await awaitable_obj

            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return asyncio.run(_await_result(result))
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(asyncio.run, _await_result(result)).result()
        return result

    @property
    def is_remote(self) -> bool:
        return self.base_url is not None

    def _build_request(
        self,
        endpoint: str,
        data: dict[str, Any] | None = None,
    ) -> urllib.request.Request:
        if not self.base_url:
            raise RuntimeError("TqrClient is in local mode; base_url is not configured.")
        url = f"{self.base_url}{endpoint}"
        parsed_url = urlparse(url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
            raise ValueError(f"Unsupported URL scheme in TqrClient: {url!r}")
        body = json.dumps(data, ensure_ascii=True).encode("utf-8") if data is not None else None
        headers = {
            "User-Agent": f"{self.config.identity.slug}-python-sdk/{__version__}",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "Content-Type": "application/json",
        }
        if self.capability_token:
            headers["X-TQR-Capability-Token"] = self.capability_token
        return urllib.request.Request(url, data=body, headers=headers)

    def _get(self, endpoint: str) -> dict[str, Any]:
        req = self._build_request(endpoint)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
            parsed = json.loads(resp.read().decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {"data": parsed}

    def _post(self, endpoint: str, data: dict[str, Any]) -> dict[str, Any]:
        req = self._build_request(endpoint, data=data)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
            parsed = json.loads(resp.read().decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {"data": parsed}

    def health(self) -> dict[str, Any]:
        """Return health metadata from remote OS server or local microkernel."""
        if self.is_remote:
            return self._get("/health")
        return {
            "status": "ok",
            "slug": self.config.identity.slug,
            "display_name": self.config.identity.display_name,
            "version": __version__,
            "active_profile": self.config.active_profile,
            "kernel": get_kernel_backend_name(),
            "packs_loaded": len(self.registry.list_packs()),
            "codecs_mounted": len(self.gateway.list_codecs()),
        }

    def doctor(self) -> dict[str, Any]:
        """Run local or remote diagnostic verification."""
        if self.is_remote:
            return self._get("/api/v1/control-plane/overview")
        schema_errors: list[str] = []
        if (self.config.config_dir / "config.toml").is_file():
            schema_errors = validate_config_dir(self.config.config_dir)
        kernel = get_kernel()
        return {
            "ok": len(schema_errors) == 0 and len(self.registry.load_errors) == 0,
            "version": __version__,
            "slug": self.config.identity.slug,
            "active_profile": self.config.active_profile,
            "kernel": kernel.backend_name,
            "config_valid": len(schema_errors) == 0,
            "config_errors": schema_errors,
            "packs_loaded": len(self.registry.list_packs()),
            "load_errors": list(self.registry.load_errors),
            "gateway": self.gateway.snapshot(),
        }


__all__ = ["TqrClient"]
