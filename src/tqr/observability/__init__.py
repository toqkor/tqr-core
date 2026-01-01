"""Pure-stdlib observability, structured logging, hash-chained audit, 6-state services & self-healing."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tqr.observability.exporter import (
        SUPPORTED_EXPORT_FORMATS,
        export_records,
        neutralize_formula_cell,
        normalize_export_format,
    )
    from tqr.observability.formatter import (
        format_audit_ansi,
        format_audit_line_ansi,
        format_latency_ansi,
        format_level_badge,
        format_log_line_ansi,
        format_logs_ansi,
        format_service_badge_ansi,
        format_service_table_ansi,
        should_use_color,
    )
    from tqr.observability.services import (
        SERVICE_STATES,
        ServiceSupervisor,
        check_all_services,
        repair_services,
        run_deep_doctor,
    )
    from tqr.observability.store import (
        LOG_LEVELS,
        REDACTED_PLACEHOLDER,
        ObservabilityStore,
        emit_runtime_audit,
        emit_runtime_log,
        redact_sensitive_mapping,
        redact_sensitive_text,
    )

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "SUPPORTED_EXPORT_FORMATS": ("tqr.observability.exporter", "SUPPORTED_EXPORT_FORMATS"),
    "export_records": ("tqr.observability.exporter", "export_records"),
    "neutralize_formula_cell": ("tqr.observability.exporter", "neutralize_formula_cell"),
    "normalize_export_format": ("tqr.observability.exporter", "normalize_export_format"),
    "format_audit_ansi": ("tqr.observability.formatter", "format_audit_ansi"),
    "format_audit_line_ansi": ("tqr.observability.formatter", "format_audit_line_ansi"),
    "format_latency_ansi": ("tqr.observability.formatter", "format_latency_ansi"),
    "format_level_badge": ("tqr.observability.formatter", "format_level_badge"),
    "format_log_line_ansi": ("tqr.observability.formatter", "format_log_line_ansi"),
    "format_logs_ansi": ("tqr.observability.formatter", "format_logs_ansi"),
    "format_service_badge_ansi": ("tqr.observability.formatter", "format_service_badge_ansi"),
    "format_service_table_ansi": ("tqr.observability.formatter", "format_service_table_ansi"),
    "should_use_color": ("tqr.observability.formatter", "should_use_color"),
    "SERVICE_STATES": ("tqr.observability.services", "SERVICE_STATES"),
    "ServiceSupervisor": ("tqr.observability.services", "ServiceSupervisor"),
    "check_all_services": ("tqr.observability.services", "check_all_services"),
    "repair_services": ("tqr.observability.services", "repair_services"),
    "run_deep_doctor": ("tqr.observability.services", "run_deep_doctor"),
    "LOG_LEVELS": ("tqr.observability.store", "LOG_LEVELS"),
    "REDACTED_PLACEHOLDER": ("tqr.observability.store", "REDACTED_PLACEHOLDER"),
    "ObservabilityStore": ("tqr.observability.store", "ObservabilityStore"),
    "emit_runtime_audit": ("tqr.observability.store", "emit_runtime_audit"),
    "emit_runtime_log": ("tqr.observability.store", "emit_runtime_log"),
    "redact_sensitive_mapping": ("tqr.observability.store", "redact_sensitive_mapping"),
    "redact_sensitive_text": ("tqr.observability.store", "redact_sensitive_text"),
}

__all__ = [
    "LOG_LEVELS",
    "REDACTED_PLACEHOLDER",
    "SERVICE_STATES",
    "SUPPORTED_EXPORT_FORMATS",
    "ObservabilityStore",
    "ServiceSupervisor",
    "check_all_services",
    "emit_runtime_audit",
    "emit_runtime_log",
    "export_records",
    "format_audit_ansi",
    "format_audit_line_ansi",
    "format_latency_ansi",
    "format_level_badge",
    "format_log_line_ansi",
    "format_logs_ansi",
    "format_service_badge_ansi",
    "format_service_table_ansi",
    "neutralize_formula_cell",
    "normalize_export_format",
    "redact_sensitive_mapping",
    "redact_sensitive_text",
    "repair_services",
    "run_deep_doctor",
    "should_use_color",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    return getattr(mod, attr_name)


def __dir__() -> list[str]:
    return sorted([*globals().keys(), *__all__])
