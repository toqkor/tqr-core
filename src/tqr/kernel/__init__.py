"""Dual-kernel runtime exports (Rust native stdio worker or pure-Python stdlib fallback)."""

from tqr.kernel.fallback_py import (
    FallbackPythonKernel,
    KernelBackend,
    fast_search_bytes_py,
    kahn_toposort_py,
    merkle_root_py,
    palace_fsrs_py,
    palace_ppr_py,
    palace_subset_py,
    pulse_rollup_py,
    redact_pii_py,
    rrf_score_py,
    scan_bytes_py,
    sha256_hex_py,
    symbol_extract_py,
)
from tqr.kernel.rust_bridge import (
    RustKernelAdapter,
    find_rust_binary_path,
    find_rust_library_path,
    get_kernel,
    get_kernel_backend_name,
    is_rust_available,
)

__all__ = [
    "FallbackPythonKernel",
    "KernelBackend",
    "RustKernelAdapter",
    "fast_search_bytes_py",
    "find_rust_binary_path",
    "find_rust_library_path",
    "get_kernel",
    "get_kernel_backend_name",
    "is_rust_available",
    "kahn_toposort_py",
    "merkle_root_py",
    "palace_fsrs_py",
    "palace_ppr_py",
    "palace_subset_py",
    "pulse_rollup_py",
    "redact_pii_py",
    "rrf_score_py",
    "scan_bytes_py",
    "sha256_hex_py",
    "symbol_extract_py",
]
