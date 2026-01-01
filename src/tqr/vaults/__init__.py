"""Read-only data vault mounting and FTS5 SQLite search service."""

from __future__ import annotations

from tqr.vaults.service import (
    MountedIndex,
    MountedVault,
    VaultMountService,
    build_readonly_sqlite_uri,
    discover_fts5_tables,
    sanitize_fts5_query,
)

__all__ = [
    "MountedIndex",
    "MountedVault",
    "VaultMountService",
    "build_readonly_sqlite_uri",
    "discover_fts5_tables",
    "sanitize_fts5_query",
]
