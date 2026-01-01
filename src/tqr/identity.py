"""White-label single-slug brand identity model and loader."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SLUG_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,23}$")
ENV_PREFIX_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{1,23}$")
PROTOCOL_PATTERN = re.compile(r"^[a-z][a-z0-9-]+/v[0-9]+(?:\.[0-9]+)?$")
VALID_MODES: frozenset[str] = frozenset({"standard", "independent-fork", "migrate-legacy"})
DEFAULT_PACK_PROTOCOL = "harness-pack/v1"
PACK_PROTOCOL_V1_1 = "harness-pack/v1.1"
SUPPORTED_PACK_PROTOCOLS: tuple[str, ...] = (DEFAULT_PACK_PROTOCOL, PACK_PROTOCOL_V1_1)
DEFAULT_SLUG = "tqr"


def validate_slug(slug: str) -> str:
    """Validate and return a canonical white-label slug.

    Rules:
        - Lowercase ASCII letter followed by 1..23 lowercase letters, digits, or hyphens.
        - Total length 2..24 characters (`^[a-z][a-z0-9-]{1,23}$`).
    """
    if not isinstance(slug, str) or not SLUG_PATTERN.fullmatch(slug):
        raise ValueError(
            f"Invalid brand slug {slug!r}: must match {SLUG_PATTERN.pattern}"
        )
    return slug


def default_accepted_protocols(slug: str = DEFAULT_SLUG) -> tuple[str, ...]:
    """Return canonical v1 and v1.1 accepted wire protocols for a white-label slug."""
    valid = validate_slug(slug)
    return (
        DEFAULT_PACK_PROTOCOL,
        PACK_PROTOCOL_V1_1,
        f"{valid}-pack/v1",
        f"{valid}-pack/v1.1",
    )


@dataclass(frozen=True, slots=True)
class BrandProfile:
    """Immutable white-label identity derived from identity.toml or clean-room defaults."""

    slug: str = "tqr"
    display_name: str = "TQR"
    cli_binary: str = "tqr"
    env_prefix: str = "TQR"
    mode: str = "standard"
    pack_protocol: str = DEFAULT_PACK_PROTOCOL
    accepted_protocols: tuple[str, ...] = (
        DEFAULT_PACK_PROTOCOL,
        PACK_PROTOCOL_V1_1,
        "tqr-pack/v1",
        "tqr-pack/v1.1",
    )
    mcp_server_name: str = ""
    hook_binary_name: str = ""
    plugin_namespace: str = ""
    upstream_origin: str = "none"

    def __post_init__(self) -> None:
        validate_slug(self.slug)
        if not self.display_name or len(self.display_name) > 64:
            raise ValueError("display_name must be 1..64 characters")
        validate_slug(self.cli_binary)
        if not ENV_PREFIX_PATTERN.fullmatch(self.env_prefix):
            raise ValueError(
                f"Invalid env_prefix {self.env_prefix!r}: must match {ENV_PREFIX_PATTERN.pattern}"
            )
        if self.mode not in VALID_MODES:
            raise ValueError(
                f"Invalid mode {self.mode!r}: expected one of {sorted(VALID_MODES)}"
            )
        if self.pack_protocol not in SUPPORTED_PACK_PROTOCOLS:
            raise ValueError(
                f"Unsupported pack_protocol {self.pack_protocol!r}: "
                f"expected one of {list(SUPPORTED_PACK_PROTOCOLS)}"
            )

        protocols_tuple = tuple(self.accepted_protocols)
        if not protocols_tuple:
            protocols_tuple = default_accepted_protocols(self.slug)
        for proto in protocols_tuple:
            if not isinstance(proto, str) or not PROTOCOL_PATTERN.fullmatch(proto):
                raise ValueError(
                    f"Invalid protocol identifier {proto!r}: must match {PROTOCOL_PATTERN.pattern}"
                )
        if DEFAULT_PACK_PROTOCOL not in protocols_tuple:
            raise ValueError(
                f"accepted_protocols must include {DEFAULT_PACK_PROTOCOL!r}"
            )
        # Preserve unique order.
        deduped = tuple(dict.fromkeys(protocols_tuple))
        object.__setattr__(self, "accepted_protocols", deduped)

        if not self.mcp_server_name:
            object.__setattr__(self, "mcp_server_name", f"{self.slug}-mcp")
        if not self.hook_binary_name:
            object.__setattr__(self, "hook_binary_name", f"{self.slug}-hook")
        if not self.plugin_namespace:
            object.__setattr__(self, "plugin_namespace", self.slug)

    @classmethod
    def for_slug(
        cls,
        slug: str,
        *,
        display_name: str | None = None,
        mode: str = "standard",
        upstream_origin: str = "none",
    ) -> BrandProfile:
        """Build a consistent BrandProfile derived from a single slug."""
        valid = validate_slug(slug)
        env_prefix = valid.upper().replace("-", "_")
        label = display_name if display_name else valid.upper()
        return cls(
            slug=valid,
            display_name=label,
            cli_binary=valid,
            env_prefix=env_prefix,
            mode=mode,
            pack_protocol=DEFAULT_PACK_PROTOCOL,
            accepted_protocols=default_accepted_protocols(valid),
            mcp_server_name=f"{valid}-mcp",
            hook_binary_name=f"{valid}-hook",
            plugin_namespace=valid,
            upstream_origin=upstream_origin,
        )

    def env_var(self, suffix: str) -> str:
        """Return the brand-prefixed environment variable name."""
        return f"{self.env_prefix}_{suffix.upper()}"

    def to_framework_dict(self) -> dict[str, Any]:
        """Serialize the [framework] section for identity.toml."""
        return {
            "slug": self.slug,
            "display_name": self.display_name,
            "cli_binary": self.cli_binary,
            "env_prefix": self.env_prefix,
            "mode": self.mode,
            "pack_protocol": self.pack_protocol,
            "accepted_protocols": list(self.accepted_protocols),
            "mcp_server_name": self.mcp_server_name,
            "hook_binary_name": self.hook_binary_name,
            "plugin_namespace": self.plugin_namespace,
            "upstream_origin": self.upstream_origin,
        }

    def to_toml_dict(self) -> dict[str, Any]:
        """Serialize the full identity.toml document structure."""
        return {
            "schema_version": "1.0",
            "framework": self.to_framework_dict(),
        }


def resolve_default_config_dir(slug: str = DEFAULT_SLUG) -> Path:
    """Resolve the flat single-level XDG configuration directory for a slug."""
    valid = validate_slug(slug)
    env_prefix = valid.upper().replace("-", "_")
    for key in (f"{env_prefix}_CONFIG_DIR", "HARNESS_CONFIG_DIR"):
        override = os.environ.get(key)
        if override:
            return Path(override).expanduser()
    xdg_config = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg_config).expanduser() if xdg_config else Path.home() / ".config"
    return base / valid


def load_brand_profile(config_dir: Path | None = None) -> BrandProfile:
    """Load BrandProfile from `<config_dir>/identity.toml` or clean-room defaults."""
    target_dir = (
        Path(config_dir).expanduser()
        if config_dir is not None
        else resolve_default_config_dir(DEFAULT_SLUG)
    )
    identity_file = target_dir / "identity.toml"
    if not identity_file.is_file():
        return BrandProfile()

    parsed = tomllib.loads(identity_file.read_text(encoding="utf-8"))
    section = parsed.get("framework") if isinstance(parsed.get("framework"), dict) else parsed
    if not isinstance(section, dict):
        raise ValueError(f"Invalid [framework] table in {identity_file}")

    slug = validate_slug(str(section.get("slug", DEFAULT_SLUG)))
    env_prefix_default = slug.upper().replace("-", "_")
    display_default = slug.upper()
    accepted_raw = section.get(
        "accepted_protocols",
        list(default_accepted_protocols(slug)),
    )
    if not isinstance(accepted_raw, list):
        raise ValueError("accepted_protocols must be a list of protocol strings")

    return BrandProfile(
        slug=slug,
        display_name=str(section.get("display_name", display_default)),
        cli_binary=str(section.get("cli_binary", slug)),
        env_prefix=str(section.get("env_prefix", env_prefix_default)),
        mode=str(section.get("mode", "standard")),
        pack_protocol=str(section.get("pack_protocol", DEFAULT_PACK_PROTOCOL)),
        accepted_protocols=tuple(str(item) for item in accepted_raw),
        mcp_server_name=str(section.get("mcp_server_name", f"{slug}-mcp")),
        hook_binary_name=str(section.get("hook_binary_name", f"{slug}-hook")),
        plugin_namespace=str(section.get("plugin_namespace", slug)),
        upstream_origin=str(section.get("upstream_origin", "none")),
    )
