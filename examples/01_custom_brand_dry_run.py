"""Example 01: White-label custom brand dry-run and WSL2 preflight guard demo.

Demonstrates zero-mutation execution inside a temporary directory:
- Constructing an immutable white-label BrandProfile (`atlas`)
- Running the 7-step installer headlessly with `--dry-run` and `--no-modify-path`
- Verifying strict zero disk writes under `--dry-run`
- Demonstrating WSL2 hot-state `/mnt/c` rejection while permitting cold archive vaults
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from tqr.identity import BrandProfile, validate_slug
from tqr.installer.preflight import PlatformInfo, preflight_check
from tqr.installer.presets import default_paths_for_slug
from tqr.installer.wizard import run_installer


def main() -> None:
    slug = validate_slug("atlas")
    brand = BrandProfile.for_slug(
        slug,
        display_name="Atlas",
        mode="independent-fork",
    )
    assert brand.cli_binary == "atlas"
    assert brand.env_prefix == "ATLAS"
    assert brand.mcp_server_name == "atlas-mcp"
    assert brand.hook_binary_name == "atlas-hook"
    assert brand.accepted_protocols == ("harness-pack/v1", "atlas-pack/v1")

    with tempfile.TemporaryDirectory(prefix="tqr_ex01_") as tmp:
        fake_home = Path(tmp)
        captured: list[str] = []

        exit_code = run_installer(
            [
                "--non-interactive",
                "--mode",
                "independent-fork",
                "--slug",
                "atlas",
                "--display-name",
                "Atlas",
                "--preset",
                "minimal",
                "--no-modify-path",
                "--dry-run",
                "--json",
            ],
            output_fn=captured.append,
            home_override=fake_home,
        )
        assert exit_code == 0, f"Expected exit 0, got {exit_code}"

        payload = json.loads("\n".join(captured))
        assert payload["ok"] is True
        assert payload["dry_run"] is True
        assert payload["result"]["actions_executed"] == 0
        assert payload["result"]["actions_planned"] > 0
        assert list(fake_home.iterdir()) == [], "Dry-run must perform zero disk mutations."

        # Verify WSL2 hot-state vs cold-vault guard deterministically.
        wsl2_platform = PlatformInfo(
            os_name="wsl2",
            arch="x86_64",
            python_version=(3, 12, 0),
            has_git=True,
            has_cargo=False,
            kernel_mode="python-fallback",
            secrets_backend="env_file_0600",
            case_insensitive_fs=False,
            systemd_available=True,
            raw_system="Linux",
        )
        hot_violation_paths = default_paths_for_slug("atlas", home=fake_home)
        hot_violation_paths["state_dir"] = "/mnt/c/unsafe-state"
        hot_errors = preflight_check(wsl2_platform, hot_violation_paths, slug="atlas")
        assert any("WSL2 hot-state guard" in err for err in hot_errors)

        cold_vault_paths = default_paths_for_slug("atlas", home=fake_home)
        cold_vault_paths["vaults_dir"] = "/mnt/d/cold-archives"
        cold_errors = preflight_check(wsl2_platform, cold_vault_paths, slug="atlas")
        assert cold_errors == []

        print(
            f"[OK] Brand={brand.display_name} ({brand.slug}) | "
            f"protocols={list(brand.accepted_protocols)} | "
            f"planned_actions={payload['result']['actions_planned']} | "
            f"disk_writes=0 | wsl2_hot_blocks={len(hot_errors)} | wsl2_cold_vault=allowed"
        )


if __name__ == "__main__":
    main()
