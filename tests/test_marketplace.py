"""Tests for the Claude Code and Codex marketplace plugin manifests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from github_app import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_ROOT = REPO_ROOT / "plugins" / "github-app"
ANTIGRAVITY_ROOT = REPO_ROOT / "src" / "github_app" / "plugin_assets" / "antigravity"


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_marketplaces_point_to_shared_plugin() -> None:
    claude = _load(REPO_ROOT / ".claude-plugin" / "marketplace.json")
    codex = _load(REPO_ROOT / ".agents" / "plugins" / "marketplace.json")
    assert claude["name"] == codex["name"] == "github-app"

    (claude_entry,) = claude["plugins"]
    (codex_entry,) = codex["plugins"]
    assert claude_entry["name"] == codex_entry["name"] == "github-app"
    assert (REPO_ROOT / claude_entry["source"]).resolve() == PLUGIN_ROOT
    assert (REPO_ROOT / codex_entry["source"]["path"]).resolve() == PLUGIN_ROOT


@pytest.mark.parametrize("manifest_dir", [".claude-plugin", ".codex-plugin"])
def test_plugin_manifest_matches_package_version(manifest_dir: str) -> None:
    manifest = _load(PLUGIN_ROOT / manifest_dir / "plugin.json")
    assert manifest["name"] == "github-app"
    assert manifest["version"] == __version__


def test_codex_manifest_paths_exist() -> None:
    manifest = _load(PLUGIN_ROOT / ".codex-plugin" / "plugin.json")
    interface = manifest["interface"]
    for rel_path in (
        manifest["skills"],
        manifest["mcpServers"],
        interface["composerIcon"],
        interface["logo"],
    ):
        assert rel_path.startswith("./")
        assert (PLUGIN_ROOT / rel_path).exists()


@pytest.mark.parametrize(
    ("plugin_file", "antigravity_file"),
    [
        (".mcp.json", "mcp_config.json"),
        ("skills/github-app/SKILL.md", "skills/github-app/SKILL.md"),
        ("assets/logo.svg", "assets/logo.svg"),
    ],
)
def test_shared_files_match_antigravity_bundle(plugin_file: str, antigravity_file: str) -> None:
    assert (PLUGIN_ROOT / plugin_file).read_bytes() == (
        ANTIGRAVITY_ROOT / antigravity_file
    ).read_bytes()
