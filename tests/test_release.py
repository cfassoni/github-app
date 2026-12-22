"""Tests that every released version field agrees with the package version."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from github_app import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_release_versions_are_in_sync() -> None:
    manifest = json.loads((REPO_ROOT / ".release-please-manifest.json").read_text(encoding="utf-8"))
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    (locked,) = [pkg for pkg in lock["package"] if pkg["name"] == "github-app"]

    assert manifest["."] == __version__
    assert pyproject["project"]["version"] == __version__
    assert locked["version"] == __version__


def test_release_please_updates_every_plugin_manifest() -> None:
    config = json.loads((REPO_ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    configured = {entry["path"] for entry in config["packages"]["."]["extra-files"]}
    manifests = {
        path.relative_to(REPO_ROOT).as_posix()
        for root in ("plugins", "src")
        for path in (REPO_ROOT / root).rglob("plugin.json")
    }
    assert configured == manifests | {"uv.lock"}
