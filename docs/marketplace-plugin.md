# Claude Code and Codex Marketplace Plugin

This repository is a plugin marketplace for both Claude Code and Codex. Both install the same plugin directory, which provides the `github-app` MCP server configuration and skill.

## Prerequisites

The plugin runs the `github-app` executable from `PATH`; it does not install it. Install the CLI and import a profile first (see the [README](../README.md)):

```bash
uv tool install git+https://github.com/cfassoni/github-app.git
```

The MCP server must run on the machine that holds the profile and private key.

## Claude Code

```bash
claude plugin marketplace add cfassoni/github-app
claude plugin install github-app@github-app
```

## Codex

```bash
codex plugin marketplace add cfassoni/github-app
codex plugin add github-app@github-app
```

Start a new session after installing.

## Layout

```text
.claude-plugin/marketplace.json     # Claude Code marketplace
.agents/plugins/marketplace.json    # Codex marketplace
plugins/github-app/
├── .claude-plugin/plugin.json      # Claude Code manifest
├── .codex-plugin/plugin.json       # Codex manifest
├── .mcp.json
├── assets/logo.svg
└── skills/github-app/SKILL.md
```

## Maintenance

- Never bump `version` by hand; [release-please](releasing.md) updates both `plugin.json` files. Claude Code keeps installed copies pinned until it changes.
- `.mcp.json`, `SKILL.md`, and `logo.svg` must stay identical to the Antigravity bundle in `src/github_app/plugin_assets/antigravity/`. `tests/test_marketplace.py` enforces both the version match and the identical copies.
- Validate the Claude Code manifests with `claude plugin validate --strict .` and `claude plugin validate --strict plugins/github-app`.
