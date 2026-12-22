# Releasing

Releases are automated by [release-please](https://github.com/googleapis/release-please) in `.github/workflows/release-please.yml`.

1. Merge Conventional Commits into `main`.
2. release-please opens or updates a release PR with the version bump and `CHANGELOG.md`.
3. Merge the release PR to create the `vX.Y.Z` tag and GitHub release.

| Commit | Bump while `0.x` | Bump from `1.0.0` |
| :--- | :--- | :--- |
| `fix:`, `perf:`, `deps:`, `revert:` | patch | patch |
| `feat:` | minor | minor |
| `feat!:` or `BREAKING CHANGE:` | minor | major |

Other types, including `docs:` and `chore:`, do not open a release PR and are left out of `CHANGELOG.md`. The visible types are set in `changelog-sections` in `release-please-config.json`, because the default for Python projects also releases `docs:`.

The release PR updates `pyproject.toml`, `src/github_app/__init__.py`, `uv.lock`, and every `plugin.json`. Add new versioned files to `extra-files` in `release-please-config.json`.

## Repository Setup

Enable **Settings > Actions > General > Workflow permissions > Allow GitHub Actions to create and approve pull requests**. Without it, the workflow cannot open the release PR.

PRs opened with the default `GITHUB_TOKEN` do not automatically trigger other workflows.
