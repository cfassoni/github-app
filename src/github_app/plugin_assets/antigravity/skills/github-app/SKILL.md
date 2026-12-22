---
name: github-app
description: "Operate authenticated remote Git and GitHub CLI workflows via the github-app MCP server, resolve repository profiles, pass multiline markdown safely, and handle policy guardrails."
---

# GitHub App MCP Guide

Use the `github-app` MCP server when working with GitHub repositories so authentication, token caching, and security guardrails run cleanly on the host outside the terminal sandbox.

## Tool Surface (8 Tools)

| Tool | Use For | Key Arguments |
| :--- | :--- | :--- |
| `github_app_profiles` | Discover available profile names, git identities, and effective policies. | None |
| `github_app_status` | Verify the active profile for `cwd`, token expiry, and GitHub App permissions. | `cwd` or `profile` |
| `github_app_init` | Bind an existing profile to a checkout (sets local identity and credential helper). | `cwd`, `profile`, optional `repository`, `create` |
| `git_clone` | Clone a repository and bind it to a profile. | `profile`, `repository`, optional `directory`, `cwd` |
| `git_fetch` | Fetch remote refs (`shell=False`). | `cwd`, optional `remote`, `refspec`, `prune`, `tags` |
| `git_pull` | Pull remote updates (`shell=False`). | `cwd`, optional `remote`, `branch`, `rebase`, `ff_only` |
| `git_push` | Push commits subject to profile policy guardrails. | `cwd`, optional `remote`, `refspecs`, `set_upstream`, `force`, `force_with_lease`, `delete` |
| `gh_run` | Run any permitted `gh` command via direct `argv`. | `cwd`, `args`, optional `body`, `body_flag`, `profile` |

## Routing & Credential Boundary

- Use these MCP tools instead of running `git clone`, `git fetch`, `git pull`, `git push`, or `gh` in the shell. Keep local-only Git commands (`git status`, `git add`, `git commit`, `git diff`, `git switch`, `git log`) in the shell.
- Never read or modify `~/.config/github-app/profiles.json`, `~/.cache/github-app/`, or `.pem` files.

## Operational Patterns

### 1. Check Profile Binding First
Call `github_app_status(cwd="<repo>")` when starting GitHub work in an unfamiliar repository. If no profile is configured, list profiles with `github_app_profiles()` and bind one with `github_app_init(cwd="<repo>", profile="<name>")`.

### 2. Multiline Markdown in `gh_run`
When creating or editing PRs, issues, or comments with multiline markdown, backticks, or Unicode, pass the markdown text in `body` instead of inline `--body` arguments:

```json
{
  "cwd": "/path/to/repo",
  "args": ["pr", "create", "--title", "feat: summary"],
  "body": "## Summary\n\n- Supports `gh_run` safely."
}
```

`gh_run` writes `body` to a temporary UTF-8 file, appends `["--body-file", "<temp-path>"]`, and removes the file after execution. Set `body_flag` when the command needs another flag:

| Command | `body_flag` |
| :--- | :--- |
| `gh pr`, `gh issue` | `--body-file` (default) |
| `gh release create`, `gh release edit` | `--notes-file` |
| `gh api` with a JSON request body, including GraphQL | `--input` |

Flags in `args` that read local files (`--body-file`, `--notes-file`, `--input`, `-F key=@file`) are denied. Read the file yourself and send its content in `body`.

### 3. Argument Rules
- Put the `gh` command and subcommand first, then flags: `["pr", "merge", "5", "--squash"]`. Only `--repo` may come earlier.
- Remotes, refspecs, branches, and repositories must not start with `-`. Use tool parameters such as `prune` or `set_upstream` instead of raw Git options.
- Push to explicit branches. Wildcard refspecs and `:` are denied.
- `gh api` calls to `contents`, `merges`, or `merge-upstream` must name a non-protected branch (`branch`, or `base` for `merges`). Prefer a local commit and `git_push`.

### 4. Policy Guardrails & Remediation
A denial names its rule. Correct the call and retry only for these rules:

| Rule | Correction |
| :--- | :--- |
| `ambiguous_gh_args` | Move flags after the command and subcommand. |
| `deny_gh_local_file` | Send the content in `body`. |
| `unresolved_push_target` | Name the destination feature branch. |
| `protected_branch`, `deny_gh_api_protected_ref` | Use a feature branch and open a PR. |

For every other rule, stop and report the rule to the user. Never look for another route to the same result, such as a different endpoint, GraphQL, or `github-app run gh` in the shell, which does not apply these policies.

Blocked by default:
- Direct pushes to `main` / `master`, `--force`, `--force-with-lease`, and remote branch deletions.
- `gh pr merge`, unless the live `baseRefName` is in `allow_merge_branches`.

Always blocked:
- `gh auth *`, `gh repo delete`, and `gh secret` / `gh variable` mutations.
- `gh alias`, `gh extension`, and `gh config` changes, and Git flags after `--` in `gh repo clone` or `gh repo fork`.
- `gh api` equivalents of blocked operations, and GraphQL mutations that merge, delete repositories, or write to existing branches. This includes `createCommitOnBranch` on feature branches; use `git_push`.

Policies are human-only and cannot be changed via MCP. A human can inspect or adjust overrides via:
```bash
github-app profile policy show --name <profile>
github-app profile policy set --name <profile> --allow-merge-branches preview
```
