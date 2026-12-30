# Server Mode: Specification and Plan

**Status:** proposed, not implemented. Revised 2026-12-22 for fully hosted operation.

## 1. Goal

Run `github-app` entirely on a server (Docker on a VPS). Coding agents that run in the cloud use GitHub through it and appear as a **bot** in commits, pull requests, issues, and comments. Nothing from `github-app` is installed where the agent runs.

The first target is Claude Code on the web. Other agents that can use Git over HTTPS or remote MCP should work without server changes.

## 2. Verdict

Feasible. An MCP server alone is not enough, because the agent's files live in its own sandbox. The service needs three parts:

| Part | Purpose | Identity on GitHub |
| :--- | :--- | :--- |
| **Git gateway** | Normal `git clone`, `fetch`, and `push` against the server, which relays to GitHub | Push: bot. Commit author: the sandbox's Git configuration |
| **Remote MCP** | Pull requests, issues, comments, commits through the API, bot registration | Bot |
| **Web interface** | Sign-in, bots, sharing, client tokens, audit log | — |

One assumption is unproven: that a Claude cloud session can push to a custom Git server. The documentation read allows custom domains but does not mention this case. Section 7 tests it before anything else is built.

### Alternatives rejected

| Alternative | Reason |
| :--- | :--- |
| Run the current MCP tools in the container | They act on container directories, not on the agent's files. |
| Server signs, local client uses the token | Requires an installation next to the agent and gives it a GitHub token. |
| API commits only | File contents pass through the model, which is costly for large changes, and file modes cannot be set. Kept as a complement and as the fallback. |
| Hosted workspaces | Duplicates the sandbox the agent already has. |

## 3. Architecture

```mermaid
flowchart LR
    person["Person's browser"]

    subgraph sandbox["Agent sandbox (cloud)"]
        git["git"]
        agent["Agent"]
    end

    subgraph vps["VPS (Docker)"]
        proxy["Proxy<br/>TLS"]
        app["App<br/>/git, /mcp, web"]
        runner["Runner<br/>gh only"]
        db[("SQLite volume")]
        key["Master key<br/>secret file"]
    end

    github["github.com"]

    git -->|"HTTPS"| proxy
    agent -->|"MCP over HTTPS"| proxy
    person -->|"HTTPS"| proxy
    proxy --> app
    app --> db
    app --> key
    app --> runner
    app -->|"HTTPS"| github
    runner -->|"HTTPS"| github
```

- **app**: Python ASGI service started by `github-app serve`. Single instance.
- **runner**: internal-only container that runs `gh`. It has no database, master key, or host mounts.
- **proxy**: terminates TLS. Request buffering is off and the body limit is raised for `/git`.
- **SQLite** on a volume is enough for one instance.

Private keys **and installation tokens** stay on the VPS. The sandbox holds only a client token for this service, which can be revoked and is useless at GitHub.

## 4. Git gateway

Remote URL: `https://bots.example.com/git/{bot}/{owner}/{repo}.git`

| Request | Handling |
| :--- | :--- |
| `GET .../info/refs?service=git-upload-pack` or `git-receive-pack` | Authorize, then relay |
| `POST .../git-upload-pack` | Authorize, then relay as a stream |
| `POST .../git-receive-pack` | Authorize, check ref updates, then relay as a stream |
| Anything else, including Git LFS | 404 |

**Authentication:** HTTP Basic with the client token as the password. Tokens in URLs are never used. The gateway replaces the header with an installation token limited to that one repository, with `contents` read for fetch or write for push.

**Push checks:** Git sends the list of ref updates before the packfile, so the gateway decides before any object reaches GitHub.

- Only `refs/heads/*` is accepted. Tags and other refs are denied in the first version.
- Updates to `protected_branches` are denied.
- Deletions (an all-zero new ID) follow `allow_delete_remote_branch`.
- If one ref is denied, the whole push is denied.
- Signed push certificates, malformed lists, and oversized lists are denied.
- A denial is returned as a Git status report naming the policy rule, so the agent sees why.

**What the gateway cannot see**

| Gap | Consequence | Mitigation |
| :--- | :--- | :--- |
| Force push | The ref list does not reveal ancestry | Block force pushes with a GitHub ruleset. After each push, compare old and new commits and flag rewrites in the audit log |
| Commit author | It is inside the packfile | Section 5. Enforcing it needs a server-side copy of the repository; deferred |
| Packfile content | Not inspected | GitHub push protection and review |

The gateway never follows redirects and only contacts `github.com`. Private repository content passes through the VPS in memory; it is not written to disk or logged.

## 5. Bot identity

| Action | Author shown | Verified badge |
| :--- | :--- | :--- |
| `git push` through the gateway | Whatever `user.name` and `user.email` say in the sandbox | No |
| `git_commit_files` (API) | The bot; no other author can be set | Yes, according to GitHub's documentation |
| Pull requests, issues, comments | The bot | — |

- `github_app_status` returns the exact name, noreply email, remote URL, and `git config` commands. The email uses the bot **user** ID, resolved from GitHub.
- An agent's platform may offer its own route to GitHub under the user's account. The service cannot block that route. The setup in section 8 sets the push URL to the gateway, and the skill tells agents to use only this service.
- If every commit must be Verified, use `git_commit_files` or require signed commits with a ruleset, which blocks unsigned gateway pushes.

## 6. Remote MCP (`/mcp`)

| Tool | Purpose |
| :--- | :--- |
| `github_app_profiles` | The caller's own bots and bots shared with them, with policy |
| `github_app_status` | Permissions, policy, Git identity, and remote setup for a bot and repository |
| `gh_run` | Allowlisted `gh` commands for pull requests, issues, comments, runs, and releases |
| `git_commit_files` | New: commit additions and deletions to a branch through GitHub's `createCommitOnBranch` |
| `github_app_registration_start` | New: returns a link where a person registers a bot |
| `github_app_registration_status` | New: `pending`, `awaiting_installation`, `ready`, or `expired` |

`git_clone`, `git_fetch`, `git_pull`, `git_push`, and `github_app_init` are not offered remotely. Plain `git` against the gateway replaces them. The local CLI and stdio server stay supported alongside the hosted service. Retiring them is undecided, and nothing in this plan depends on it.

### `gh_run`

- `profile` and `repository` are required; there is no `cwd`. The server sets the target repository and rejects `--repo`.
- Allowed: `pr`, `issue`, `run`, `release`, `repo view`, and `api` with a relative path inside the repository. Commands that need a checkout or local files are denied, and `pr create` requires `--head`.
- GraphQL is denied. The policy rules from [cfassoni/github-app#13](https://github.com/cfassoni/github-app/pull/13) apply on top.
- Each call uses a token limited to that repository, so a URL pointing elsewhere fails at GitHub too.
- The runner executes one job at a time with a fresh `HOME`, a clean environment, a timeout, and an output cap. Serial execution stops one user's job from reading another's process environment.

### `git_commit_files`

- Requires bot, repository, branch, expected head commit, message, and file changes. Protected branches are denied.
- Can create the branch from a named base commit first.
- Has a request size limit, set after measuring in section 7.

### Guidance for agents

Nothing is installed next to the agent, and a client may ignore server instructions or skills. Guidance is therefore layered, and the essentials reach the agent through tools:

| Layer | Content |
| :--- | :--- |
| Server `instructions` | Call `github_app_status` before using GitHub |
| `github_app_status` result | Identity, `git config` commands, push URL, and the essential rules: use no other GitHub route, and stop on a denial |
| Tool descriptions | Rules critical to that tool |
| Skill in the repository | Full procedure, for agents that read skills (section 8) |

These layers only guide. The server enforces the policy whether or not the agent reads them.

Serving the skill over MCP (SEP-2640, `skills/list` and `skills/get`) is deferred until a target client supports it. In [cfassoni/mcp-hub-platform#151](https://github.com/cfassoni/mcp-hub-platform/issues/151), Claude's connector did not appear to discover skills published this way. Once supported, the server can deliver the same `SKILL.md` without a copy in each repository. Listing skills in `resources/list` is not planned.

### Protocol and authentication

- One stateless POST endpoint supports the `2026-07-28` revision and the older `initialize`-based revisions. `GET` and `DELETE` return 405. An `Origin` that is present but not allowed returns 403.
- **First:** client tokens in the `Authorization` header. Claude Code supports static headers for remote servers in `.mcp.json`.
- **Then:** OAuth 2.1, needed to add the service as a claude.ai connector: RFC 9728 and RFC 8414 metadata, PKCE, audience-bound tokens, and Client ID Metadata Documents. Dynamic Client Registration is deprecated and is added only if a target client needs it.

## 7. Step 0: feasibility test

A throwaway relay on the VPS, with no database or web interface, using a test App and a test repository. It is deleted afterwards and its App key is revoked.

| Question | If the answer is no |
| :--- | :--- |
| Can a cloud session `git push` to the custom domain once it is allowed? | `git_commit_files` becomes the main path and the gateway is dropped or postponed |
| Can a network secret supply the Basic credential, so the token never enters the sandbox? | Use an environment variable with a revocable, repository-scoped token |
| Does a server in the repository's `.mcp.json` connect from a cloud session with a header? | OAuth moves ahead of the MCP tools |
| Do the commit, pull request, and comment show the bot? | Revisit section 5 |
| Do large pushes stream without buffering or timeouts? | Set and document a size limit |
| What size can `git_commit_files` handle in practice? | Set its limit |

The owner must supply a VPS with a domain and TLS, and must configure the Claude environment.

## 8. Agent setup

Configured once per cloud environment, with no `github-app` software:

1. Allow the service domain in the environment's network settings.
2. Provide the client token, as a network secret if step 0 confirms it, otherwise as an environment variable. Use a service-specific variable name: Claude Code reads some well-known credential names, such as `NPM_TOKEN`, as empty in `.mcp.json`.
3. Add the MCP server to the repository's `.mcp.json`.
4. Add the `github-app` skill and the project's `AGENTS.md` block described below.

Environment variables are readable by anyone who can use that environment. Issue one token per environment, limited to the repositories it needs.

### What the agent must know

The procedure and the values are kept apart, so the skill is the same in every project:

| Place | Content |
| :--- | :--- |
| Skill | How to get the values, check the checkout, handle denials, and avoid other GitHub routes |
| `AGENTS.md` in each repository | Service address and repository. No bot name and no secrets |
| `github_app_status` | Values for the caller's token: bot, commit name and email, push URL |

The "Connect an agent" page generates the `AGENTS.md` block, ready to copy. It names no bot because one repository can be used by several: all agents may share a bot, or each may have its own. A client token belongs to exactly one bot, so the token decides the identity. Issue one token per agent or environment in both cases.

The skill must cover both modes and tell the agent how to choose:

- **Hosted:** the `AGENTS.md` block names the service. Before the first commit, call `github_app_status` for the repository, compare the Git name, email, and push URL with its answer, and fix differences. If the call fails or the bot has no access, stop and ask.
- **Local:** there is no such block. Follow the current profile flow: `github_app_status`, then `github_app_init` if the repository is not bound.

Never mix the two modes in one checkout.

## 9. Users, storage, and bot registration

### Users and access

- GitHub sign-in through one operator-registered App, with `state` and PKCE `S256`. No passwords are stored. The GitHub user token is discarded after reading the user.
- Invite-only, because the server is reachable from the internet and stores private keys. The first administrator is set in the configuration.
- Inviting and sharing are separate actions:

| Action | Who can do it | Result |
| :--- | :--- | :--- |
| **Invite to the server** | Server admin | The person can sign in, then create and manage their own bots |
| **Share a bot** | The bot's owner or a manager | An existing or invited user can use that bot in the chosen repositories |

- An invitation names a GitHub account, resolved to its numeric ID when created. Only that account can accept it. It expires after 7 days and gives access to no bot by itself.

| Bot role | Rights |
| :--- | :--- |
| Owner | Registered the bot. Everything, including deleting it. Cannot be removed |
| Can manage | Change rules, repositories, and sharing; use the bot |
| Can use | Create client tokens for the bot, limited to the shared repositories |

- Users see only their own bots and those shared with them. Server admins manage users and read the audit log, but get no access to others' bots.
- Client tokens belong to a user and name one bot, its repositories, and an expiry of 7, 30, or 90 days. They never exceed the user's current access. Ending a share or disabling a user stops their tokens immediately.
- An inaccessible bot or repository returns 404.
- The VPS operator can technically reach every stored key, so the service suits people who trust that operator.

### Data

| Table | Content |
| :--- | :--- |
| `users`, `sessions` | GitHub ID, login, flags; hashed session IDs |
| `invitations` | GitHub ID, inviter, hashed link code, expiry |
| `bots` | Owner, App ID, slug, installation ID, Git identity, policy, encrypted private key, agreement (user, time, text version) |
| `shares` | User, bot, role (manage or use), repositories, agreement (time, text version) |
| `access_tokens` | Hash, user, label, scope, expiry, last use |
| `registrations` | Hashed `state`, user, manifest, expiry |
| `audit_log` | Time, user, token label, action, bot, repository, refs, outcome; never secrets |

### Credentials

- Private keys: AES-256-GCM with a random nonce and associated data binding table, row, and key version.
- The master key is a mounted secret file holding 32 random bytes in Base64. The server refuses to start without it, or with a key that does not match the database. `github-app serve rotate-key` re-encrypts all rows in one transaction.
- Private keys are never returned by any page, API, or tool. Unused GitHub secrets from registration are dropped.
- Client tokens have 256 random bits, are shown once, and are stored as SHA-256 hashes.
- Installation tokens are kept in memory only.

**Limit:** encryption protects a stolen database or backup, not a compromised app container. GitHub recommends a sign-only key vault for that, which can be added later. Back up the master key separately; without it, every bot needs a new private key.

### Registering a bot

1. A user starts on the web, or opens the link returned by `github_app_registration_start`.
2. They review name, owner, and permissions. The browser posts the manifest to GitHub with a random `state`.
3. They confirm on GitHub. This human step is part of GitHub's documented flow.
4. The server validates `state`, exchanges the one-time `code` within one hour, and stores the encrypted key.
5. They accept the agreement below.
6. They install the App. The server finds the installation with `GET /app/installations`; it never trusts an `installation_id` from a URL.

**Agreement:** the server is meant for one person or a team that trusts its operator. Others may use it, but must know its limits first. Two screens ask for acceptance with a checkbox that is never preselected; the action buttons stay disabled until it is selected, and the server checks the acceptance too:

| Who | When | What the text states |
| :--- | :--- | :--- |
| Bot owner | Before the bot is activated | Who runs the server; code passes through it and is not stored; the encrypted key is stored there and the operator could technically reach the key and code in transit; actions appear as the bot; uninstalling the App on GitHub cuts off access |
| Person a bot is shared with | Before creating a client token for it | Who runs the server; code passes through it and the operator could technically reach it; actions appear as the bot but are logged under the person's name; revoking their tokens stops their use |

- Both screens, and the invitation, link to [the repository](https://github.com/cfassoni/github-app) so anyone who does not agree can set up their own server.
- The operator's name comes from the server configuration. When the operator is the one accepting, the text says "You run this server" instead of asking for trust.
- The server stores who accepted, when, and which version of the text. The owner's acceptance does not cover other people.
- Until the owner accepts, the bot stays inactive and mints no tokens, even if the App was installed directly on GitHub.

New Apps are private, have webhooks disabled, and request `contents`, `pull_requests`, and `issues` write. More, such as `workflows`, is an explicit choice. Existing Apps can be imported by PEM upload on the web.

Agents can start a registration but cannot approve permissions, change policies, or share bots.

### Web interface

The project owner approved a [design for these screens](https://claude.ai/artifact/7evbTCsAFvJzxRYDcUsHrA). It is the reference for layout, wording, and visual style, and is private for now. Do not add its files or images to this repository.

**Before building a screen, ask the project owner for access to the design or an export of it.** Do not invent a layout. If the design and this document disagree, stop and ask.

| Screen | Must provide | PR |
| :--- | :--- | :--- |
| Sign in | GitHub sign-in only; says that new users need an invitation | 4 |
| Accept invitation | Invited account, who runs the server, bots already shared, link to set up one's own server | 4 |
| Users | Admin only: invite by GitHub username, copy the invitation link, see role, own bots, and status, disable a user | 4 |
| Bots | "Your bots" and "Shared with you" in separate lists, each with its status | 5 |
| New bot | Name, owner (personal or organization), and permissions, then continue to GitHub | 5 |
| Install bot | Key status, owner's agreement, then repository selection on GitHub and a check of the installation | 5 |
| Bot settings | Commit identity, repositories, protected branches, merge branches, branch deletion, delete bot | 5 |
| Share a bot | Person, role, and repositories; current access and "Stop sharing" | 6 |
| Accept a shared bot | Access granted, agreement, "Not now" | 6 |
| Connect an agent | Token creation, shown once, then the environment, tools, Git identity, and `AGENTS.md` steps | 6 |

Where the design has no screen or control, these apply (owner decisions, 2026-12-30):

- The Users table has an added "Actions" column with a "Disable" button.
- Refused, expired, and disabled messages reuse the sign-in layout.
- Pages use system fonts and make no third-party requests.

The Bots screen gains its "Shared with you" list in PR 6. The Git and MCP steps of "Connect an agent" work only after PRs 7 and 8.

### Configuration

`github-app serve` needs the `server` extra and reads these variables. Register the sign-in App with the callback URL `<URL>/auth/callback`.

| Variable (`GITHUB_APP_SERVER_` prefix) | Value |
| :--- | :--- |
| `URL` | Public origin, such as `https://bots.example.com` |
| `ADMIN` | GitHub username of the first administrator, read only while there is none |
| `OPERATOR` | GitHub username shown as running the server; defaults to `ADMIN` |
| `CLIENT_ID` | Client ID of the sign-in App |
| `CLIENT_SECRET_FILE` | File with its client secret |
| `MASTER_KEY_FILE` | File with the master key |
| `DATABASE` | SQLite database path |

Behind a proxy, set uvicorn's `FORWARDED_ALLOW_IPS` to its address so rate limits apply per client.

### Web security

- Server-rendered pages. The public landing page shows only the product name and sign-in.
- `__Host-` session cookie: `Secure`, `HttpOnly`, `SameSite=Lax`; rotated at sign-in.
- CSRF tokens, strict CSP whose `form-action` allows only the server and `https://github.com`, HSTS, no framing, and `no-store` on private pages.
- Rate limits on sign-in, failed tokens, registration, and Git and MCP calls. Logs omit query strings and authorization headers.

### Container

- Non-root, read-only root filesystem, dropped capabilities, `no-new-privileges`. Only the proxy publishes ports.
- `/healthz` shows liveness only.
- Server dependencies stay in an optional `server` extra.

## 10. Plan

One issue, branch, and PR per row, each with 100% statement coverage and clean `ruff check`.

### Branches

People install directly from `main`, so unfinished server work must not reach it:

- `feat/server-mode` is the integration branch. Rows 2 to 12 branch from it, and their PRs target it, never `main`.
- **`feat/server-mode` goes to `main` only once, in one final PR, after every test below passes and the project owner approves.**
- Merge `main` into `feat/server-mode` before starting each row. Do not rebase or force-push it.
- Fixes to the released version still go to `main` in their own PRs.
- The final PR only integrates reviewed work, so it is the one exception to the single-issue rule in `AGENTS.md`. Use a merge commit, so release-please sees each change.

Before the final PR, with `main` merged in:

- Every row is done, and the full test suite and `ruff check` pass on `feat/server-mode`.
- A clean VPS runs the service from the docs, including backup and restore.
- A real cloud agent clones, commits, pushes, opens a PR, and comments as the bot.
- A security review of the whole difference from `main` has no open findings.
- The local CLI, credential helper, and stdio MCP server still work after an upgrade from the released version.

### Rows

| # | PR | Depends on | Done when |
| :--- | :--- | :--- | :--- |
| 0 | Feasibility test (no PR) | — | Section 7 is answered and this document updated |
| 1 | [`fix: harden git arguments and gh policy`](https://github.com/cfassoni/github-app/pull/13) | — | Merged and released |
| 2 | `refactor: separate token provider from profile storage` | — | Local behavior is unchanged; tokens can be limited by repository and permission |
| 3 | `feat: add encrypted store and data model` | 2 | Tampered, swapped, and wrong-key ciphertexts fail; rotation works |
| 4 | `feat: add serve command with GitHub sign-in and invitations` | 3 | Uninvited users and other accounts are refused; CSRF, `state`, and cookie tests pass; its screens match the approved design (section 9) |
| 5 | `feat: register bots through the manifest flow` | 4 | A real test App is registered, installed, and mints a token; without the agreement it mints none; its screens match the approved design |
| 6 | `feat: add bot sharing and client tokens` | 5 | Cross-user and cross-repository access returns 404; ending a share stops its tokens immediately; no token is created before the person accepts the agreement; its screens match the approved design |
| 7 | `feat: add git gateway` | 0, 6 | Real `git` clones, fetches, and pushes; denied refs never reach GitHub |
| 8 | `feat: add remote MCP endpoint` | 0, 6 | Old and new protocol clients connect; status, commit, and registration tools work; the status result alone is enough to set up a checkout |
| 9 | `feat: add isolated gh runner` | 1, 8 | A bot opens a PR and comments; file-read and command-execution attacks fail |
| 10 | `feat: add Docker image and Compose example` | 7, 9 | A clean VPS reaches a working service from the docs, linked from the README; backup and restore are tested |
| 11 | `docs: add cloud agent setup and two-mode skill` | 10 | A new Claude cloud session, given only the skill and the `AGENTS.md` block, commits, pushes, opens a PR, and comments as the bot; two agents with different bots in one repository each keep their own identity; the local flow still works |
| 12 | `feat: add OAuth for MCP` | 8 | The service works as a claude.ai connector |

**First usable build:** rows 1–11, for testing from `feat/server-mode`. Row 12 is also required before the final PR. An external security review should precede use with important repositories.

**Out of scope:** hosted workspaces, webhooks, Git LFS, tag pushes, GitHub Enterprise Server, high availability, public sign-up, and SEP-2640 skills.

### Open checks

| Check | Resolve in |
| :--- | :--- |
| Whether a manifest may omit `hook_attributes`. Fallback: send it with `active: false` | PR 5 |
| Limit on Apps per account; not stated in the pages read | PR 5 |
| Whether the official MCP Python SDK covers both protocol eras better than extending `handle_message` | PR 8 |
| Where server `instructions` belong in the `2026-07-28` revision, which removes `initialize` | PR 8 |
| Codex cloud: its legacy documentation describes a mode that blocks `POST`, which `git push` needs | After PR 11 |

## 11. Main risks

| Risk | Mitigation |
| :--- | :--- |
| Agent platform blocks or changes access to custom Git servers | Step 0; API commits as fallback |
| The VPS becomes a single point of compromise for every bot | Private Apps, minimal permissions, runner isolation, separate key backup, later key vault |
| The VPS is unavailable | Agents cannot reach GitHub as the bot; documented restore procedure |
| Client token leaks from a sandbox | Per-environment tokens, repository scope, expiry, immediate revocation, audit log |
| Agent uses the platform's own GitHub access | Push URL, skill, and review of the author on the first PRs |

## 12. Sources

- [Claude Code on the web](https://code.claude.com/docs/en/claude-code-on-the-web), [cloud environments](https://code.claude.com/docs/en/cloud-environments), and [MCP](https://code.claude.com/docs/en/mcp)
- [Codex cloud internet access](https://learn.chatgpt.com/docs/cloud/internet-access)
- [Git HTTP protocol](https://git-scm.com/docs/gitprotocol-http) and [pack protocol](https://git-scm.com/docs/gitprotocol-pack)
- GitHub: [App manifests](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest), [Apps API](https://docs.github.com/en/rest/apps/apps), [setup URL](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-setup-url), [best practices](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app), [commit verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification), and [`createCommitOnBranch`](https://docs.github.com/en/graphql/reference/commits)
- MCP: [2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), and [transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
