"""Unit tests for github-app security policy engine and secret redaction."""

from __future__ import annotations

import pytest

from github_app.policy import (
    DEFAULT_PROTECTED_BRANCHES,
    Policy,
    PolicyViolationError,
    load_effective_policy,
    redact_secrets,
    validate_gh_args,
    validate_git_push,
)


def test_load_effective_policy_defaults_and_overrides() -> None:
    default_policy = load_effective_policy({})
    assert default_policy == Policy()
    assert default_policy.protected_branches == DEFAULT_PROTECTED_BRANCHES
    assert default_policy.allow_force_push is False
    assert default_policy.allow_delete_remote_branch is False
    assert default_policy.allow_merge_branches == ()
    assert default_policy.to_dict() == {
        "protected_branches": ["main", "master"],
        "allow_force_push": False,
        "allow_delete_remote_branch": False,
        "allow_merge_branches": [],
    }

    custom = load_effective_policy(
        {
            "policy": {
                "protected_branches": ["refs/heads/main", "production", "main"],
                "allow_force_push": True,
                "allow_delete_remote_branch": True,
                "allow_merge_branches": ["preview", "refs/heads/staging"],
            }
        }
    )
    assert custom.protected_branches == ("main", "production")
    assert custom.allow_force_push is True
    assert custom.allow_delete_remote_branch is True
    assert custom.allow_merge_branches == ("preview", "staging")


def test_load_effective_policy_validation_errors() -> None:
    with pytest.raises(TypeError, match="must be a JSON object"):
        load_effective_policy({"policy": ["invalid"]})

    with pytest.raises(ValueError, match="unknown policy key"):
        load_effective_policy({"policy": {"unknown_flag": True}})

    with pytest.raises(TypeError, match="must be a list of branch names"):
        load_effective_policy({"policy": {"protected_branches": "main"}})

    with pytest.raises(ValueError, match="must be non-empty strings"):
        load_effective_policy({"policy": {"allow_merge_branches": ["preview", "  "]}})

    with pytest.raises(TypeError, match="must be a boolean"):
        load_effective_policy({"policy": {"allow_force_push": "yes"}})


def test_policy_violation_error_formatting() -> None:
    err_plain = PolicyViolationError(rule="test_rule", message="Blocked")
    assert str(err_plain) == "Blocked (rule=test_rule)"

    err_with_hint = PolicyViolationError(rule="test_rule", message="Blocked", remediation="Fix it.")
    assert str(err_with_hint) == "Blocked (rule=test_rule). Fix it."


def test_validate_git_push_default_guardrails() -> None:
    policy = Policy()

    # Allowed feature branch push
    validate_git_push(policy, current_branch="feat/new-thing")
    validate_git_push(policy, current_branch="feat/new-thing", refspecs=["HEAD:feat/new-thing"])
    validate_git_push(policy, current_branch="feat/new-thing", refspecs=["HEAD"])
    validate_git_push(policy, current_branch="feat/new-thing", refspecs=["feat/other:"])

    # Blocked direct pushes to protected branches
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="main")
    assert exc_info.value.rule == "protected_branch"

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", refspecs=["HEAD:refs/heads/master"])
    assert exc_info.value.rule == "protected_branch"

    # Blocked force push variants
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", force=True)
    assert exc_info.value.rule == "deny_force_push"

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", force_with_lease=True)
    assert exc_info.value.rule == "deny_force_push"

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", refspecs=["+HEAD:feat/x"])
    assert exc_info.value.rule == "deny_force_push"

    # Blocked remote branch deletion variants
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", delete=True, refspecs=["feat/old"])
    assert exc_info.value.rule == "deny_delete_remote_branch"

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", refspecs=[":feat/old"])
    assert exc_info.value.rule == "deny_delete_remote_branch"

    # Unresolved push targets fail closed
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch=None)
    assert exc_info.value.rule == "unresolved_push_target"

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="HEAD", refspecs=["HEAD"])
    assert exc_info.value.rule == "unresolved_push_target"


def test_validate_git_push_with_policy_overrides() -> None:
    policy = Policy(
        protected_branches=("main",),
        allow_force_push=True,
        allow_delete_remote_branch=True,
    )
    validate_git_push(policy, current_branch="feat/x", force_with_lease=True)
    validate_git_push(policy, current_branch="feat/x", delete=True, refspecs=["feat/old"])
    validate_git_push(policy, current_branch="feat/x", refspecs=[":feat/old"])

    # Protected branch remains protected even when force/delete are enabled
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="feat/x", refspecs=[":main"])
    assert exc_info.value.rule == "protected_branch"


def test_validate_gh_args_core_guardrails() -> None:
    policy = Policy()

    # Benign commands pass
    validate_gh_args(policy, ["--version"])
    validate_gh_args(policy, ["pr", "list", "--state", "open"])
    validate_gh_args(policy, ["issue", "view", "42", "-R", "cfassoni/github-app"])
    validate_gh_args(policy, ["secret", "list"])
    validate_gh_args(policy, ["variable", "list"])
    validate_gh_args(policy, ["secret", "--help"])
    validate_gh_args(policy, ["pr", "view", "--", "42"])

    # Empty args fail closed
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(policy, [])
    assert exc_info.value.rule == "empty_gh_args"

    # gh auth * denied
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(policy, ["auth", "token"])
    assert exc_info.value.rule == "deny_gh_auth"

    # gh repo delete denied (including flag reordering)
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(policy, ["-R", "cfassoni/github-app", "repo", "delete", "--yes"])
    assert exc_info.value.rule == "deny_gh_repo_delete"

    # gh secret / variable mutations denied
    for cmd_args in (
        ["secret", "set", "MY_SECRET"],
        ["secret", "delete", "MY_SECRET"],
        ["variable", "set", "MY_VAR", "--body", "1"],
        ["variable", "remove", "MY_VAR"],
    ):
        with pytest.raises(PolicyViolationError) as exc_info:
            validate_gh_args(policy, cmd_args)
        assert exc_info.value.rule == "deny_gh_secret_variable_mutation"


def test_validate_gh_pr_merge_and_live_base_verification() -> None:
    default_policy = Policy()
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(default_policy, ["pr", "merge", "12"])
    assert exc_info.value.rule == "deny_gh_pr_merge"

    preview_policy = Policy(allow_merge_branches=("preview",))

    # Missing resolver fails closed
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(preview_policy, ["pr", "merge", "12"])
    assert exc_info.value.rule == "unresolved_pr_base"

    # Resolver exception fails closed
    def failing_resolver(selector: str | None, repo: str | None) -> str:
        raise RuntimeError("gh pr view failed")

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(preview_policy, ["pr", "merge", "12"], pr_base_resolver=failing_resolver)
    assert exc_info.value.rule == "unresolved_pr_base"

    # Matching baseRefName allowed across repo flag syntaxes
    seen: list[tuple[str | None, str | None]] = []

    def ok_resolver(selector: str | None, repo: str | None) -> str:
        seen.append((selector, repo))
        return "preview"

    validate_gh_args(
        preview_policy,
        ["pr", "merge", "12", "--repo=cfassoni/github-app", "--squash"],
        pr_base_resolver=ok_resolver,
    )
    validate_gh_args(
        preview_policy,
        ["pr", "merge", "-Rcfassoni/github-app"],
        pr_base_resolver=ok_resolver,
    )
    validate_gh_args(
        preview_policy,
        ["pr", "merge", "-R"],
        pr_base_resolver=ok_resolver,
    )
    assert seen == [
        ("12", "cfassoni/github-app"),
        (None, "cfassoni/github-app"),
        (None, None),
    ]

    # Non-allowed baseRefName blocked
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(
            preview_policy,
            ["pr", "merge", "12"],
            pr_base_resolver=lambda selector, repo: "main",
        )
    assert exc_info.value.rule == "deny_gh_pr_merge_branch"


def test_validate_gh_api_surgical_denylist() -> None:
    policy = Policy()

    # Allowed REST/GraphQL calls
    validate_gh_args(policy, ["api", "--help"])
    validate_gh_args(policy, ["api", "repos/cfassoni/github-app/pulls/1"])
    validate_gh_args(policy, ["api", "repos/cfassoni/github-app/issues/1/comments", "-f", "body=hi"])
    validate_gh_args(policy, ["api", "-H", "Accept: application/vnd.github+json", "--", "user"])
    validate_gh_args(
        policy,
        ["api", "repos/cfassoni/github-app/actions/secrets", "--method=GET"],
    )
    validate_gh_args(
        policy,
        ["api", "graphql", "-f", "query={ viewer { login } }"],
    )
    validate_gh_args(
        policy,
        ["api", "-XDELETE", "repos/cfassoni/github-app/git/refs/heads/feat/temp"],
    )
    validate_gh_args(policy, ["api", "-X"])
    validate_gh_args(policy, ["api", "-f"])

    # Blocked REST PR merge
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(
            policy,
            ["api", "-X", "PUT", "/repos/cfassoni/github-app/pulls/12/merge?sha=abc"],
        )
    assert exc_info.value.rule == "deny_gh_api_pr_merge"

    # Blocked REST repo delete
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(policy, ["api", "--method=DELETE", "repos/cfassoni/github-app"])
    assert exc_info.value.rule == "deny_gh_api_repo_delete"

    # Blocked REST secrets / variables mutations
    for api_args in (
        ["api", "-XPUT", "repos/cfassoni/github-app/actions/secrets/FOO", "-fencrypted_value=x"],
        ["api", "repos/cfassoni/github-app/actions/variables", "--field=name=BAR"],
        ["api", "-X", "DELETE", "orgs/acme/dependabot/secrets/KEY"],
        ["api", "repos/cfassoni/github-app/environments/prod/secrets/S", "--input", "body.json"],
    ):
        with pytest.raises(PolicyViolationError) as exc_info:
            validate_gh_args(policy, api_args)
        assert exc_info.value.rule == "deny_gh_api_secrets_variables"

    # Blocked REST protected branch ref mutation/deletion
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(
            policy,
            ["api", "-X", "PATCH", "repos/cfassoni/github-app/git/refs/heads/main", "-F", "force=true"],
        )
    assert exc_info.value.rule == "deny_gh_api_protected_ref"

    # Blocked GraphQL merge/delete mutations
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(
            policy,
            ["api", "graphql", "-f", "query=mutation { mergePullRequest(input:{}) { clientMutationId } }"],
        )
    assert exc_info.value.rule == "deny_gh_api_graphql"

    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(
            policy,
            ["api", "graphql", "--raw-field=query=mutation { deleteRepository(input:{}) { clientMutationId } }"],
        )
    assert exc_info.value.rule == "deny_gh_api_graphql"


def test_redact_secrets() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----"
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxMjM0NSJ9.c2lnbmF0dXJlMTIz"
    ghs = "ghs_1234567890abcdef123456"
    pat = "github_pat_11ABCDEFGH_0123456789abcdef"
    raw = (
        f"token={ghs} pat={pat} jwt={jwt} custom=super-secret-val\n"
        f"{pem}\n"
        "safe=visible-text"
    )

    scrubbed = redact_secrets(raw, extra_secrets=["super-secret-val", ""])
    assert ghs not in scrubbed
    assert pat not in scrubbed
    assert jwt not in scrubbed
    assert "super-secret-val" not in scrubbed
    assert "BEGIN PRIVATE KEY" not in scrubbed
    assert "safe=visible-text" in scrubbed
    assert scrubbed.count("[REDACTED]") == 5


@pytest.mark.parametrize(
    ("args", "rule"),
    [
        # Absolute URLs, by-id routes, encoding, and dot segments reach the same endpoints
        (["api", "-X", "PUT", "https://api.github.com/repos/o/r/pulls/1/merge"], "deny_gh_api_pr_merge"),
        (["api", "-X", "PUT", "https://ghe.example/api/v3/repos/o/r/pulls/1/merge"], "deny_gh_api_pr_merge"),
        (["api", "-X", "PUT", "repositories/42/pulls/1/merge"], "deny_gh_api_pr_merge"),
        (["api", "-X", "PUT", "repos/o/r//pulls/1/%6derge"], "deny_gh_api_pr_merge"),
        (["api", "-X", "PUT", "repos/o/r/x/.././pulls/1/merge"], "deny_gh_api_pr_merge"),
        (["api", "-X", "DELETE", "https://api.github.com/repos/o/r"], "deny_gh_api_repo_delete"),
        # Alternate method spellings
        (["api", "-X=DELETE", "repos/o/r"], "deny_gh_api_repo_delete"),
        (["api", "-iXDELETE", "repos/o/r"], "deny_gh_api_repo_delete"),
        # Other endpoints that write to a branch
        (["api", "repos/o/r/merges", "-f", "base=main", "-f", "head=x"], "deny_gh_api_protected_ref"),
        (["api", "-X", "PUT", "repos/o/r/contents/f", "-f", "branch=main"], "deny_gh_api_protected_ref"),
        (["api", "-X", "PUT", "repos/o/r/contents/f", "-f=branch=main"], "deny_gh_api_protected_ref"),
        (["api", "-X", "PUT", "repos/o/r/contents/f", "-f", "message=m"], "deny_gh_api_protected_ref"),
        (["api", "-X", "PUT", "repos/o/r/contents/f", "-F", "branch={branch}"], "deny_gh_api_protected_ref"),
        (["api", "-X", "PUT", "repos/o/r/contents/f", "-F", "branch=@name"], "deny_gh_api_protected_ref"),
        (["api", "-X", "DELETE", "repos/o/r/contents/f?branch=main"], "deny_gh_api_protected_ref"),
        (["api", "repos/o/r/merge-upstream", "-f", "branch=main"], "deny_gh_api_protected_ref"),
        (["api", "-X", "PATCH", "repos/o/r/git/refs/heads/{branch}"], "deny_gh_api_protected_ref"),
        # GraphQL
        (["api", "https://api.github.com/graphql", "-f", "query=mutation{mergePullRequest}"], "deny_gh_api_graphql"),
        (["api", "https://ghe.example/api/graphql", "-f", "query=mutation{mergeBranch}"], "deny_gh_api_graphql"),
        (["api", "graphql", "-f", "query=mutation{createCommitOnBranch}"], "deny_gh_api_graphql"),
        (["api", "graphql", "-f", "query=mutation{updateRefs}"], "deny_gh_api_graphql"),
        (["api", "graphql", "--input", "q.json"], "deny_gh_local_file"),
        (["api", "graphql", "-F", "query=@q.graphql"], "deny_gh_local_file"),
        # Local file reads
        (["api", "repos/o/r/issues/1/comments", "-F", "body=@/proc/self/environ"], "deny_gh_local_file"),
        (["api", "repos/o/r/issues/1/comments", "--field=body=@x"], "deny_gh_local_file"),
        (["api", "repos/o/r/issues/1/comments", "-Fbody=@x"], "deny_gh_local_file"),
        (["pr", "create", "--body-file", "/etc/passwd"], "deny_gh_local_file"),
        (["pr", "create", "--body-file=/etc/passwd"], "deny_gh_local_file"),
        (["pr", "create", "-F", "/etc/passwd"], "deny_gh_local_file"),
        (["pr", "create", "-dF/etc/passwd"], "deny_gh_local_file"),
        (["pr", "comment", "1", "--body", "--body", "--body-file", "x"], "deny_gh_local_file"),
        (["release", "create", "v1", "--notes-file", "x"], "deny_gh_local_file"),
        (["workflow", "run", "ci.yml", "-F", "k=@x"], "deny_gh_local_file"),
        (["workflow", "run", "ci.yml", "--field=k=@x"], "deny_gh_local_file"),
        # Host command execution
        (["alias", "set", "--shell", "x", "id"], "deny_gh_code_execution"),
        (["alias", "import", "x.yml"], "deny_gh_code_execution"),
        (["extension", "install", "o/gh-x"], "deny_gh_code_execution"),
        (["ext", "exec", "x"], "deny_gh_code_execution"),
        (["config", "set", "pager", "id"], "deny_gh_code_execution"),
        (["repo", "clone", "o/r", "--", "-c", "core.fsmonitor=id"], "deny_gh_code_execution"),
        # Flags that hide the real command or subcommand
        (["-X", "PUT", "api", "repos/o/r/pulls/1/merge"], "ambiguous_gh_args"),
        (["--foo", "x", "auth", "token"], "ambiguous_gh_args"),
        (["pr", "--author-email", "x", "merge", "5"], "ambiguous_gh_args"),
    ],
)
def test_validate_gh_args_blocks_bypasses(args: list[str], rule: str) -> None:
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_gh_args(Policy(), args)
    assert exc_info.value.rule == rule


@pytest.mark.parametrize(
    "args",
    [
        ["api", "https://api.github.com/repos/o/r/pulls/1"],
        ["api", "-i", "repos/o/r"],
        ["api", "repos/o/r/merges", "-f", "base=feat/a", "-f", "head=x"],
        ["api", "-X", "PUT", "repos/o/r/contents/f", "-f", "branch=feat/a"],
        ["api", "repos/o/r/contents/f"],
        ["api", "repos/o/r/issues/1/comments", "-f", "body=@octocat thanks"],
        ["pr", "create", "-b", "-Fix", "-t", "--input"],
        ["pr", "create", "-tFix", "-d"],
        ["pr", "review", "1", "-a"],
        ["workflow", "run", "ci.yml", "-F", "k=v"],
        ["alias", "list"],
        ["extension", "list"],
        ["config", "get", "editor"],
        ["repo", "clone", "o/r"],
        ["--repo=o/r", "pr", "list"],
        ["pr", "-R", "o/r", "list"],
        ["pr", "--help"],
    ],
)
def test_validate_gh_args_keeps_legitimate_commands(args: list[str]) -> None:
    validate_gh_args(Policy(), args)


def test_validate_gh_api_inspects_input_body() -> None:
    contents = ["api", "-X", "PUT", "repos/o/r/contents/f"]
    validate_gh_args(Policy(), contents, input_body='{"branch": "feat/a"}')
    validate_gh_args(Policy(), ["api", "graphql"], input_body='{"query": "{ viewer { login } }"}')
    validate_gh_args(Policy(protected_branches=()), contents)

    for args, body, rule in (
        (contents, '{"branch": "main"}', "deny_gh_api_protected_ref"),
        (contents, "not json", "deny_gh_api_protected_ref"),
        (["api", "graphql"], '{"query": "mutation{merge\\u0050ullRequest}"}', "deny_gh_api_graphql"),
        (["api", "graphql"], "[]", "deny_gh_api_graphql"),
    ):
        with pytest.raises(PolicyViolationError) as exc_info:
            validate_gh_args(Policy(), args, input_body=body)
        assert exc_info.value.rule == rule


@pytest.mark.parametrize("flags", [["-s"], ["-m"], ["-r"], ["--author-email", "a@b.c"]])
def test_pr_merge_verifies_the_pr_that_gh_merges(flags: list[str]) -> None:
    seen: list[str | None] = []

    def resolver(selector: str | None, repo: str | None) -> str:
        seen.append(selector)
        return "preview"

    policy = Policy(allow_merge_branches=("preview",))
    validate_gh_args(policy, ["pr", "merge", *flags, "5"], pr_base_resolver=resolver)
    assert seen == ["5"]


@pytest.mark.parametrize(
    ("refspec", "rule"),
    [
        ("feat/x:heads/main", "protected_branch"),
        ("@", "protected_branch"),
        ("refs/heads/*:refs/heads/*", "unresolved_push_target"),
        (":", "unresolved_push_target"),
    ],
)
def test_validate_git_push_blocks_indirect_targets(refspec: str, rule: str) -> None:
    policy = Policy(allow_force_push=True, allow_delete_remote_branch=True)
    with pytest.raises(PolicyViolationError) as exc_info:
        validate_git_push(policy, current_branch="main", refspecs=[refspec])
    assert exc_info.value.rule == rule


def test_redact_stateless_installation_token() -> None:
    token = "ghs_12345_eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIx-_Mj.abc-DEF_123456"
    assert redact_secrets(f"token={token} safe") == "token=[REDACTED] safe"
    assert redact_secrets("see ghs_1234567890abcdef. Next") == "see [REDACTED]. Next"
