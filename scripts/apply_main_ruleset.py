#!/usr/bin/env python3
"""Owner-only activation of OLA's protected-main policy.

Default is read-only. Apply only after the open candidate stack is integrated,
the independent write-level CODEOWNER is present on main, and the exact-main
release-attestation check has passed. Current unsigned candidate branches must
not be merged after signed-commit enforcement is activated.

Requires gh CLI logged in as repository administrator. Never handles a private
signing key, signs a commit, or approves a PR.
"""
import argparse
import base64
import json
import subprocess
import sys
from datetime import datetime

REPO = "krzysztofcieciwa07-ship-it/OLA"
NAME = "ola-production-main-guard-v1"
GITHUB_ACTIONS_INTEGRATION_ID = 15368
INDEPENDENT_CODEOWNER = "krzys167-crypto"
REQUIRED_CODEOWNERS_PATTERNS = ("*", "/.github/", "/scripts/", "/app/")
# The integrated Human Gate, AFE, report, worker/SPDX and ruleset PRs must be on main
# before the signed-commit ruleset is activated. PR merge status alone is
# insufficient: each merge commit is checked as an ancestor of the exact main SHA.
# PR #400 is the complete combined candidate and supersedes the separate #390 worker,
# #391 SPDX and intermediate #399 integration candidates.
REQUIRED_MERGED_PULL_REQUESTS = (368, 369, 373, 374, 400)
EXISTING_BASELINE_RULESET_ID = 25853037
EXISTING_BASELINE_RULESET_NAME = "SECURITY.md"
EXISTING_BASELINE_RULE_TYPES = {"deletion", "non_fast_forward"}
# These three rules are added by the new candidate; deletion and force-push
# remain solely in the existing SECURITY.md ruleset to avoid duplicate rules.
CANDIDATE_RULE_TYPES = {
    "required_signatures",
    "pull_request",
    "required_status_checks",
}
REQUIRED_EFFECTIVE_RULE_TYPES = EXISTING_BASELINE_RULE_TYPES | CANDIDATE_RULE_TYPES

# Main protection requires both independent release evidence and the isolated
# NINA worker contract. The first is the aggregate source/image/SPDX release
# gate; the second runs on pull_request and, after PR #400 is merged, on every
# push to main. Both contexts must be successful on the exact protected SHA.
CHECKS = (
    "finalize-production-evidence",
    "worker-contract-and-container-staging",
    "human-gate-approval",
)
# These workflows must be enabled in GitHub Actions for the main-guard
# preflight to be meaningful. A source file that is manually disabled does
# not enforce approvals or produce the required release evidence.
REQUIRED_ACTIVE_WORKFLOWS = (
    "human-gate-approval.yml",
    "human-gate-policy-unit.yml",
    "final-production-gate.yml",
    "agent-worker-isolation.yml",
    "paid-order-postgres.yml",
    "state-continuity.yml",
    "staging-rehearsal.yml",
    "codeql.yml",
    "supply-chain-evidence.yml",
)


def required_check_entries():
    return [
        {"context": name, "integration_id": GITHUB_ACTIONS_INTEGRATION_ID}
        for name in CHECKS
    ]


def policy(enforcement="active"):
    if enforcement not in {"active", "disabled"}:
        raise ValueError("ruleset enforcement must be active or disabled")
    return {
        "name": NAME,
        "target": "branch",
        "enforcement": enforcement,
        "bypass_actors": [],
        "conditions": {
            "ref_name": {
                "include": ["refs/heads/main"],
                "exclude": [],
            }
        },
        "rules": [
            {"type": "required_signatures"},
            {
                "type": "pull_request",
                "parameters": {
                    "allowed_merge_methods": ["merge"],
                    "dismiss_stale_reviews_on_push": True,
                    "require_code_owner_review": True,
                    "require_last_push_approval": True,
                    "required_approving_review_count": 1,
                    "required_review_thread_resolution": True,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "do_not_enforce_on_create": False,
                    "required_status_checks": required_check_entries(),
                },
            },
        ],
    }


def validate_required_workflows(workflows):
    """Require every release/governance workflow to be enabled in GitHub Actions."""
    if not isinstance(workflows, dict):
        raise RuntimeError("required workflow inventory is malformed")
    blocked = []
    for filename in REQUIRED_ACTIVE_WORKFLOWS:
        workflow = workflows.get(filename)
        if not isinstance(workflow, dict):
            blocked.append({"workflow": filename, "reason": "metadata_missing"})
            continue
        expected_path = ".github/workflows/" + filename
        workflow_id = workflow.get("id")
        if (
            workflow.get("path") != expected_path
            or isinstance(workflow_id, bool)
            or not isinstance(workflow_id, int)
            or workflow_id <= 0
            or workflow.get("state") != "active"
        ):
            blocked.append({
                "workflow": filename,
                "path": workflow.get("path"),
                "state": workflow.get("state"),
                "reason": "workflow_not_active_or_identity_mismatch",
            })
    if blocked:
        raise RuntimeError(
            "required GitHub Actions workflows are disabled or unverifiable: "
            + json.dumps(blocked, sort_keys=True)
        )
    return {
        "status": "VERIFIED",
        "active_workflows": list(REQUIRED_ACTIVE_WORKFLOWS),
    }


def fetch_and_validate_required_workflows():
    """Read back every mandatory workflow from GitHub; API errors fail closed."""
    observed = {}
    for filename in REQUIRED_ACTIVE_WORKFLOWS:
        observed[filename] = gh(
            "GET", f"repos/{REPO}/actions/workflows/{filename}",
        )
    return validate_required_workflows(observed)


def verify_exact_main_ref(expected_sha):
    """Fail closed if main moves while the governance preflight is running."""
    if not isinstance(expected_sha, str) or len(expected_sha) != 40:
        raise RuntimeError("main must resolve to a full 40-character commit SHA")
    branch = gh("GET", f"repos/{REPO}/branches/main")
    actual_sha = (branch.get("commit") or {}).get("sha") if isinstance(branch, dict) else None
    if not isinstance(branch, dict) or branch.get("name") != "main" or actual_sha != expected_sha:
        raise RuntimeError(
            "main HEAD changed during governance preflight; restart against the new exact SHA"
        )
    return {"status": "VERIFIED_STABLE", "sha": expected_sha}


def validate_main_commit_signature(payload, expected_sha):
    """Require GitHub to verify the exact main HEAD signature before policy activation."""
    if not isinstance(payload, dict) or payload.get("sha") != expected_sha:
        raise RuntimeError("main commit response does not match the exact target SHA")
    if not isinstance(expected_sha, str) or len(expected_sha) != 40:
        raise RuntimeError("main must resolve to a full 40-character commit SHA")
    verification = (payload.get("commit") or {}).get("verification") or {}
    if verification.get("verified") is not True or verification.get("reason") != "valid":
        raise RuntimeError("main HEAD commit does not have a GitHub-verified valid signature")
    return {"sha": expected_sha, "signature": "GITHUB_VERIFIED"}



def validate_independent_codeowner(content, permission):
    """Require a distinct write-level CODEOWNER for all governed source paths."""
    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("main CODEOWNERS content is missing or malformed")

    assignments = {}
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) < 2:
            continue
        pattern = fields[0]
        # Retain every active pattern, not only the four required anchors:
        # CODEOWNERS uses more-specific later rules to override broader owners.
        assignments[pattern] = set(fields[1:])

    expected_owner = "@" + INDEPENDENT_CODEOWNER
    missing = [
        pattern for pattern in REQUIRED_CODEOWNERS_PATTERNS
        if expected_owner not in assignments.get(pattern, set())
    ]
    overriding = [
        pattern for pattern, owners in assignments.items()
        if expected_owner not in owners
    ]
    if missing or overriding:
        details = []
        if missing:
            details.append("required patterns missing reviewer: " + ", ".join(missing))
        if overriding:
            details.append("overriding patterns missing reviewer: " + ", ".join(overriding))
        raise RuntimeError(
            "main CODEOWNERS does not assign the independent reviewer to all governed paths: "
            + "; ".join(details)
        )
    if permission not in {"write", "maintain", "admin"}:
        raise RuntimeError(
            "independent CODEOWNER must retain write-level repository permission"
        )
    return {
        "status": "VERIFIED",
        "independent_codeowner": INDEPENDENT_CODEOWNER,
        "permission": permission,
        "patterns": list(REQUIRED_CODEOWNERS_PATTERNS),
    }


def validate_check_runs(payload, expected_sha):
    """Fail closed unless every required context passed on the exact main SHA
    and originated from the GitHub Actions integration.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("check_runs"), list):
        raise RuntimeError("GitHub check-runs response is malformed")
    if not isinstance(expected_sha, str) or len(expected_sha) != 40:
        raise RuntimeError("main must resolve to a full 40-character commit SHA")

    observed = payload["check_runs"]
    missing = []
    blocked = []
    for context in CHECKS:
        matching = [
            item for item in observed
            if item.get("name") == context
            and (item.get("head_sha") == expected_sha)
            and (item.get("app") or {}).get("id") == GITHUB_ACTIONS_INTEGRATION_ID
        ]
        if not matching:
            missing.append(context)
            continue

        # GitHub can return more than one run with the same context.
        # Check-run IDs are assigned on creation; ordering by completed_at
        # is unsafe because a newer queued/in-progress run has no completion
        # timestamp and could be hidden by an older successful run.
        def creation_order(item):
            run_id = item.get("id")
            if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
                raise RuntimeError("GitHub check-runs response includes an invalid numeric run id")
            return run_id

        newest = max(matching, key=creation_order)
        if newest.get("status") != "completed" or newest.get("conclusion") != "success":
            blocked.append({
                "context": context,
                "status": newest.get("status"),
                "conclusion": newest.get("conclusion"),
                "run_id": newest.get("id"),
            })

    if missing or blocked:
        raise RuntimeError(
            "main exact-SHA checks are not ready: "
            + json.dumps({"missing": missing, "blocked": blocked}, sort_keys=True)
        )
    return {"sha": expected_sha, "passed_contexts": len(CHECKS)}


def validate_candidate_stack(pull_requests, comparisons, expected_main_sha):
    """Require each reviewed candidate PR to be merged into this exact main history."""
    if not isinstance(expected_main_sha, str) or len(expected_main_sha) != 40:
        raise RuntimeError("main must resolve to a full 40-character commit SHA")

    blocked = []
    for number in REQUIRED_MERGED_PULL_REQUESTS:
        key = str(number)
        pull_request = pull_requests.get(key) if isinstance(pull_requests, dict) else None
        comparison = comparisons.get(key) if isinstance(comparisons, dict) else None
        if not isinstance(pull_request, dict):
            blocked.append({"pr": number, "reason": "pull request metadata missing"})
            continue
        if (
            pull_request.get("state") != "closed"
            or pull_request.get("merged") is not True
            or not pull_request.get("merged_at")
        ):
            blocked.append({"pr": number, "reason": "not merged"})
            continue

        merge_sha = pull_request.get("merge_commit_sha")
        if not isinstance(merge_sha, str) or len(merge_sha) != 40:
            blocked.append({"pr": number, "reason": "merge commit SHA missing"})
            continue
        if not isinstance(comparison, dict) or comparison.get("status") not in {"ahead", "identical"}:
            blocked.append({
                "pr": number,
                "reason": "merge commit is not an ancestor of exact main",
                "comparison_status": (comparison or {}).get("status") if isinstance(comparison, dict) else None,
            })

    if blocked:
        raise RuntimeError(
            "candidate stack is not fully integrated into exact main: "
            + json.dumps(blocked, sort_keys=True)
        )
    return {
        "status": "VERIFIED",
        "main_sha": expected_main_sha,
        "merged_pull_requests": list(REQUIRED_MERGED_PULL_REQUESTS),
    }


def fetch_all_pull_request_reviews(pull_request_number):
    """Retrieve the complete review history; never validate an unverified partial page."""
    if isinstance(pull_request_number, bool) or not isinstance(pull_request_number, int) or pull_request_number <= 0:
        raise ValueError("pull request number must be a positive integer")
    result = []
    # Ten data pages cover the 1000-entry bound. An eleventh empty page is
    # required to prove that exactly 1000 is complete rather than truncated.
    for page in range(1, 12):
        batch = gh(
            "GET",
            f"repos/{REPO}/pulls/{pull_request_number}/reviews?per_page=100&page={page}",
        )
        if not isinstance(batch, list):
            raise RuntimeError(f"review history for PR #{pull_request_number} is malformed")
        if page == 11:
            if batch:
                raise RuntimeError(
                    f"review history for PR #{pull_request_number} exceeds the bounded 1000-entry preflight"
                )
            return result
        result.extend(batch)
        if len(batch) < 100:
            return result
    raise RuntimeError(f"review history for PR #{pull_request_number} could not be proven complete")


def validate_candidate_reviews(pull_requests, reviews_by_pr, codeowners_content):
    """Require a current-head approval by a CODEOWNER other than the PR author."""
    if not isinstance(codeowners_content, str) or not codeowners_content.strip():
        raise RuntimeError("main CODEOWNERS content is missing or malformed")

    codeowners = set()
    for raw_line in codeowners_content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        for owner in fields[1:]:
            if owner.startswith("@"):
                codeowners.add(owner[1:])

    blocked = []
    for number in REQUIRED_MERGED_PULL_REQUESTS:
        key = str(number)
        pull_request = pull_requests.get(key) if isinstance(pull_requests, dict) else None
        reviews = reviews_by_pr.get(key) if isinstance(reviews_by_pr, dict) else None
        if not isinstance(pull_request, dict):
            blocked.append({"pr": number, "reason": "pull request metadata missing"})
            continue
        if not isinstance(reviews, list):
            blocked.append({"pr": number, "reason": "review history missing"})
            continue

        head_sha = (pull_request.get("head") or {}).get("sha")
        author = (pull_request.get("user") or {}).get("login")
        if not isinstance(head_sha, str) or len(head_sha) != 40 or not author:
            blocked.append({"pr": number, "reason": "pull request head or author is missing"})
            continue

        latest_by_reviewer = {}
        for review in reviews:
            if not isinstance(review, dict):
                continue
            reviewer = (review.get("user") or {}).get("login")
            submitted_at = review.get("submitted_at")
            review_id = review.get("id")
            if (
                not reviewer
                or not isinstance(submitted_at, str)
                or not submitted_at
                or isinstance(review_id, bool)
                or not isinstance(review_id, int)
                or review_id <= 0
            ):
                continue
            sort_key = (submitted_at, review_id)
            prior = latest_by_reviewer.get(reviewer)
            if prior is None or sort_key > prior[0]:
                latest_by_reviewer[reviewer] = (sort_key, review)

        current_approvals = [
            reviewer
            for reviewer, (_sort_key, review) in latest_by_reviewer.items()
            if (
                review.get("state") == "APPROVED"
                and reviewer != author
                and reviewer in codeowners
                and review.get("commit_id") == head_sha
            )
        ]
        if not current_approvals:
            blocked.append({
                "pr": number,
                "reason": "no current-head approval from an independent CODEOWNER",
                "head_sha": head_sha,
                "author": author,
            })

    if blocked:
        raise RuntimeError(
            "candidate stack lacks independent current-head CODEOWNER approvals: "
            + json.dumps(blocked, sort_keys=True)
        )
    return {
        "status": "VERIFIED",
        "approved_pull_requests": list(REQUIRED_MERGED_PULL_REQUESTS),
        "codeowners": sorted(codeowners),
    }


def gh(method, path, data=None):
    command = ["gh", "api", "--method", method, path]
    if data is not None:
        command.extend(["--input", "-"])
    done = subprocess.run(
        command,
        input=json.dumps(data) if data is not None else None,
        text=True,
        capture_output=True,
        check=False,
    )
    if done.returncode:
        raise RuntimeError(
            f"GitHub API {method} {path} failed (exit {done.returncode}); "
            "verify repository Administration:write and Checks:read permissions"
        )
    if not done.stdout.strip():
        return None
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"GitHub API returned invalid JSON for {method} {path}") from exc


def gh_optional_404(path):
    """GET an optional GitHub resource; only a genuine HTTP 404 is treated as absent."""
    done = subprocess.run(
        ["gh", "api", path],
        text=True,
        capture_output=True,
        check=False,
    )
    if done.returncode:
        diagnostic = (done.stderr or "") + "\\n" + (done.stdout or "")
        if "HTTP 404" in diagnostic:
            return None
        raise RuntimeError(
            f"GitHub API GET {path} failed (exit {done.returncode}); "
            "an access denial or transport failure is not proof of absence"
        )
    if not done.stdout.strip():
        raise RuntimeError(f"GitHub API returned an empty body for {path}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"GitHub API returned invalid JSON for GET {path}") from exc


def validate_classic_branch_protection(protection):
    """Reject any unreviewed classic protection; absence must be a confirmed 404."""
    if protection is not None:
        raise RuntimeError(
            "classic main branch protection exists; inspect and reconcile it before creating a ruleset"
        )
    return {"status": "VERIFIED_ABSENT", "endpoint": "branches/main/protection"}


def _rule_map(rules):
    return {item.get("type"): item for item in rules if isinstance(item, dict)}


def validate_existing_rulesets(summaries, details):
    """Require the only pre-existing active branch ruleset to be the reviewed safe baseline."""
    if not isinstance(summaries, list) or not isinstance(details, dict):
        raise RuntimeError("existing repository rulesets response is malformed")

    active_branch = [
        item for item in summaries
        if isinstance(item, dict)
        and item.get("target") == "branch"
        and item.get("enforcement") == "active"
    ]
    ids = []
    for item in active_branch:
        ruleset_id = item.get("id")
        if isinstance(ruleset_id, bool) or not isinstance(ruleset_id, int) or ruleset_id <= 0:
            raise RuntimeError("an active branch ruleset has an invalid id")
        ids.append(ruleset_id)
    if ids != [EXISTING_BASELINE_RULESET_ID]:
        raise RuntimeError(
            "active branch ruleset inventory differs from the reviewed baseline: "
            + json.dumps(sorted(ids))
        )

    detail = details.get(str(EXISTING_BASELINE_RULESET_ID))
    if not isinstance(detail, dict):
        raise RuntimeError("the existing SECURITY.md ruleset detail is missing")
    refs = detail.get("conditions", {}).get("ref_name", {})
    if (
        detail.get("id") != EXISTING_BASELINE_RULESET_ID
        or detail.get("name") != EXISTING_BASELINE_RULESET_NAME
        or detail.get("target") != "branch"
        or detail.get("source_type") != "Repository"
        or detail.get("source") != REPO
        or detail.get("enforcement") != "active"
        or detail.get("bypass_actors") != []
        or refs.get("include") != []
        or refs.get("exclude") != []
    ):
        raise RuntimeError("existing SECURITY.md ruleset identity, scope or bypass policy changed")

    rule_types = [
        item.get("type")
        for item in detail.get("rules", [])
        if isinstance(item, dict)
    ]
    if len(rule_types) != len(EXISTING_BASELINE_RULE_TYPES) or set(rule_types) != EXISTING_BASELINE_RULE_TYPES:
        raise RuntimeError("existing SECURITY.md ruleset contains unexpected or duplicate rules")
    return {
        "status": "VERIFIED",
        "ruleset_ids": ids,
        "baseline_rules": sorted(EXISTING_BASELINE_RULE_TYPES),
        "bypass_actors": [],
    }


def validate_effective_ruleset_baseline(effective_rules):
    """Require current effective main rules to match the verified pre-existing baseline."""
    if not isinstance(effective_rules, list):
        raise RuntimeError("effective main rules response is malformed")
    types = [item.get("type") for item in effective_rules if isinstance(item, dict)]
    if len(types) != len(EXISTING_BASELINE_RULE_TYPES) or set(types) != EXISTING_BASELINE_RULE_TYPES:
        raise RuntimeError("effective main rules differ from the verified pre-existing baseline")

    for item in effective_rules:
        if (
            item.get("ruleset_id") != EXISTING_BASELINE_RULESET_ID
            or item.get("ruleset_source_type") != "Repository"
            or item.get("ruleset_source") != REPO
        ):
            raise RuntimeError("effective baseline rule does not originate from the verified SECURITY.md ruleset")
    return {
        "status": "VERIFIED",
        "ruleset_id": EXISTING_BASELINE_RULESET_ID,
        "effective_rules": sorted(EXISTING_BASELINE_RULE_TYPES),
    }


def verify_stored_ruleset(detail, expected_sha, expected_enforcement):
    """Validate the stored policy without assuming it is effective on main."""
    if not isinstance(detail, dict):
        raise RuntimeError("ruleset detail response is malformed")
    ruleset_id = detail.get("id")
    if isinstance(ruleset_id, bool) or not isinstance(ruleset_id, int) or ruleset_id <= 0 or detail.get("name") != NAME:
        raise RuntimeError("ruleset identity does not match the reviewed candidate")
    if detail.get("target") != "branch" or detail.get("source_type") != "Repository" or detail.get("source") != REPO:
        raise RuntimeError("ruleset target or source does not match the reviewed repository")
    if detail.get("enforcement") != expected_enforcement:
        raise RuntimeError(f"ruleset enforcement is not {expected_enforcement}")
    if detail.get("bypass_actors") != []:
        raise RuntimeError("ruleset unexpectedly has bypass actors")
    refs = detail.get("conditions", {}).get("ref_name", {})
    if refs.get("include") != ["refs/heads/main"] or refs.get("exclude") != []:
        raise RuntimeError("ruleset scope is not exclusively refs/heads/main")

    stored = _rule_map(detail.get("rules", []))
    stored_rule_types = [
        item.get("type")
        for item in detail.get("rules", [])
        if isinstance(item, dict)
    ]
    if (
        set(stored_rule_types) != CANDIDATE_RULE_TYPES
        or len(stored_rule_types) != len(CANDIDATE_RULE_TYPES)
    ):
        raise RuntimeError("stored ruleset differs from the exact reviewed policy")

    stored_checks = stored["required_status_checks"].get("parameters", {})
    expected_entries = {
        (name, GITHUB_ACTIONS_INTEGRATION_ID) for name in CHECKS
    }

    def entries(parameters):
        return {
            (item.get("context"), item.get("integration_id"))
            for item in parameters.get("required_status_checks", [])
        }

    if entries(stored_checks) != expected_entries:
        raise RuntimeError("stored required status-check contexts differ from the reviewed policy")
    if stored_checks.get("strict_required_status_checks_policy") is not True:
        raise RuntimeError("stored strict required status checks are not enabled")
    if stored_checks.get("do_not_enforce_on_create") is not False:
        raise RuntimeError("stored required checks must apply to newly created refs")

    review = stored["pull_request"].get("parameters", {})
    if (
        review.get("required_approving_review_count") != 1
        or not review.get("dismiss_stale_reviews_on_push")
        or not review.get("require_last_push_approval")
        or not review.get("require_code_owner_review")
        or not review.get("required_review_thread_resolution")
        or review.get("allowed_merge_methods") != ["merge"]
    ):
        raise RuntimeError("stored independent-review or merge-method policy differs from the reviewed policy")

    if detail.get("target") != "branch":
        raise RuntimeError("ruleset target is not branch")
    if not isinstance(expected_sha, str) or len(expected_sha) != 40:
        raise RuntimeError("main must resolve to a full 40-character commit SHA")
    return {
        "status": "VERIFIED",
        "ruleset_id": detail.get("id"),
        "main_sha": expected_sha,
        "enforcement": expected_enforcement,
        "required_contexts": len(CHECKS),
        "integration_id": GITHUB_ACTIONS_INTEGRATION_ID,
    }


def verify_disabled_ruleset(detail, expected_sha):
    """Verify all stored rules while the candidate is still non-effective."""
    proof = verify_stored_ruleset(detail, expected_sha, "disabled")
    return {**proof, "status": "VERIFIED_DISABLED"}


def verify_ruleset(detail, effective_rules, expected_sha):
    """Verify the active stored policy and the rules actually effective on main."""
    stored_proof = verify_stored_ruleset(detail, expected_sha, "active")
    effective = _rule_map(effective_rules)
    if set(effective) != REQUIRED_EFFECTIVE_RULE_TYPES or len(effective_rules) != len(REQUIRED_EFFECTIVE_RULE_TYPES):
        raise RuntimeError("effective main rules differ from the exact reviewed policy plus safe baseline")

    expected_sources = {
        "deletion": EXISTING_BASELINE_RULESET_ID,
        "non_fast_forward": EXISTING_BASELINE_RULESET_ID,
        "required_signatures": detail.get("id"),
        "pull_request": detail.get("id"),
        "required_status_checks": detail.get("id"),
    }
    for item in effective_rules:
        rule_type = item.get("type")
        if (
            item.get("ruleset_id") != expected_sources.get(rule_type)
            or item.get("ruleset_source_type") != "Repository"
            or item.get("ruleset_source") != REPO
        ):
            raise RuntimeError("effective rule has an unexpected ruleset source or id")

    effective_checks = effective["required_status_checks"].get("parameters", {})
    expected_entries = {
        (name, GITHUB_ACTIONS_INTEGRATION_ID) for name in CHECKS
    }

    def entries(parameters):
        return {
            (item.get("context"), item.get("integration_id"))
            for item in parameters.get("required_status_checks", [])
        }

    if entries(effective_checks) != expected_entries:
        raise RuntimeError("effective main required status-check contexts differ from the reviewed policy")
    if effective_checks.get("strict_required_status_checks_policy") is not True:
        raise RuntimeError("effective strict required status checks are not enabled")
    if effective_checks.get("do_not_enforce_on_create") is not False:
        raise RuntimeError("effective required checks must apply to newly created refs")

    effective_review = effective["pull_request"].get("parameters", {})
    if (
        effective_review.get("required_approving_review_count") != 1
        or not effective_review.get("dismiss_stale_reviews_on_push")
        or not effective_review.get("require_last_push_approval")
        or not effective_review.get("require_code_owner_review")
        or not effective_review.get("required_review_thread_resolution")
        or effective_review.get("allowed_merge_methods") != ["merge"]
    ):
        raise RuntimeError("effective independent-review or merge-method policy differs from the reviewed policy")
    return {
        **stored_proof,
        "status": "VERIFIED",
        "enforcement": "active",
        "required_contexts": len(CHECKS),
        "integration_id": GITHUB_ACTIONS_INTEGRATION_ID,
    }


def rollback_ruleset(ruleset_path, expected_sha):
    """Delete the failed candidate and always read back its state before claiming containment."""
    delete_error = None
    try:
        gh("DELETE", ruleset_path)
    except Exception as exc:
        delete_error = exc

    try:
        # A successful DELETE response is not proof that the ruleset is absent.
        # Read back the resource; only a genuine 404 proves deletion completed.
        observed = gh_optional_404(ruleset_path)
        if observed is None:
            result = {
                "status": "VERIFIED_ABSENT",
                "method": "DELETE_READBACK" if delete_error is None else "GET_AFTER_DELETE_ERROR",
            }
            if delete_error is not None:
                result["delete_error"] = str(delete_error)
            return result

        ruleset_id = observed.get("id")
        if isinstance(ruleset_id, bool) or not isinstance(ruleset_id, int) or ruleset_id <= 0:
            raise RuntimeError("ruleset read-back after delete has no valid id")

        # DELETE may return success while the object still exists (for example,
        # transient API behavior). Force it disabled, then verify the exact stored
        # policy. Never report success based solely on a successful PUT response.
        gh("PUT", ruleset_path, policy(enforcement="disabled"))
        disabled = gh("GET", ruleset_path)
        if disabled.get("id") != ruleset_id:
            raise RuntimeError("disabled fallback read-back id does not match candidate")
        proof = verify_disabled_ruleset(disabled, expected_sha)
        result = {
            "status": "VERIFIED_DISABLED",
            "method": "PUT_DISABLED_AFTER_READBACK",
            "proof": proof,
        }
        if delete_error is not None:
            result["delete_error"] = str(delete_error)
        return result
    except Exception as containment_error:
        delete_text = str(delete_error) if delete_error is not None else "DELETE returned success"
        raise RuntimeError(
            "ruleset rollback could not prove absence or disabled enforcement; "
            f"candidate {ruleset_path} may remain active. "
            f"DELETE outcome: {delete_text}; containment error: {containment_error}"
        ) from containment_error


def create_and_verify_ruleset(created, expected_sha):
    """Stage disabled, validate stored policy, then activate and verify effective rules."""
    ruleset_id = created.get("id") if isinstance(created, dict) else None
    if not ruleset_id:
        raise RuntimeError("Created response lacked ruleset id; no verified activation is claimed")

    ruleset_path = f"repos/{REPO}/rulesets/{ruleset_id}"
    try:
        # The POST request creates the candidate in disabled state. It cannot
        # affect main until the exact stored configuration has passed review.
        staged = gh("GET", ruleset_path)
        if staged.get("id") != ruleset_id:
            raise RuntimeError("staged ruleset read-back id does not match the created candidate")
        staging_proof = verify_disabled_ruleset(staged, expected_sha)

        # Re-read main after the disabled candidate is staged. This closes the
        # race between the potentially long review/check preflight and activation.
        main_pre_activation = verify_exact_main_ref(expected_sha)

        # Workflow activation can change independently of the source tree.
        # Re-check immediately before enabling branch protection so a manually
        # disabled Human Gate or release workflow cannot be silently ignored.
        workflow_pre_activation = fetch_and_validate_required_workflows()

        # GitHub's repository-ruleset update endpoint is PUT and replaces the
        # complete policy body. Re-send the full reviewed policy, changing only
        # enforcement from disabled to active.
        gh("PUT", ruleset_path, policy(enforcement="active"))
        detail = gh("GET", ruleset_path)
        if detail.get("id") != ruleset_id:
            raise RuntimeError("active ruleset read-back id does not match the staged candidate")
        effective = gh("GET", f"repos/{REPO}/rules/branches/main")
        result = verify_ruleset(detail, effective, expected_sha)

        # Detect a main ref update during activation/read-back. A moved ref
        # invalidates the exact-SHA preflight; rollback the candidate ruleset.
        main_post_activation = verify_exact_main_ref(expected_sha)
        result["main_ref_pre_activation"] = main_pre_activation
        result["main_ref_post_activation"] = main_post_activation
        result["staging_preflight"] = staging_proof
        result["active_workflows_pre_activation"] = workflow_pre_activation
        return result
    except Exception as verification_error:
        rollback = rollback_ruleset(ruleset_path, expected_sha)
        raise RuntimeError(
            f"ruleset verification failed; rollback result={rollback['status']} "
            f"via {rollback['method']}; verification error: {verification_error}"
        ) from verification_error


def apply():
    branch = gh("GET", f"repos/{REPO}/branches/main")
    if branch.get("name") != "main":
        raise RuntimeError("Target main branch not verified")
    workflow_proof = fetch_and_validate_required_workflows()
    target_sha = (branch.get("commit") or {}).get("sha")
    commit = gh("GET", f"repos/{REPO}/commits/{target_sha}")
    signature_proof = validate_main_commit_signature(commit, target_sha)

    candidate_prs = {}
    candidate_comparisons = {}
    for number in REQUIRED_MERGED_PULL_REQUESTS:
        pull_request = gh("GET", f"repos/{REPO}/pulls/{number}")
        candidate_prs[str(number)] = pull_request
        merge_sha = (pull_request or {}).get("merge_commit_sha")
        if isinstance(merge_sha, str) and len(merge_sha) == 40:
            candidate_comparisons[str(number)] = gh(
                "GET", f"repos/{REPO}/compare/{merge_sha}...{target_sha}",
            )
    candidate_proof = validate_candidate_stack(
        candidate_prs, candidate_comparisons, target_sha,
    )

    codeowners_file = gh("GET", f"repos/{REPO}/contents/.github/CODEOWNERS?ref=main")
    if codeowners_file.get("encoding") != "base64" or not codeowners_file.get("content"):
        raise RuntimeError("main CODEOWNERS file is unavailable or not base64 encoded")
    try:
        codeowners_content = base64.b64decode(
            codeowners_file["content"], validate=False,
        ).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise RuntimeError("main CODEOWNERS file is not valid UTF-8/base64") from None
    collaborator = gh(
        "GET",
        f"repos/{REPO}/collaborators/{INDEPENDENT_CODEOWNER}/permission",
    )
    codeowner_proof = validate_independent_codeowner(
        codeowners_content, collaborator.get("permission"),
    )
    candidate_reviews = {}
    for number in REQUIRED_MERGED_PULL_REQUESTS:
        candidate_reviews[str(number)] = fetch_all_pull_request_reviews(number)
    review_proof = validate_candidate_reviews(
        candidate_prs, candidate_reviews, codeowners_content,
    )

    checks = gh("GET", f"repos/{REPO}/commits/{target_sha}/check-runs?per_page=100")
    check_proof = validate_check_runs(checks, target_sha)

    existing = []
    page = 1
    while page <= 10:
        batch = gh(
            "GET",
            f"repos/{REPO}/rulesets?per_page=100&includes_parents=true&targets=branch&page={page}",
        )
        if not isinstance(batch, list):
            raise RuntimeError("existing repository rulesets response is malformed")
        existing.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    else:
        raise RuntimeError("existing ruleset inventory exceeds the bounded 1000-item preflight")

    duplicates = [r for r in existing if r.get("name") == NAME]
    if duplicates:
        raise RuntimeError(
            "Ruleset already exists: inspect and verify it; never create a duplicate"
        )

    existing_details = {}
    for item in existing:
        if (
            isinstance(item, dict)
            and item.get("target") == "branch"
            and item.get("enforcement") == "active"
            and isinstance(item.get("id"), int)
            and not isinstance(item.get("id"), bool)
        ):
            existing_details[str(item["id"])] = gh(
                "GET", f"repos/{REPO}/rulesets/{item['id']}",
            )
    existing_proof = validate_existing_rulesets(existing, existing_details)
    baseline_effective = gh("GET", f"repos/{REPO}/rules/branches/main")
    baseline_proof = validate_effective_ruleset_baseline(baseline_effective)
    classic_protection = gh_optional_404(f"repos/{REPO}/branches/main/protection")
    classic_protection_proof = validate_classic_branch_protection(classic_protection)

    # The branch may have moved during reviews, signature and ruleset reads.
    # Do not even create a candidate unless the original exact SHA still matches.
    main_ref_proof = verify_exact_main_ref(target_sha)
    created = gh("POST", f"repos/{REPO}/rulesets", policy(enforcement="disabled"))
    result = create_and_verify_ruleset(created, target_sha)
    result["main_signature"] = signature_proof
    result["active_workflows_preflight"] = workflow_proof
    result["candidate_stack"] = candidate_proof
    result["independent_reviews"] = review_proof
    result["independent_codeowner"] = codeowner_proof
    result["check_preflight"] = check_proof
    result["existing_rulesets"] = existing_proof
    result["effective_baseline"] = baseline_proof
    result["classic_branch_protection"] = classic_protection_proof
    result["main_ref_pre_create"] = main_ref_proof
    print(json.dumps(result, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Requires owner/admin authorization")
    options = parser.parse_args()
    if not options.apply:
        print(json.dumps({
            "status": "DRY_RUN_ONLY",
            "repository": REPO,
            "policy": policy(),
        }, indent=2))
        return 0
    try:
        apply()
    except (RuntimeError, OSError, ValueError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": str(exc)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
