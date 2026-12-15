#!/usr/bin/env python3
"""Owner-only activation of OLA's protected-main policy.

Default is read-only. Requires gh CLI logged in as repository administrator.
Never handles a private signing key, signs a commit, or approves a PR.
"""
import argparse
import base64
import json
import subprocess
import sys

REPO = "krzysztofcieciwa07-ship-it/OLA"
NAME = "ola-production-main-guard-v1"
GITHUB_ACTIONS_INTEGRATION_ID = 15368
FINAL_WORKFLOW_NAME = "OLA FINAL PRODUCTION GATE"
FINAL_WORKFLOW_PATH = ".github/workflows/final-production-gate.yml"

# The final-production check is the exact-SHA umbrella job. Its workflow
# polls the required producer workflows and verifies their event, source SHA,
# completion state and conclusion. Requiring stale leaf contexts independently
# caused false blocks when optional/scheduled producers reused job names.
CHECKS = ("final-production",)

OWNER_LOGIN = "krzysztofcieciwa07-ship-it"
CODEOWNER_SCOPES = ("*", "/.github/", "/scripts/", "/app/")


def required_check_entries():
    return [
        {"context": name, "integration_id": GITHUB_ACTIONS_INTEGRATION_ID}
        for name in CHECKS
    ]


def validate_codeowners(codeowners_text, permission_lookup):
    """Require a non-owner, write-enabled CODEOWNER for every sensitive scope.

    Team entries are rejected by this small preflight because their membership
    cannot be established by the individual-collaborator permission endpoint.
    Add team support only with an explicit, independently verified membership
    lookup; never assume a team name is sufficient evidence.
    """
    if not isinstance(codeowners_text, str) or not codeowners_text.strip():
        raise RuntimeError("CODEOWNERS content is missing or empty")
    if not callable(permission_lookup):
        raise RuntimeError("CODEOWNERS permission lookup is unavailable")

    owners_by_scope = {}
    for raw_line in codeowners_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        scope = parts[0]
        if scope not in CODEOWNER_SCOPES:
            raise RuntimeError(
                f"CODEOWNERS contains an unsupported ownership pattern: {scope!r}; "
                "refuse activation until its precedence is explicitly verified"
            )
        owners = []
        for token in parts[1:]:
            if not token.startswith("@") or len(token) == 1:
                continue
            login = token[1:]
            if "/" in login:
                raise RuntimeError(
                    "CODEOWNERS team entries require an explicit team-membership verifier"
                )
            owners.append(login.lower())
        owners_by_scope[scope] = owners

    missing_scopes = [scope for scope in CODEOWNER_SCOPES if scope not in owners_by_scope]
    if missing_scopes:
        raise RuntimeError(
            "CODEOWNERS lacks explicit ownership for: " + ", ".join(missing_scopes)
        )

    proof = {}
    for scope in CODEOWNER_SCOPES:
        candidates = sorted({
            login for login in owners_by_scope[scope]
            if login != OWNER_LOGIN.lower()
        })
        if not candidates:
            raise RuntimeError(
                f"CODEOWNERS scope {scope} is assigned only to the repository owner"
            )

        eligible = []
        for login in candidates:
            permission = permission_lookup(login)
            if permission in {"write", "maintain", "admin"}:
                eligible.append({"login": login, "permission": permission})
        if not eligible:
            raise RuntimeError(
                f"CODEOWNERS scope {scope} has no non-owner collaborator with write permission"
            )
        proof[scope] = eligible

    return proof


def policy():
    return {
        "name": NAME,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {
            "ref_name": {
                "include": ["refs/heads/main"],
                "exclude": [],
            }
        },
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "required_signatures"},
            {
                "type": "pull_request",
                "parameters": {
                    "allowed_merge_methods": ["merge", "squash"],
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

        # GitHub can return more than one run with the same context. Select
        # by start time, not completion time: a newer in-progress run has no
        # completed_at and must not be hidden by an older successful run.
        newest = max(
            matching,
            key=lambda item: (
                item.get("started_at") or "",
                item.get("id") or 0,
            ),
        )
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


def validate_workflow_runs(payload, expected_sha):
    """Require the complete final-production workflow to pass on a push to main.

    The final-production job can succeed while the separate release-attestation
    or finalize-production-evidence job fails. Checking only its check-run
    therefore does not prove that the full push workflow passed.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("workflow_runs"), list):
        raise RuntimeError("GitHub workflow-runs response is malformed")
    if not isinstance(expected_sha, str) or len(expected_sha) != 40:
        raise RuntimeError("main must resolve to a full 40-character commit SHA")

    matching = [
        run for run in payload["workflow_runs"]
        if run.get("head_sha") == expected_sha
        and run.get("head_branch") == "main"
        and run.get("event") == "push"
        and run.get("name") == FINAL_WORKFLOW_NAME
        and run.get("path") == FINAL_WORKFLOW_PATH
    ]
    if not matching:
        raise RuntimeError(
            "main exact-SHA final-production push workflow is missing"
        )

    newest = max(
        matching,
        key=lambda run: (
            run.get("run_started_at") or run.get("created_at") or "",
            run.get("id") or 0,
        ),
    )
    if newest.get("status") != "completed" or newest.get("conclusion") != "success":
        raise RuntimeError(
            "main exact-SHA final-production workflow is not successful: "
            + json.dumps({
                "run_id": newest.get("id"),
                "status": newest.get("status"),
                "conclusion": newest.get("conclusion"),
            }, sort_keys=True)
        )
    return {
        "sha": expected_sha,
        "workflow_run_id": newest.get("id"),
        "status": newest.get("status"),
        "conclusion": newest.get("conclusion"),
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
            "verify repository Administration:write, Actions:read, and Checks:read permissions"
        )
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"GitHub API returned invalid JSON for {method} {path}") from exc


def gh_paginated(path, key):
    """Read every page of a GitHub collection before making a policy decision."""
    rows = []
    page = 1
    while page <= 50:
        separator = "&" if "?" in path else "?"
        payload = gh("GET", f"{path}{separator}per_page=100&page={page}")
        batch = payload.get(key)
        if not isinstance(batch, list):
            raise RuntimeError(f"GitHub API response is missing paginated collection {key}")
        rows.extend(batch)
        if len(batch) < 100:
            return {key: rows}
        page += 1
    raise RuntimeError(f"GitHub API collection {key} exceeded the pagination safety limit")


def _rule_map(rules):
    return {item.get("type"): item for item in rules if isinstance(item, dict)}


def verify_ruleset(detail, effective_rules, expected_sha):
    """Verify stored and effective rules; do not trust a successful POST alone."""
    if detail.get("enforcement") != "active":
        raise RuntimeError("ruleset enforcement is not active")
    if detail.get("bypass_actors") != []:
        raise RuntimeError("ruleset unexpectedly has bypass actors")
    refs = detail.get("conditions", {}).get("ref_name", {})
    if refs.get("include") != ["refs/heads/main"] or refs.get("exclude") != []:
        raise RuntimeError("ruleset scope is not exclusively refs/heads/main")

    stored = _rule_map(detail.get("rules", []))
    effective = _rule_map(effective_rules)
    required_types = {
        "deletion",
        "non_fast_forward",
        "required_signatures",
        "pull_request",
        "required_status_checks",
    }
    if not required_types.issubset(stored) or not required_types.issubset(effective):
        raise RuntimeError("one or more required rule types are not effective on main")

    stored_checks = stored["required_status_checks"].get("parameters", {})
    effective_checks = effective["required_status_checks"].get("parameters", {})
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
    if entries(effective_checks) != expected_entries:
        raise RuntimeError("effective main required status-check contexts differ from the reviewed policy")
    if (not stored_checks.get("strict_required_status_checks_policy")
            or not effective_checks.get("strict_required_status_checks_policy")):
        raise RuntimeError("strict required status checks are not effective on main")

    review_requirements = {
        "required_approving_review_count": 1,
        "require_code_owner_review": True,
        "dismiss_stale_reviews_on_push": True,
        "require_last_push_approval": True,
        "required_review_thread_resolution": True,
    }
    for label, rule in (
        ("stored", stored["pull_request"]),
        ("effective", effective["pull_request"]),
    ):
        parameters = rule.get("parameters", {})
        for key, expected in review_requirements.items():
            if parameters.get(key) != expected:
                raise RuntimeError(
                    f"{label} pull-request rule {key} differs from the reviewed policy"
                )

    if detail.get("target") != "branch":
        raise RuntimeError("ruleset target is not branch")
    return {
        "status": "VERIFIED",
        "ruleset_id": detail.get("id"),
        "main_sha": expected_sha,
        "enforcement": "active",
        "required_contexts": len(CHECKS),
        "integration_id": GITHUB_ACTIONS_INTEGRATION_ID,
    }


def apply():
    branch = gh("GET", f"repos/{REPO}/branches/main")
    if branch.get("name") != "main":
        raise RuntimeError("Target main branch not verified")
    target_sha = (branch.get("commit") or {}).get("sha")

    codeowners_response = gh(
        "GET", f"repos/{REPO}/contents/.github/CODEOWNERS?ref=main"
    )
    if codeowners_response.get("encoding") != "base64":
        raise RuntimeError("CODEOWNERS could not be read as a base64 GitHub content object")
    try:
        codeowners_text = base64.b64decode(
            "".join(codeowners_response.get("content", "").split()),
            validate=True,
        ).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise RuntimeError("CODEOWNERS content is not valid base64 UTF-8") from None

    def collaborator_permission(login):
        permission_result = gh(
            "GET", f"repos/{REPO}/collaborators/{login}/permission"
        )
        return permission_result.get("permission")

    codeowners_proof = validate_codeowners(codeowners_text, collaborator_permission)

    # The required status context alone is insufficient: the release
    # attestation and final manifest are separate jobs in this same workflow.
    # Require the overall successful push workflow on this exact main SHA too.
    workflow_runs = gh_paginated(
        f"repos/{REPO}/actions/runs?head_sha={target_sha}&event=push",
        "workflow_runs",
    )
    workflow_proof = validate_workflow_runs(workflow_runs, target_sha)

    checks = gh_paginated(f"repos/{REPO}/commits/{target_sha}/check-runs", "check_runs")
    check_proof = validate_check_runs(checks, target_sha)

    existing = gh("GET", f"repos/{REPO}/rulesets")
    duplicates = [r for r in existing if r.get("name") == NAME]
    if duplicates:
        raise RuntimeError(
            "Ruleset already exists: inspect and verify it; never create a duplicate"
        )

    created = gh("POST", f"repos/{REPO}/rulesets", policy())
    ruleset_id = created.get("id")
    if not ruleset_id:
        raise RuntimeError("Created response lacked ruleset id; verify manually")

    detail = gh("GET", f"repos/{REPO}/rulesets/{ruleset_id}")
    effective = gh("GET", f"repos/{REPO}/rules/branches/main")
    result = verify_ruleset(detail, effective, target_sha)
    result["workflow_preflight"] = workflow_proof
    result["check_preflight"] = check_proof
    result["codeowners_preflight"] = codeowners_proof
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
