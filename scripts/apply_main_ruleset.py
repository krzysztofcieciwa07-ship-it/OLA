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

# This is the single aggregate check produced by the current
# .github/workflows/final-production-gate.yml. On pull_request, it represents
# exact-source pre-merge CI/build/Trivy/SBOM acceptance; the release-attestation
# job is intentionally skipped. On a push to main, the same context succeeds
# only when source, image and SPDX attestations are independently verified and
# the final manifest is valid. The apply preflight below checks the exact main
# SHA, not a PR result, before activating this policy.
CHECKS = (
    "finalize-production-evidence",
)


def required_check_entries():
    return [
        {"context": name, "integration_id": GITHUB_ACTIONS_INTEGRATION_ID}
        for name in CHECKS
    ]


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
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"GitHub API returned invalid JSON for {method} {path}") from exc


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
    for label, parameters in (("stored", stored_checks), ("effective", effective_checks)):
        if parameters.get("strict_required_status_checks_policy") is not True:
            raise RuntimeError(f"{label} strict required status checks are not enabled")
        if parameters.get("do_not_enforce_on_create") is not False:
            raise RuntimeError(f"{label} required checks must apply to newly created refs")

    review = stored["pull_request"].get("parameters", {})
    effective_review = effective["pull_request"].get("parameters", {})
    for label, parameters in (("stored", review), ("effective", effective_review)):
        if (
            parameters.get("required_approving_review_count") != 1
            or not parameters.get("dismiss_stale_reviews_on_push")
            or not parameters.get("require_last_push_approval")
            or not parameters.get("require_code_owner_review")
            or not parameters.get("required_review_thread_resolution")
            or parameters.get("allowed_merge_methods") != ["merge"]
        ):
            raise RuntimeError(
                f"{label} independent-review or merge-method policy differs from the reviewed policy"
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
    commit = gh("GET", f"repos/{REPO}/commits/{target_sha}")
    signature_proof = validate_main_commit_signature(commit, target_sha)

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

    checks = gh("GET", f"repos/{REPO}/commits/{target_sha}/check-runs?per_page=100")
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
    result["main_signature"] = signature_proof
    result["independent_codeowner"] = codeowner_proof
    result["check_preflight"] = check_proof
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
