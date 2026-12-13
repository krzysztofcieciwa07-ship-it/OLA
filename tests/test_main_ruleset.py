"""Regression contract for the GitHub main protection handoff."""
import importlib.util
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parents[1] / "scripts" / "apply_main_ruleset.py"
spec = importlib.util.spec_from_file_location("main_ruleset", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)





def _effective_rules(ruleset_id, candidate_rules):
    """Model GitHub's effective branch-rule response including origin metadata."""
    existing = [
        {
            "type": "deletion",
            "ruleset_id": module.EXISTING_BASELINE_RULESET_ID,
            "ruleset_source_type": "Repository",
            "ruleset_source": module.REPO,
        },
        {
            "type": "non_fast_forward",
            "ruleset_id": module.EXISTING_BASELINE_RULESET_ID,
            "ruleset_source_type": "Repository",
            "ruleset_source": module.REPO,
        },
    ]
    candidate = [
        {
            **rule,
            "ruleset_id": ruleset_id,
            "ruleset_source_type": "Repository",
            "ruleset_source": module.REPO,
        }
        for rule in candidate_rules
        if rule["type"] not in module.EXISTING_BASELINE_RULE_TYPES
    ]
    return existing + candidate


def test_policy_is_active_nobypass_main_only():
    p = module.policy()
    assert p["target"] == "branch"
    assert p["enforcement"] == "active"
    staged = module.policy(enforcement="disabled")
    assert staged["enforcement"] == "disabled"
    with pytest.raises(ValueError, match="must be active or disabled"):
        module.policy(enforcement="invalid")
    assert p["bypass_actors"] == []
    assert p["conditions"]["ref_name"] == {
        "include": ["refs/heads/main"],
        "exclude": [],
    }
    assert {rule["type"] for rule in p["rules"]} == module.CANDIDATE_RULE_TYPES
    assert not (module.EXISTING_BASELINE_RULE_TYPES & module.CANDIDATE_RULE_TYPES)


def test_policy_requires_exact_verified_check_contexts_from_actions_app():
    rules = {rule["type"]: rule for rule in module.policy()["rules"]}
    review = rules["pull_request"]["parameters"]
    assert review["required_approving_review_count"] == 1
    assert review["dismiss_stale_reviews_on_push"]
    assert review["require_last_push_approval"]
    assert review["require_code_owner_review"]
    assert review["required_review_thread_resolution"]
    assert review["allowed_merge_methods"] == ["merge"]

    checks = rules["required_status_checks"]["parameters"]
    assert checks["strict_required_status_checks_policy"]
    entries = checks["required_status_checks"]
    assert len(entries) == len(module.CHECKS)
    assert {entry["context"] for entry in entries} == set(module.CHECKS)
    assert all(
        entry["integration_id"] == module.GITHUB_ACTIONS_INTEGRATION_ID
        for entry in entries
    )
    assert module.CHECKS == (
        "finalize-production-evidence",
        "worker-contract-and-container-staging",
        "human-gate-approval",
    )
    assert {entry["context"] for entry in entries} == {
        "finalize-production-evidence",
        "worker-contract-and-container-staging",
        "human-gate-approval",
    }



def test_main_activation_requires_isolated_worker_pr_and_check():
    assert 400 in module.REQUIRED_MERGED_PULL_REQUESTS
    assert 399 not in module.REQUIRED_MERGED_PULL_REQUESTS
    assert 390 not in module.REQUIRED_MERGED_PULL_REQUESTS
    assert 391 not in module.REQUIRED_MERGED_PULL_REQUESTS
    assert 394 not in module.REQUIRED_MERGED_PULL_REQUESTS
    assert "worker-contract-and-container-staging" in module.CHECKS
    assert "human-gate-approval" in module.CHECKS


def _check(context, sha, conclusion="success", app_id=None):
    return {
        "name": context,
        "head_sha": sha,
        "status": "completed",
        "conclusion": conclusion,
        "app": {"id": app_id if app_id is not None else module.GITHUB_ACTIONS_INTEGRATION_ID},
        "completed_at": "2026-11-05T06:00:00Z",
        "id": 1,
    }


def test_governance_enforcement_is_checked_on_main_push_and_required_for_prs():
    workflow = (
        Path(__file__).resolve().parents[1]
        / ".github"
        / "workflows"
        / "human-gate-approval.yml"
    ).read_text(encoding="utf-8")
    triggers = workflow.split("permissions:", 1)[0]
    assert "  pull_request:" in triggers
    assert "  push:" in triggers
    assert "    branches: [main]" in triggers
    assert 'context.eventName === "push"' in workflow
    assert "HUMAN_GATE_GOVERNANCE_TOKEN=VERIFIED_FOR_COLLABORATOR_PERMISSION_READ" in workflow
    assert "HUMAN_GATE_GOVERNANCE_COLLABORATOR_READ_UNAVAILABLE" in workflow
    job = workflow.split("jobs:", 1)[1]
    assert "    name: human-gate-approval" in job
    assert "HUMAN_GATE_GOVERNANCE_TOKEN" in workflow


def test_check_preflight_accepts_all_required_contexts_on_exact_sha():
    sha = "a" * 40
    payload = {"check_runs": [_check(name, sha) for name in module.CHECKS]}
    result = module.validate_check_runs(payload, sha)
    assert result == {"sha": sha, "passed_contexts": len(module.CHECKS)}


def test_check_preflight_rejects_a_missing_context():
    sha = "a" * 40
    payload = {"check_runs": [_check(name, sha) for name in module.CHECKS[:-1]]}
    with pytest.raises(RuntimeError, match="missing"):
        module.validate_check_runs(payload, sha)


def test_check_preflight_rejects_wrong_source_or_app():
    sha = "a" * 40
    payload = [_check(name, sha) for name in module.CHECKS]
    payload[0]["head_sha"] = "b" * 40
    with pytest.raises(RuntimeError, match="missing"):
        module.validate_check_runs({"check_runs": payload}, sha)

    payload[0] = _check(module.CHECKS[0], sha, app_id=99999)
    with pytest.raises(RuntimeError, match="missing"):
        module.validate_check_runs({"check_runs": payload}, sha)


def test_check_preflight_rejects_latest_failed_duplicate():
    sha = "a" * 40
    payload = [_check(name, sha) for name in module.CHECKS]
    payload.append({
        **_check(module.CHECKS[0], sha, conclusion="failure"),
        "completed_at": "2026-11-05T06:01:00Z",
        "id": 2,
    })
    with pytest.raises(RuntimeError, match="blocked"):
        module.validate_check_runs({"check_runs": payload}, sha)


@pytest.mark.parametrize("new_status", ["queued", "in_progress"])
def test_check_preflight_rejects_newer_pending_duplicate_even_when_older_run_succeeded(new_status):
    sha = "a" * 40
    older_success = _check(module.CHECKS[0], sha)
    newer_pending = {
        **_check(module.CHECKS[0], sha),
        "id": 2,
        "status": new_status,
        "conclusion": None,
        "started_at": "2026-11-05T06:02:00Z" if new_status == "in_progress" else None,
        "completed_at": None,
    }
    # The newer check has no completed_at, which used to make max() choose
    # the older completed success. The newest run must always control.
    with pytest.raises(RuntimeError, match="blocked"):
        module.validate_check_runs({"check_runs": [older_success, newer_pending]}, sha)


def test_check_preflight_rejects_missing_or_invalid_check_run_id():
    sha = "a" * 40
    invalid = _check(module.CHECKS[0], sha)
    invalid["id"] = None
    with pytest.raises(RuntimeError, match="invalid numeric run id"):
        module.validate_check_runs({"check_runs": [invalid]}, sha)


def test_independent_codeowner_preflight_accepts_second_write_owner_for_all_paths():
    content = """
# Default ownership
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it @krzys167-crypto
"""
    result = module.validate_independent_codeowner(content, "write")
    assert result == {
        "status": "VERIFIED",
        "independent_codeowner": "krzys167-crypto",
        "permission": "write",
        "patterns": ["*", "/.github/", "/scripts/", "/app/"],
    }


def test_independent_codeowner_preflight_rejects_specific_override_without_second_owner():
    content = """
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/payments/ @krzysztofcieciwa07-ship-it
"""
    with pytest.raises(RuntimeError, match="overriding patterns missing reviewer"):
        module.validate_independent_codeowner(content, "write")


def test_independent_codeowner_preflight_rejects_missing_path_coverage():
    content = """
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it
"""
    with pytest.raises(RuntimeError, match="does not assign the independent reviewer"):
        module.validate_independent_codeowner(content, "write")


@pytest.mark.parametrize("permission", ["read", "triage", None])
def test_independent_codeowner_preflight_rejects_non_write_permission(permission):
    content = """
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it @krzys167-crypto
"""
    with pytest.raises(RuntimeError, match="write-level repository permission"):
        module.validate_independent_codeowner(content, permission)


def test_never_mutates_without_explicit_apply(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["apply_main_ruleset.py"])
    monkeypatch.setattr(
        module,
        "apply",
        lambda: (_ for _ in ()).throw(AssertionError("MUTATION")),
    )
    assert module.main() == 0
    assert '"status": "DRY_RUN_ONLY"' in capsys.readouterr().out

def test_policy_requires_release_manifest_worker_and_human_gate_checks():
    assert module.CHECKS == (
        "finalize-production-evidence",
        "worker-contract-and-container-staging",
        "human-gate-approval",
    )
    final_gate = (
        PATH.parent.parent / ".github" / "workflows" / "final-production-gate.yml"
    ).read_text(encoding="utf-8")
    assert '"Human Gate — GitHub Approval Enforcement"' in final_gate


def test_ruleset_verification_requires_codeowner_review_in_stored_and_effective_policy():
    sha = "a" * 40
    good = module.policy()
    detail = {
        "id": 123,
        "name": module.NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": good["conditions"],
        "rules": good["rules"],
    }

    bad_stored = module.policy()
    next(rule for rule in bad_stored["rules"] if rule["type"] == "pull_request")["parameters"]["require_code_owner_review"] = False
    with pytest.raises(RuntimeError, match="stored independent-review"):
        module.verify_ruleset({**detail, "rules": bad_stored["rules"]}, _effective_rules(123, good["rules"]), sha)

    bad_effective = module.policy()
    next(rule for rule in bad_effective["rules"] if rule["type"] == "pull_request")["parameters"]["require_code_owner_review"] = False
    with pytest.raises(RuntimeError, match="effective independent-review"):
        module.verify_ruleset(detail, _effective_rules(123, bad_effective["rules"]), sha)

def test_ruleset_verification_requires_strict_status_checks_in_stored_and_effective_policy():
    sha = "a" * 40
    good = module.policy()
    detail = {
        "id": 123,
        "name": module.NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": good["conditions"],
        "rules": good["rules"],
    }

    bad_stored = module.policy()
    next(rule for rule in bad_stored["rules"] if rule["type"] == "required_status_checks")["parameters"]["strict_required_status_checks_policy"] = False
    with pytest.raises(RuntimeError, match="stored strict required status checks"):
        module.verify_ruleset({**detail, "rules": bad_stored["rules"]}, _effective_rules(123, good["rules"]), sha)

    bad_effective = module.policy()
    next(rule for rule in bad_effective["rules"] if rule["type"] == "required_status_checks")["parameters"]["strict_required_status_checks_policy"] = False
    with pytest.raises(RuntimeError, match="effective strict required status checks"):
        module.verify_ruleset(detail, _effective_rules(123, bad_effective["rules"]), sha)


def test_ruleset_verification_requires_checks_to_apply_to_new_refs_in_stored_and_effective_policy():
    sha = "a" * 40
    good = module.policy()
    detail = {
        "id": 123,
        "name": module.NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": good["conditions"],
        "rules": good["rules"],
    }

    bad_stored = module.policy()
    next(rule for rule in bad_stored["rules"] if rule["type"] == "required_status_checks")["parameters"]["do_not_enforce_on_create"] = True
    with pytest.raises(RuntimeError, match="stored required checks must apply"):
        module.verify_ruleset({**detail, "rules": bad_stored["rules"]}, _effective_rules(123, good["rules"]), sha)

    bad_effective = module.policy()
    next(rule for rule in bad_effective["rules"] if rule["type"] == "required_status_checks")["parameters"]["do_not_enforce_on_create"] = True
    with pytest.raises(RuntimeError, match="effective required checks must apply"):
        module.verify_ruleset(detail, _effective_rules(123, bad_effective["rules"]), sha)


def test_ruleset_verification_rejects_squash_in_stored_or_effective_policy():
    sha = "a" * 40
    good = module.policy()
    detail = {
        "id": 123,
        "name": module.NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": good["conditions"],
        "rules": good["rules"],
    }
    assert module.verify_ruleset(detail, _effective_rules(123, good["rules"]), sha)["status"] == "VERIFIED"

    bad_stored = module.policy()
    next(rule for rule in bad_stored["rules"] if rule["type"] == "pull_request")["parameters"]["allowed_merge_methods"] = ["merge", "squash"]
    bad_detail = {**detail, "rules": bad_stored["rules"]}
    with pytest.raises(RuntimeError, match="stored independent-review"):
        module.verify_ruleset(bad_detail, good["rules"], sha)

    bad_effective = module.policy()
    next(rule for rule in bad_effective["rules"] if rule["type"] == "pull_request")["parameters"]["allowed_merge_methods"] = ["merge", "squash"]
    with pytest.raises(RuntimeError, match="effective independent-review"):
        module.verify_ruleset(detail, _effective_rules(123, bad_effective["rules"]), sha)


def test_exact_main_ref_preflight_accepts_the_same_sha(monkeypatch):
    sha = "a" * 40
    monkeypatch.setattr(
        module,
        "gh",
        lambda method, path: {"name": "main", "commit": {"sha": sha}},
    )
    assert module.verify_exact_main_ref(sha) == {
        "status": "VERIFIED_STABLE",
        "sha": sha,
    }


def test_exact_main_ref_preflight_rejects_a_moved_or_wrong_branch(monkeypatch):
    sha = "a" * 40
    monkeypatch.setattr(
        module,
        "gh",
        lambda method, path: {"name": "main", "commit": {"sha": "b" * 40}},
    )
    with pytest.raises(RuntimeError, match="main HEAD changed during governance preflight"):
        module.verify_exact_main_ref(sha)


def test_exact_main_ref_preflight_rejects_a_malformed_api_response(monkeypatch):
    monkeypatch.setattr(module, "gh", lambda method, path: None)
    with pytest.raises(RuntimeError, match="main HEAD changed during governance preflight"):
        module.verify_exact_main_ref("a" * 40)


def test_main_ruleset_preflight_requires_github_verified_head_signature():
    sha = "a" * 40
    payload = {
        "sha": sha,
        "commit": {"verification": {"verified": True, "reason": "valid"}},
    }
    assert module.validate_main_commit_signature(payload, sha) == {
        "sha": sha,
        "signature": "GITHUB_VERIFIED",
    }

    unsigned = {
        "sha": sha,
        "commit": {"verification": {"verified": False, "reason": "unsigned"}},
    }
    with pytest.raises(RuntimeError, match="GitHub-verified"):
        module.validate_main_commit_signature(unsigned, sha)

    mismatched = {
        "sha": "b" * 40,
        "commit": {"verification": {"verified": True, "reason": "valid"}},
    }
    with pytest.raises(RuntimeError, match="does not match"):
        module.validate_main_commit_signature(mismatched, sha)




def test_candidate_stack_requires_all_reviewed_prs_merged_into_exact_main():
    sha = "a" * 40
    pull_requests = {
        str(number): {
            "state": "closed",
            "merged": True,
            "merged_at": "2026-12-13T00:00:00Z",
            "merge_commit_sha": str(number % 10) * 40,
        }
        for number in module.REQUIRED_MERGED_PULL_REQUESTS
    }
    comparisons = {
        str(number): {"status": "ahead"}
        for number in module.REQUIRED_MERGED_PULL_REQUESTS
    }
    result = module.validate_candidate_stack(pull_requests, comparisons, sha)
    assert result == {
        "status": "VERIFIED",
        "main_sha": sha,
        "merged_pull_requests": list(module.REQUIRED_MERGED_PULL_REQUESTS),
    }


def test_candidate_stack_rejects_open_pr_even_when_its_base_branch_is_updated():
    sha = "a" * 40
    pull_requests = {
        str(number): {
            "state": "closed",
            "merged": True,
            "merged_at": "2026-12-13T00:00:00Z",
            "merge_commit_sha": str(number % 10) * 40,
        }
        for number in module.REQUIRED_MERGED_PULL_REQUESTS
    }
    pull_requests[str(module.REQUIRED_MERGED_PULL_REQUESTS[1])] = {
        "state": "open",
        "merged": False,
        "merged_at": None,
        "merge_commit_sha": None,
    }
    comparisons = {
        str(number): {"status": "ahead"}
        for number in module.REQUIRED_MERGED_PULL_REQUESTS
    }
    with pytest.raises(RuntimeError, match="not merged"):
        module.validate_candidate_stack(pull_requests, comparisons, sha)


def test_candidate_stack_rejects_merge_commit_not_present_on_main():
    sha = "a" * 40
    pull_requests = {
        str(number): {
            "state": "closed",
            "merged": True,
            "merged_at": "2026-12-13T00:00:00Z",
            "merge_commit_sha": str(number % 10) * 40,
        }
        for number in module.REQUIRED_MERGED_PULL_REQUESTS
    }
    comparisons = {
        str(number): {"status": "ahead"}
        for number in module.REQUIRED_MERGED_PULL_REQUESTS
    }
    comparisons[str(module.REQUIRED_MERGED_PULL_REQUESTS[-1])] = {"status": "diverged"}
    with pytest.raises(RuntimeError, match="not an ancestor"):
        module.validate_candidate_stack(pull_requests, comparisons, sha)




def test_ruleset_stages_disabled_validates_then_activates_and_reads_effective_rules(monkeypatch):
    sha = "a" * 40
    path = f"repos/{module.REPO}/rulesets/123"
    disabled = {**module.policy(enforcement="disabled"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active = {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "GET" and request_path == f"repos/{module.REPO}/branches/main":
            return {"name": "main", "commit": {"sha": sha}}
        if method == "GET" and request_path == path:
            return disabled if sum(1 for m, p, _ in calls if m == "GET" and p == path) == 1 else active
        if method == "PUT" and request_path == path:
            assert data == module.policy(enforcement="active")
            return {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
        if method == "GET" and request_path == f"repos/{module.REPO}/rules/branches/main":
            existing = [
                {"type": "deletion", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
                {"type": "non_fast_forward", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
            ]
            candidate = [
                {**rule, "ruleset_id": 123, "ruleset_source_type": "Repository", "ruleset_source": module.REPO}
                for rule in module.policy()["rules"]
                if rule["type"] not in module.EXISTING_BASELINE_RULE_TYPES
            ]
            return existing + candidate
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(
        module, "fetch_and_validate_required_workflows",
        lambda: {"status": "VERIFIED", "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS)},
    )
    monkeypatch.setattr(module, "gh", fake_gh)
    result = module.create_and_verify_ruleset({"id": 123}, sha)
    assert result["status"] == "VERIFIED"
    assert result["staging_preflight"]["status"] == "VERIFIED_DISABLED"
    assert result["enforcement"] == "active"
    assert [(method, request_path) for method, request_path, _ in calls] == [
        ("GET", path),
        ("GET", f"repos/{module.REPO}/branches/main"),
        ("PUT", path),
        ("GET", path),
        ("GET", f"repos/{module.REPO}/rules/branches/main"),
        ("GET", f"repos/{module.REPO}/branches/main"),
    ]


def test_active_ruleset_readback_failure_rolls_back_after_activation(monkeypatch):
    sha = "a" * 40
    path = f"repos/{module.REPO}/rulesets/123"
    disabled = {**module.policy(enforcement="disabled"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active_bad = {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active_bad["rules"] = [rule for rule in active_bad["rules"] if rule["type"] != "required_signatures"]
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "GET" and request_path == f"repos/{module.REPO}/branches/main":
            return {"name": "main", "commit": {"sha": sha}}
        if method == "GET" and request_path == path:
            detail_reads = sum(1 for m, p, _ in calls if m == "GET" and p == path)
            return disabled if detail_reads == 1 else active_bad
        if method == "PUT" and request_path == path:
            assert data == module.policy(enforcement="active")
            return {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
        if method == "GET" and request_path == f"repos/{module.REPO}/rules/branches/main":
            existing = [
                {"type": "deletion", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
                {"type": "non_fast_forward", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
            ]
            candidate = [
                {**rule, "ruleset_id": 123, "ruleset_source_type": "Repository", "ruleset_source": module.REPO}
                for rule in module.policy()["rules"]
                if rule["type"] not in module.EXISTING_BASELINE_RULE_TYPES
            ]
            return existing + candidate
        if method == "DELETE" and request_path == path:
            return None
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(
        module, "fetch_and_validate_required_workflows",
        lambda: {"status": "VERIFIED", "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS)},
    )
    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda _path: None)
    with pytest.raises(RuntimeError, match="VERIFIED_ABSENT"):
        module.create_and_verify_ruleset({"id": 123}, sha)
    assert ("PUT", path, module.policy(enforcement="active")) in calls
    assert any(method == "DELETE" and request_path == path for method, request_path, _ in calls)

def test_ruleset_readback_failure_triggers_delete_rollback(monkeypatch):
    sha = "a" * 40
    calls = []

    def fake_gh(method, path, data=None):
        calls.append((method, path))
        if method == "GET" and path.endswith("/rulesets/123"):
            return {"id": 123, "enforcement": "disabled"}
        if method == "GET" and path.endswith("/rules/branches/main"):
            return []
        if method == "DELETE":
            return None
        raise AssertionError((method, path))

    monkeypatch.setattr(
        module, "fetch_and_validate_required_workflows",
        lambda: {"status": "VERIFIED", "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS)},
    )
    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda _path: None)
    with pytest.raises(RuntimeError, match="VERIFIED_ABSENT"):
        module.create_and_verify_ruleset({"id": 123}, sha)
    assert ("DELETE", f"repos/{module.REPO}/rulesets/123") in calls


def test_rollback_ruleset_requires_absence_readback_after_delete(monkeypatch):
    path = f"repos/{module.REPO}/rulesets/123"
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "DELETE":
            return None
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda request_path: None)
    result = module.rollback_ruleset(path, "a" * 40)

    assert result == {"status": "VERIFIED_ABSENT", "method": "DELETE_READBACK"}
    assert calls == [("DELETE", path, None)]


def test_rollback_ruleset_disables_candidate_if_successful_delete_readback_still_exists(monkeypatch):
    path = f"repos/{module.REPO}/rulesets/123"
    sha = "a" * 40
    active = {**module.policy(enforcement="active"), "id": 123}
    disabled = {**module.policy(enforcement="disabled"), "id": 123}
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "DELETE":
            return None
        if method == "PUT":
            assert request_path == path
            assert data == module.policy(enforcement="disabled")
            return disabled
        if method == "GET":
            assert request_path == path
            return disabled
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda request_path: active)
    monkeypatch.setattr(
        module,
        "verify_disabled_ruleset",
        lambda detail, expected_sha: {"status": "VERIFIED_DISABLED", "sha": expected_sha},
    )

    result = module.rollback_ruleset(path, sha)

    assert result == {
        "status": "VERIFIED_DISABLED",
        "method": "PUT_DISABLED_AFTER_READBACK",
        "proof": {"status": "VERIFIED_DISABLED", "sha": sha},
    }
    assert [method for method, _, _ in calls] == ["DELETE", "PUT", "GET"]


def test_ruleset_readback_reports_uncertain_state_when_delete_and_disable_fallback_fail(monkeypatch):
    sha = "a" * 40
    path = f"repos/{module.REPO}/rulesets/123"
    disabled = {**module.policy(enforcement="disabled"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active_bad = {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active_bad["rules"] = [rule for rule in active_bad["rules"] if rule["type"] != "required_signatures"]
    detail_reads = {"count": 0}

    def fake_gh(method, request_path, data=None):
        if method == "GET" and request_path == f"repos/{module.REPO}/branches/main":
            return {"name": "main", "commit": {"sha": sha}}
        if method == "GET" and request_path == path:
            detail_reads["count"] += 1
            return disabled if detail_reads["count"] == 1 else active_bad
        if method == "PUT":
            raise RuntimeError("permission denied")
        if method == "GET" and request_path.endswith("/rules/branches/main"):
            return []
        if method == "DELETE":
            raise RuntimeError("permission denied")
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(
        module, "fetch_and_validate_required_workflows",
        lambda: {"status": "VERIFIED", "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS)},
    )
    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda _path: active_bad)
    with pytest.raises(RuntimeError, match="may remain active"):
        module.create_and_verify_ruleset({"id": 123}, sha)


def test_ruleset_readback_forces_disabled_when_delete_rollback_fails(monkeypatch):
    sha = "a" * 40
    path = f"repos/{module.REPO}/rulesets/123"
    disabled = {**module.policy(enforcement="disabled"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active_bad = {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active_bad["rules"] = [rule for rule in active_bad["rules"] if rule["type"] != "required_signatures"]
    detail_reads = {"count": 0}
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "GET" and request_path == f"repos/{module.REPO}/branches/main":
            return {"name": "main", "commit": {"sha": sha}}
        if method == "GET" and request_path == path:
            detail_reads["count"] += 1
            if detail_reads["count"] == 1:
                return disabled
            if detail_reads["count"] == 2:
                return active_bad
            return disabled
        if method == "PUT" and request_path == path:
            if data["enforcement"] == "active":
                return active_bad
            assert data == module.policy(enforcement="disabled")
            return disabled
        if method == "GET" and request_path == f"repos/{module.REPO}/rules/branches/main":
            existing = [
                {"type": "deletion", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
                {"type": "non_fast_forward", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
            ]
            candidate = [
                {**rule, "ruleset_id": 123, "ruleset_source_type": "Repository", "ruleset_source": module.REPO}
                for rule in module.policy()["rules"]
                if rule["type"] not in module.EXISTING_BASELINE_RULE_TYPES
            ]
            return existing + candidate
        if method == "DELETE":
            raise RuntimeError("transient delete failure")
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(
        module, "fetch_and_validate_required_workflows",
        lambda: {"status": "VERIFIED", "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS)},
    )
    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda _path: active_bad)
    with pytest.raises(RuntimeError, match="VERIFIED_DISABLED"):
        module.create_and_verify_ruleset({"id": 123}, sha)
    assert ("PUT", path, module.policy(enforcement="disabled")) in calls






def test_ruleset_activation_rolls_back_if_main_moves_during_activation(monkeypatch):
    sha = "a" * 40
    path = f"repos/{module.REPO}/rulesets/123"
    disabled = {**module.policy(enforcement="disabled"), "id": 123, "source_type": "Repository", "source": module.REPO}
    active = {**module.policy(enforcement="active"), "id": 123, "source_type": "Repository", "source": module.REPO}
    branch_reads = {"count": 0}
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "GET" and request_path == f"repos/{module.REPO}/branches/main":
            branch_reads["count"] += 1
            observed_sha = sha if branch_reads["count"] == 1 else "b" * 40
            return {"name": "main", "commit": {"sha": observed_sha}}
        if method == "GET" and request_path == path:
            detail_reads = sum(1 for m, p, _ in calls if m == "GET" and p == path)
            return disabled if detail_reads == 1 else active
        if method == "PUT" and request_path == path:
            assert data == module.policy(enforcement="active")
            return active
        if method == "GET" and request_path == f"repos/{module.REPO}/rules/branches/main":
            existing = [
                {"type": "deletion", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
                {"type": "non_fast_forward", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
            ]
            candidate = [
                {**rule, "ruleset_id": 123, "ruleset_source_type": "Repository", "ruleset_source": module.REPO}
                for rule in module.policy()["rules"]
                if rule["type"] not in module.EXISTING_BASELINE_RULE_TYPES
            ]
            return existing + candidate
        if method == "DELETE" and request_path == path:
            return None
        raise AssertionError((method, request_path, data))

    monkeypatch.setattr(
        module, "fetch_and_validate_required_workflows",
        lambda: {"status": "VERIFIED", "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS)},
    )
    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "gh_optional_404", lambda _path: None)
    with pytest.raises(RuntimeError, match="rollback result=VERIFIED_ABSENT"):
        module.create_and_verify_ruleset({"id": 123}, sha)
    assert branch_reads["count"] == 2
    assert any(method == "PUT" and data == module.policy(enforcement="active") for method, _, data in calls)
    assert any(method == "DELETE" and request_path == path for method, request_path, _ in calls)


def test_candidate_reviews_require_current_head_approval_from_independent_codeowner():
    owners = """
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it @krzys167-crypto
"""
    pull_requests = {}
    reviews = {}
    for number in module.REQUIRED_MERGED_PULL_REQUESTS:
        head = str(number % 10) * 40
        author = "krzys167-crypto" if number in {368, 373, 374} else "krzysztofcieciwa07-ship-it"
        reviewer = "krzysztofcieciwa07-ship-it" if author == "krzys167-crypto" else "krzys167-crypto"
        pull_requests[str(number)] = {
            "head": {"sha": head},
            "user": {"login": author},
        }
        reviews[str(number)] = [{
            "id": 1000 + number,
            "state": "APPROVED",
            "submitted_at": "2026-12-13T06:00:00Z",
            "commit_id": head,
            "user": {"login": reviewer},
        }]
    result = module.validate_candidate_reviews(pull_requests, reviews, owners)
    assert result["status"] == "VERIFIED"
    assert result["approved_pull_requests"] == list(module.REQUIRED_MERGED_PULL_REQUESTS)


def test_candidate_reviews_reject_stale_or_self_approval():
    owners = """
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it @krzys167-crypto
"""
    pull_requests = {}
    reviews = {}
    for number in module.REQUIRED_MERGED_PULL_REQUESTS:
        head = str(number % 10) * 40
        author = "krzys167-crypto" if number in {368, 373, 374} else "krzysztofcieciwa07-ship-it"
        pull_requests[str(number)] = {
            "head": {"sha": head},
            "user": {"login": author},
        }
        reviews[str(number)] = [{
            "id": 2000 + number,
            "state": "APPROVED",
            "submitted_at": "2026-12-13T06:00:00Z",
            "commit_id": head[:-1] + "f",
            "user": {"login": author},
        }]
    with pytest.raises(RuntimeError, match="current-head CODEOWNER approvals"):
        module.validate_candidate_reviews(pull_requests, reviews, owners)


def test_existing_ruleset_inventory_accepts_only_security_baseline():
    summary = [{
        "id": module.EXISTING_BASELINE_RULESET_ID,
        "name": module.EXISTING_BASELINE_RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
    }]
    detail = {
        "id": module.EXISTING_BASELINE_RULESET_ID,
        "name": module.EXISTING_BASELINE_RULESET_NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": [], "exclude": []}},
        "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}],
    }
    result = module.validate_existing_rulesets(summary, {str(module.EXISTING_BASELINE_RULESET_ID): detail})
    assert result["status"] == "VERIFIED"
    assert result["bypass_actors"] == []


def test_existing_ruleset_inventory_rejects_unknown_active_rule_set():
    summary = [
        {"id": module.EXISTING_BASELINE_RULESET_ID, "name": module.EXISTING_BASELINE_RULESET_NAME, "target": "branch", "enforcement": "active"},
        {"id": 999, "name": "unexpected", "target": "branch", "enforcement": "active"},
    ]
    detail = {
        "id": module.EXISTING_BASELINE_RULESET_ID,
        "name": module.EXISTING_BASELINE_RULESET_NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": [], "exclude": []}},
        "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}],
    }
    with pytest.raises(RuntimeError, match="inventory differs"):
        module.validate_existing_rulesets(summary, {str(module.EXISTING_BASELINE_RULESET_ID): detail})


def test_existing_ruleset_inventory_rejects_bypass_or_extra_rule():
    summary = [{"id": module.EXISTING_BASELINE_RULESET_ID, "name": module.EXISTING_BASELINE_RULESET_NAME, "target": "branch", "enforcement": "active"}]
    detail = {
        "id": module.EXISTING_BASELINE_RULESET_ID,
        "name": module.EXISTING_BASELINE_RULESET_NAME,
        "target": "branch",
        "source_type": "Repository",
        "source": module.REPO,
        "enforcement": "active",
        "bypass_actors": [{"actor_type": "RepositoryRole", "bypass_mode": "always"}],
        "conditions": {"ref_name": {"include": [], "exclude": []}},
        "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "pull_request"}],
    }
    with pytest.raises(RuntimeError, match="identity, scope or bypass"):
        module.validate_existing_rulesets(summary, {str(module.EXISTING_BASELINE_RULESET_ID): detail})


def test_effective_rules_baseline_requires_exact_known_source_rules():
    good = [
        {"type": "deletion", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
        {"type": "non_fast_forward", "ruleset_id": module.EXISTING_BASELINE_RULESET_ID, "ruleset_source_type": "Repository", "ruleset_source": module.REPO},
    ]
    assert module.validate_effective_ruleset_baseline(good)["status"] == "VERIFIED"
    with pytest.raises(RuntimeError, match="differ from"):
        module.validate_effective_ruleset_baseline(good + [{"type": "update", "ruleset_id": 88, "ruleset_source_type": "Organization", "ruleset_source": "example"}])


def test_gh_optional_404_only_treats_http_404_as_absence(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="gh: HTTP 404: Not Found",
        ),
    )
    assert module.gh_optional_404(f"repos/{module.REPO}/branches/main/protection") is None


def test_gh_optional_404_does_not_confuse_permission_denial_with_absence(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="gh: HTTP 403: Resource not accessible by integration",
        ),
    )
    with pytest.raises(RuntimeError, match="not proof of absence"):
        module.gh_optional_404(f"repos/{module.REPO}/branches/main/protection")


def test_classic_branch_protection_preflight_requires_confirmed_absence():
    assert module.validate_classic_branch_protection(None)["status"] == "VERIFIED_ABSENT"
    with pytest.raises(RuntimeError, match="classic main branch protection exists"):
        module.validate_classic_branch_protection({"required_status_checks": {}, "enforce_admins": True})



def test_new_candidate_does_not_duplicate_existing_deletion_or_force_push_rules():
    candidate = {rule["type"] for rule in module.policy()["rules"]}
    baseline = module.EXISTING_BASELINE_RULE_TYPES
    assert candidate == module.CANDIDATE_RULE_TYPES
    assert not candidate & baseline
    assert module.REQUIRED_EFFECTIVE_RULE_TYPES == candidate | baseline



def test_candidate_reviews_reject_approval_superseded_by_newer_changes_requested():
    owners = """
* @krzysztofcieciwa07-ship-it @krzys167-crypto
/.github/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/scripts/ @krzysztofcieciwa07-ship-it @krzys167-crypto
/app/ @krzysztofcieciwa07-ship-it @krzys167-crypto
"""
    pull_requests = {}
    reviews = {}
    for number in module.REQUIRED_MERGED_PULL_REQUESTS:
        head = str(number % 10) * 40
        author = "krzys167-crypto" if number in {368, 373, 374} else "krzysztofcieciwa07-ship-it"
        reviewer = "krzysztofcieciwa07-ship-it" if author == "krzys167-crypto" else "krzys167-crypto"
        pull_requests[str(number)] = {"head": {"sha": head}, "user": {"login": author}}
        reviews[str(number)] = [
            {
                "id": 3000 + number,
                "state": "APPROVED",
                "submitted_at": "2026-12-13T06:00:00Z",
                "commit_id": head,
                "user": {"login": reviewer},
            },
            {
                "id": 4000 + number,
                "state": "CHANGES_REQUESTED",
                "submitted_at": "2026-12-13T06:01:00Z",
                "commit_id": head,
                "user": {"login": reviewer},
            },
        ]
    with pytest.raises(RuntimeError, match="current-head CODEOWNER approvals"):
        module.validate_candidate_reviews(pull_requests, reviews, owners)


def test_fetch_all_pull_request_reviews_paginates_until_short_page(monkeypatch):
    calls = []

    def fake_gh(method, path):
        calls.append((method, path))
        if path.endswith("page=1"):
            return [{"id": number, "state": "COMMENTED"} for number in range(1, 101)]
        if path.endswith("page=2"):
            return [{"id": 101, "state": "APPROVED"}]
        raise AssertionError(path)

    monkeypatch.setattr(module, "gh", fake_gh)
    result = module.fetch_all_pull_request_reviews(368)
    assert len(result) == 101
    assert [path.rsplit("page=", 1)[1] for _, path in calls] == ["1", "2"]


def test_fetch_all_pull_request_reviews_accepts_exactly_1000_after_empty_sentinel_page(monkeypatch):
    calls = []

    def fake_gh(method, path):
        calls.append(path)
        page = int(path.rsplit("page=", 1)[1])
        return [{"id": (page - 1) * 100 + index, "state": "COMMENTED"} for index in range(100)] if page <= 10 else []

    monkeypatch.setattr(module, "gh", fake_gh)
    result = module.fetch_all_pull_request_reviews(368)
    assert len(result) == 1000
    assert len(calls) == 11
    assert calls[-1].endswith("page=11")


def test_fetch_all_pull_request_reviews_fails_closed_after_1000_entries(monkeypatch):
    def fake_gh(method, path):
        page = int(path.rsplit("page=", 1)[1])
        return [{"id": (page - 1) * 100 + index, "state": "COMMENTED"} for index in range(100)]

    monkeypatch.setattr(module, "gh", fake_gh)
    with pytest.raises(RuntimeError, match="exceeds the bounded 1000-entry"):
        module.fetch_all_pull_request_reviews(368)



def _active_workflow_payload(filename):
    return {
        "id": 1000 + module.REQUIRED_ACTIVE_WORKFLOWS.index(filename),
        "path": ".github/workflows/" + filename,
        "state": "active",
    }


def test_required_workflow_preflight_accepts_all_active_workflows():
    observed = {
        filename: _active_workflow_payload(filename)
        for filename in module.REQUIRED_ACTIVE_WORKFLOWS
    }
    result = module.validate_required_workflows(observed)
    assert result == {
        "status": "VERIFIED",
        "active_workflows": list(module.REQUIRED_ACTIVE_WORKFLOWS),
    }


def test_required_workflow_preflight_blocks_manually_disabled_human_gate():
    observed = {
        filename: _active_workflow_payload(filename)
        for filename in module.REQUIRED_ACTIVE_WORKFLOWS
    }
    observed["human-gate-approval.yml"]["state"] = "disabled_manually"
    with pytest.raises(RuntimeError, match="human-gate-approval.yml"):
        module.validate_required_workflows(observed)


def test_required_workflow_preflight_blocks_missing_or_mismatched_workflow():
    observed = {
        filename: _active_workflow_payload(filename)
        for filename in module.REQUIRED_ACTIVE_WORKFLOWS
    }
    observed.pop("agent-worker-isolation.yml")
    with pytest.raises(RuntimeError, match="agent-worker-isolation.yml"):
        module.validate_required_workflows(observed)
    observed = {
        filename: _active_workflow_payload(filename)
        for filename in module.REQUIRED_ACTIVE_WORKFLOWS
    }
    observed["human-gate-approval.yml"]["path"] = ".github/workflows/unrelated.yml"
    with pytest.raises(RuntimeError, match="human-gate-approval.yml"):
        module.validate_required_workflows(observed)


def test_ruleset_activation_rolls_back_when_human_gate_workflow_is_disabled(monkeypatch):
    sha = "a" * 40
    path = f"repos/{module.REPO}/rulesets/123"
    disabled = {
        **module.policy(enforcement="disabled"),
        "id": 123,
        "source_type": "Repository",
        "source": module.REPO,
    }
    calls = []

    def fake_gh(method, request_path, data=None):
        calls.append((method, request_path, data))
        if method == "GET" and request_path == f"repos/{module.REPO}/branches/main":
            return {"name": "main", "commit": {"sha": sha}}
        if method == "GET" and request_path == path:
            return disabled
        raise AssertionError((method, request_path, data))

    def disabled_workflows():
        observed = {
            filename: _active_workflow_payload(filename)
            for filename in module.REQUIRED_ACTIVE_WORKFLOWS
        }
        observed["human-gate-approval.yml"]["state"] = "disabled_manually"
        return module.validate_required_workflows(observed)

    monkeypatch.setattr(module, "gh", fake_gh)
    monkeypatch.setattr(module, "fetch_and_validate_required_workflows", disabled_workflows)
    monkeypatch.setattr(module, "gh_optional_404", lambda _path: None)
    with pytest.raises(RuntimeError, match="VERIFIED_ABSENT"):
        module.create_and_verify_ruleset({"id": 123}, sha)

    assert not any(
        method == "PUT" and data == module.policy(enforcement="active")
        for method, _path, data in calls
    )
    assert any(method == "DELETE" and request_path == path
               for method, request_path, _data in calls)
