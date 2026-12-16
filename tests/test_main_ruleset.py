"""Regression contract for the GitHub main protection handoff."""
import copy
import importlib.util
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parents[1] / "scripts" / "apply_main_ruleset.py"
spec = importlib.util.spec_from_file_location("main_ruleset", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_policy_is_active_nobypass_main_only():
    p = module.policy()
    assert p["target"] == "branch"
    assert p["enforcement"] == "active"
    assert p["bypass_actors"] == []
    assert p["conditions"]["ref_name"] == {
        "include": ["refs/heads/main"],
        "exclude": [],
    }
    assert {
        "required_signatures", "pull_request", "required_status_checks",
        "non_fast_forward", "deletion",
    } <= {rule["type"] for rule in p["rules"]}


def test_policy_requires_exact_verified_check_contexts_from_actions_app():
    rules = {rule["type"]: rule for rule in module.policy()["rules"]}
    review = rules["pull_request"]["parameters"]
    assert review["required_approving_review_count"] == 1
    assert review["require_code_owner_review"] is True
    assert review["dismiss_stale_reviews_on_push"]
    assert review["require_last_push_approval"]
    assert review["required_review_thread_resolution"]

    checks = rules["required_status_checks"]["parameters"]
    assert checks["strict_required_status_checks_policy"]
    entries = checks["required_status_checks"]
    assert module.CHECKS == ("final-production",)
    assert len(entries) == len(module.CHECKS)
    assert {entry["context"] for entry in entries} == set(module.CHECKS)
    assert all(
        entry["integration_id"] == module.GITHUB_ACTIONS_INTEGRATION_ID
        for entry in entries
    )


def _check(context, sha, conclusion="success", app_id=None):
    return {
        "name": context,
        "head_sha": sha,
        "status": "completed",
        "conclusion": conclusion,
        "app": {"id": app_id if app_id is not None else module.GITHUB_ACTIONS_INTEGRATION_ID},
        "started_at": "2026-11-05T05:59:00Z",
        "completed_at": "2026-11-05T06:00:00Z",
        "id": 1,
    }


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


def test_check_preflight_rejects_newer_in_progress_run_over_older_success():
    sha = "a" * 40
    payload = [_check(name, sha) for name in module.CHECKS]
    payload.append({
        **_check(module.CHECKS[0], sha),
        "status": "in_progress",
        "conclusion": None,
        "started_at": "2026-11-05T06:01:00Z",
        "completed_at": None,
        "id": 2,
    })
    with pytest.raises(RuntimeError, match="blocked"):
        module.validate_check_runs({"check_runs": payload}, sha)


def _workflow_run(
    sha,
    *,
    status="completed",
    conclusion="success",
    event="push",
    head_branch="main",
    started_at="2026-11-05T06:00:00Z",
    run_id=1,
    name=None,
    path=None,
):
    return {
        "name": name or module.FINAL_WORKFLOW_NAME,
        "path": path or module.FINAL_WORKFLOW_PATH,
        "head_sha": sha,
        "head_branch": head_branch,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "run_started_at": started_at,
        "created_at": started_at,
        "id": run_id,
    }


def test_workflow_preflight_accepts_successful_exact_sha_main_push():
    sha = "a" * 40
    payload = {"workflow_runs": [_workflow_run(sha)]}
    result = module.validate_workflow_runs(payload, sha)
    assert result == {
        "sha": sha,
        "workflow_run_id": 1,
        "status": "completed",
        "conclusion": "success",
    }


def test_workflow_preflight_rejects_failed_overall_workflow_even_if_job_check_passed():
    sha = "a" * 40
    payload = {
        "workflow_runs": [
            _workflow_run(sha, status="completed", conclusion="failure")
        ]
    }
    with pytest.raises(RuntimeError, match="not successful"):
        module.validate_workflow_runs(payload, sha)


def test_workflow_preflight_rejects_pull_request_run_for_main_activation():
    sha = "a" * 40
    payload = {
        "workflow_runs": [
            _workflow_run(sha, event="pull_request", conclusion="success")
        ]
    }
    with pytest.raises(RuntimeError, match="missing"):
        module.validate_workflow_runs(payload, sha)


def test_workflow_preflight_rejects_newer_in_progress_run_over_older_success():
    sha = "a" * 40
    payload = {
        "workflow_runs": [
            _workflow_run(sha, started_at="2026-11-05T06:00:00Z", run_id=1),
            _workflow_run(
                sha,
                status="in_progress",
                conclusion=None,
                started_at="2026-11-05T06:01:00Z",
                run_id=2,
            ),
        ]
    }
    with pytest.raises(RuntimeError, match="not successful"):
        module.validate_workflow_runs(payload, sha)


def test_workflow_preflight_rejects_wrong_sha_or_workflow_identity():
    sha = "a" * 40
    wrong_sha = _workflow_run("b" * 40)
    wrong_path = _workflow_run(sha, path=".github/workflows/other.yml")
    payload = {"workflow_runs": [wrong_sha, wrong_path]}
    with pytest.raises(RuntimeError, match="missing"):
        module.validate_workflow_runs(payload, sha)


def test_never_mutates_without_explicit_apply(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["apply_main_ruleset.py"])
    monkeypatch.setattr(
        module,
        "apply",
        lambda: (_ for _ in ()).throw(AssertionError("MUTATION")),
    )
    assert module.main() == 0
    assert '"status": "DRY_RUN_ONLY"' in capsys.readouterr().out

def test_policy_uses_exact_source_umbrella_check():
    # final-production itself verifies all required evidence producer workflows
    # on the exact source SHA and matching push/pull_request event.
    assert module.CHECKS == ("final-production",)


def _ruleset_payload(code_owner_review=True):
    policy = module.policy()
    rules = [dict(rule) for rule in policy["rules"]]
    for rule in rules:
        if rule["type"] == "pull_request":
            rule["parameters"] = dict(rule["parameters"])
            rule["parameters"]["require_code_owner_review"] = code_owner_review
    checks = {
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": module.required_check_entries(),
        },
    }
    effective = copy.deepcopy(rules)
    return (
        {
            "id": 123,
            "target": "branch",
            "enforcement": "active",
            "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
            "rules": rules,
        },
        effective,
    )


def test_verify_ruleset_requires_codeowners_in_stored_and_effective_policy():
    detail, effective = _ruleset_payload()
    proof = module.verify_ruleset(detail, effective, "a" * 40)
    assert proof["status"] == "VERIFIED"

    detail_bad, effective_bad = _ruleset_payload(code_owner_review=False)
    with pytest.raises(RuntimeError, match="require_code_owner_review"):
        module.verify_ruleset(detail_bad, effective, "a" * 40)

    detail_bad, effective_bad = _ruleset_payload()
    for rule in effective_bad:
        if rule["type"] == "pull_request":
            rule["parameters"]["require_code_owner_review"] = False
    with pytest.raises(RuntimeError, match="require_code_owner_review"):
        module.verify_ruleset(detail_bad, effective_bad, "a" * 40)


def test_codeowners_requires_non_owner_write_enabled_owner_for_every_sensitive_scope():
    lines = [
        "* @krzysztofcieciwa07-ship-it @reviewer",
        "/.github/ @krzysztofcieciwa07-ship-it @reviewer",
        "/scripts/ @krzysztofcieciwa07-ship-it @reviewer",
        "/app/ @krzysztofcieciwa07-ship-it @reviewer",
    ]
    proof = module.validate_codeowners("\n".join(lines), lambda login: "write")
    assert set(proof) == set(module.CODEOWNER_SCOPES)
    assert all(entry["login"] == "reviewer" for owners in proof.values() for entry in owners)


def test_codeowners_rejects_owner_only_mapping():
    current = "\n".join(
        f"{scope} @{module.OWNER_LOGIN}" for scope in module.CODEOWNER_SCOPES
    )
    with pytest.raises(RuntimeError, match="only to the repository owner"):
        module.validate_codeowners(current, lambda login: "admin")


def test_codeowners_rejects_read_only_or_missing_collaborator_permission():
    candidate = "\n".join(
        f"{scope} @{module.OWNER_LOGIN} @reviewer" for scope in module.CODEOWNER_SCOPES
    )
    with pytest.raises(RuntimeError, match="no non-owner collaborator with write permission"):
        module.validate_codeowners(candidate, lambda login: "read")


def test_codeowners_rejects_missing_sensitive_scope():
    current = "\n".join(
        f"{scope} @{module.OWNER_LOGIN} @reviewer"
        for scope in module.CODEOWNER_SCOPES[:-1]
    )
    with pytest.raises(RuntimeError, match="lacks explicit ownership"):
        module.validate_codeowners(current, lambda login: "write")


def test_codeowners_rejects_unverified_specific_override():
    current = "\n".join(
        f"{scope} @{module.OWNER_LOGIN} @reviewer"
        for scope in module.CODEOWNER_SCOPES
    )
    current += "\n/scripts/private.py @" + module.OWNER_LOGIN
    with pytest.raises(RuntimeError, match="unsupported ownership pattern"):
        module.validate_codeowners(current, lambda login: "write")


def test_gh_paginated_reads_all_pages(monkeypatch):
    first = {"check_runs": [{"id": i} for i in range(100)]}
    second = {"check_runs": [{"id": i} for i in range(100, 129)]}
    responses = [first, second]
    paths = []

    def fake_gh(method, path, data=None):
        assert method == "GET"
        paths.append(path)
        return responses.pop(0)

    monkeypatch.setattr(module, "gh", fake_gh)
    result = module.gh_paginated("repos/example/commits/main/check-runs", "check_runs")
    assert len(result["check_runs"]) == 129
    assert paths == [
        "repos/example/commits/main/check-runs?per_page=100&page=1",
        "repos/example/commits/main/check-runs?per_page=100&page=2",
    ]
