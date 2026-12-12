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
    assert "human-gate-approval" in module.CHECKS
    assert "human-gate-policy-tests" in module.CHECKS
    assert "final-production" in module.CHECKS
    assert "release-attestation" in module.CHECKS
    assert "finalize-production-evidence" in module.CHECKS
    assert review["dismiss_stale_reviews_on_push"]
    assert review["require_last_push_approval"]
    assert review["required_review_thread_resolution"]

    checks = rules["required_status_checks"]["parameters"]
    assert checks["strict_required_status_checks_policy"]
    entries = checks["required_status_checks"]
    assert len(entries) == len(module.CHECKS)
    assert {entry["context"] for entry in entries} == set(module.CHECKS)
    assert all(
        entry["integration_id"] == module.GITHUB_ACTIONS_INTEGRATION_ID
        for entry in entries
    )
    assert "CodeQL" not in {entry["context"] for entry in entries}
    assert "CodeQL / actions" in {entry["context"] for entry in entries}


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
    assert "context.eventName === \"push\"" in workflow
    assert "HUMAN_GATE_GOVERNANCE_TOKEN=VERIFIED_FOR_COLLABORATOR_PERMISSION_READ" in workflow
    assert "HUMAN_GATE_GOVERNANCE_COLLABORATOR_READ_UNAVAILABLE" in workflow
    job = workflow.split("jobs:", 1)[1]
    assert "    name: human-gate-approval" in job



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


def test_never_mutates_without_explicit_apply(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["apply_main_ruleset.py"])
    monkeypatch.setattr(
        module,
        "apply",
        lambda: (_ for _ in ()).throw(AssertionError("MUTATION")),
    )
    assert module.main() == 0
    assert '"status": "DRY_RUN_ONLY"' in capsys.readouterr().out

def test_policy_uses_exact_current_main_matrix_job_context_names():
    assert "real_ollama_flow / nina-igor-ollama-full-flow" in module.CHECKS
    assert "real_ollama_flow / pr2-focused-tests" in module.CHECKS
    assert "nina-igor-ollama-full-flow" not in module.CHECKS
    assert "pr2-focused-tests" not in module.CHECKS


def test_verify_ruleset_rejects_missing_stored_or_effective_codeowner_review():
    policy = module.policy()
    sha = "a" * 40
    detail = {
        "id": 123,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": copy.deepcopy(policy["conditions"]),
        "rules": copy.deepcopy(policy["rules"]),
    }
    effective = copy.deepcopy(policy["rules"])
    assert module.verify_ruleset(detail, effective, sha)["status"] == "VERIFIED"

    stored_without_codeowner = copy.deepcopy(detail)
    stored_review = next(
        item for item in stored_without_codeowner["rules"]
        if item["type"] == "pull_request"
    )
    stored_review["parameters"]["require_code_owner_review"] = False
    with pytest.raises(RuntimeError, match="CODEOWNER"):
        module.verify_ruleset(stored_without_codeowner, effective, sha)

    effective_without_codeowner = copy.deepcopy(effective)
    effective_review = next(
        item for item in effective_without_codeowner
        if item["type"] == "pull_request"
    )
    effective_review["parameters"]["require_code_owner_review"] = False
    with pytest.raises(RuntimeError, match="CODEOWNER"):
        module.verify_ruleset(detail, effective_without_codeowner, sha)


def test_check_preflight_rejects_newer_in_progress_duplicate_even_if_old_success_exists():
    sha = "a" * 40
    payload = [_check(name, sha) for name in module.CHECKS]
    newer = _check(module.CHECKS[0], sha)
    newer.update({
        "status": "in_progress",
        "conclusion": None,
        "completed_at": None,
        "started_at": "2026-11-05T06:02:00Z",
        "id": 999,
    })
    payload.append(newer)

    with pytest.raises(RuntimeError, match="blocked"):
        module.validate_check_runs({"check_runs": payload}, sha)
