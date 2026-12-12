import uuid

from fastapi.testclient import TestClient

import app.main as main_module
from sqlalchemy.exc import SQLAlchemyError
from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal, append_evidence_atomic
from app.main import app
from app.models import ApiKey, EvidenceRecord, Tenant


def test_live_cockpit_is_served_by_the_api_origin():
    response = TestClient(app).get("/cockpit")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert "Live Intelligence Cockpit" in response.text
    assert "API-ONLY" in response.text
    assert "MOCK FALLBACK DISABLED" in response.text
    assert "POST /nina-run" in response.text
    assert "GET /cockpit/telemetry" in response.text
    assert "localStorage" not in response.text
    assert "sessionStorage" not in response.text
    assert "DEMO FALLBACK" not in response.text
    csp = response.headers.get("content-security-policy", "")
    assert "connect-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp


def test_cockpit_telemetry_requires_tenant_authentication():
    response = TestClient(app).get("/cockpit/telemetry")
    assert response.status_code == 401
    assert "no-store" in response.headers.get("cache-control", "")
    assert response.json()["detail"] == "missing API key"


def _seed_tenant(api_key):
    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="cockpit-telemetry-test"))
        db.add(ApiKey(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            key_hash=api_key_fingerprint(api_key),
        ))
        db.commit()
    return tenant_id


def test_cockpit_telemetry_summarizes_verified_evidence_without_live_claims(monkeypatch):
    api_key = "cockpit-telemetry-" + uuid.uuid4().hex
    tenant_id = _seed_tenant(api_key)
    run_id = str(uuid.uuid4())
    source_commit = "a" * 40
    monkeypatch.setattr(main_module, "runtime_source_commit", lambda: source_commit)
    append_evidence_atomic(tenant_id, "execution.run.start", {
        "run_id": run_id,
        "task_digest": "b" * 64,
        "source_commit": source_commit,
    })

    roles = (
        "codeact", "react", "agentic_rag",
        "mcp_tool_use", "self_reflection", "multi_agent",
    )
    for role in roles:
        append_evidence_atomic(tenant_id, "agent." + role, {
            "run_id": run_id,
            "agent": role,
            "status": "VERIFIED",
            "provider": "local",
            "model": "deterministic-runtime-v1",
            "invocation_type": "local_deterministic_model",
            "commit": source_commit,
        })
    append_evidence_atomic(tenant_id, "execution.run.end", {
        "run_id": run_id,
        "status": "COMPLETED",
        "completed_agent_count": 6,
    })
    append_evidence_atomic(tenant_id, "provenance.runtime", {
        "run_id": run_id,
        "commit": source_commit,
        "provider": "local",
        "model": "deterministic-runtime-v1",
        "invocation_type": "local_deterministic_model",
    })

    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200, response.text
    assert "no-store" in response.headers.get("cache-control", "")
    result = response.json()
    assert result["chain_integrity"] == "VERIFIED"
    assert result["telemetry_available"] is True
    assert result["agent_evidence_count"] == 6
    assert result["run_count"] == 1
    assert result["complete_six_role_run_count"] == 1
    assert result["verified_six_role_run_count"] == 1
    assert result["execution_lifecycle"] == {
        "start_records": 1,
        "end_records": 1,
        "error_records": 0,
        "runs_with_ordered_start_and_end": 1,
        "completed_runs": 1,
        "failed_runs": 0,
        "runs_missing_terminal": 0,
    }
    assert result["role_coverage"]["expected"] == 6
    assert result["role_coverage"]["observed"] == 6
    assert result["source_commits"] == [{
        "commit": source_commit, "record_count": 8, "matches_runtime": True,
    }]
    assert result["runtime_profiles"] == [{
        "provider": "local",
        "model": "deterministic-runtime-v1",
        "invocation_type": "local_deterministic_model",
        "record_count": 1,
    }]
    assert result["activity_state"] == "HISTORICAL_EVIDENCE_ONLY"
    assert result["timestamps_available"] is False
    assert run_id not in response.text


def test_cockpit_telemetry_is_tenant_scoped():
    owner_key = "cockpit-owner-" + uuid.uuid4().hex
    other_key = "cockpit-other-" + uuid.uuid4().hex
    owner_tenant = _seed_tenant(owner_key)
    other_tenant = _seed_tenant(other_key)
    append_evidence_atomic(other_tenant, "agent.codeact", {
        "run_id": "private-other-tenant-run",
        "agent": "codeact",
        "status": "VERIFIED",
    })

    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": owner_key},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["chain_integrity"] == "EMPTY"
    assert result["agent_evidence_count"] == 0
    assert result["run_count"] == 0
    assert "private-other-tenant-run" not in response.text
    assert str(owner_tenant) not in response.text


def test_cockpit_telemetry_fails_closed_when_chain_integrity_is_broken(monkeypatch):
    api_key = "cockpit-tampered-" + uuid.uuid4().hex
    tenant_id = _seed_tenant(api_key)
    append_evidence_atomic(tenant_id, "agent.codeact", {
        "run_id": "tampered-run",
        "agent": "codeact",
        "status": "VERIFIED",
    })
    monkeypatch.setattr(main_module, "verify_chain", lambda _chain: (False, "record hash mismatch"))

    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 409
    assert "no-store" in response.headers.get("cache-control", "")
    assert response.json()["detail"] == "tenant evidence chain integrity check failed"
    assert "tampered-run" not in response.text


def test_cockpit_telemetry_does_not_return_partial_data_above_verification_limit(monkeypatch):
    api_key = "cockpit-limit-" + uuid.uuid4().hex
    tenant_id = _seed_tenant(api_key)
    append_evidence_atomic(tenant_id, "agent.codeact", {"run_id": "limit-run", "agent": "codeact"})
    append_evidence_atomic(tenant_id, "agent.react", {"run_id": "limit-run", "agent": "react"})
    monkeypatch.setattr(main_module, "COCKPIT_TELEMETRY_MAX_RECORDS", 1)

    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["chain_integrity"] == "NOT_VERIFIED"
    assert result["reason"] == "verification_limit_exceeded"
    assert result["telemetry_available"] is False
    assert result["agent_evidence_count"] is None
    assert result["run_count"] is None



def test_cockpit_telemetry_counts_failure_without_terminal_record():
    api_key = "cockpit-missing-terminal-" + uuid.uuid4().hex
    tenant_id = _seed_tenant(api_key)
    run_id = str(uuid.uuid4())

    append_evidence_atomic(tenant_id, "execution.run.start", {
        "run_id": run_id,
        "task_digest": "c" * 64,
        "source_commit": "d" * 40,
    })
    append_evidence_atomic(tenant_id, "execution.run.error", {
        "run_id": run_id,
        "error_type": "RuntimeError",
        "completed_agent_count": 2,
    })

    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200, response.text
    lifecycle = response.json()["execution_lifecycle"]
    assert lifecycle["start_records"] == 1
    assert lifecycle["end_records"] == 0
    assert lifecycle["error_records"] == 1
    assert lifecycle["failed_runs"] == 1
    assert lifecycle["runs_missing_terminal"] == 1
    assert lifecycle["runs_with_ordered_start_and_end"] == 0
    assert lifecycle["completed_runs"] == 0



def test_cockpit_telemetry_hides_database_errors_and_never_caches(monkeypatch):
    api_key = "cockpit-database-error-" + uuid.uuid4().hex
    _seed_tenant(api_key)

    def fail_snapshot(_tenant_id):
        raise SQLAlchemyError("sensitive database diagnostic")

    monkeypatch.setattr(main_module, "_cockpit_telemetry_snapshot", fail_snapshot)
    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 503
    assert "no-store" in response.headers.get("cache-control", "")
    assert response.json() == {"detail": "tenant evidence telemetry unavailable"}
    assert "sensitive database diagnostic" not in response.text



def test_cockpit_telemetry_payload_budget_counts_bytes_after_embedded_nul(monkeypatch):
    api_key = "cockpit-nul-payload-" + uuid.uuid4().hex
    tenant_id = _seed_tenant(api_key)
    payload = '{"probe":true}' + chr(0) + ("x" * 512)

    # Exercise the persisted SQLite boundary: its TEXT length() stops at NUL,
    # while the stored UTF-8 byte sequence continues beyond the budget.
    with SessionLocal() as db:
        db.add(EvidenceRecord(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            seq=0,
            record_type="system.probe",
            payload_json=payload,
            prev_hash="0" * 64,
            record_hash="1" * 64,
        ))
        db.commit()

    monkeypatch.setattr(main_module, "COCKPIT_TELEMETRY_MAX_PAYLOAD_BYTES", 64)
    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["chain_integrity"] == "NOT_VERIFIED"
    assert result["reason"] == "payload_budget_exceeded"
    assert result["telemetry_available"] is False
    assert result["agent_evidence_count"] is None
    assert result["run_count"] is None


def test_cockpit_telemetry_fails_closed_when_payload_budget_is_exceeded(monkeypatch):
    api_key = "cockpit-payload-budget-" + uuid.uuid4().hex
    tenant_id = _seed_tenant(api_key)
    append_evidence_atomic(tenant_id, "agent.codeact", {
        "run_id": "payload-budget-run",
        "agent": "codeact",
        "status": "VERIFIED",
    })
    monkeypatch.setattr(main_module, "COCKPIT_TELEMETRY_MAX_PAYLOAD_BYTES", 1)

    response = TestClient(app).get(
        "/cockpit/telemetry", headers={"X-API-Key": api_key},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["chain_integrity"] == "NOT_VERIFIED"
    assert result["reason"] == "payload_budget_exceeded"
    assert result["telemetry_available"] is False
    assert result["agent_evidence_count"] is None
    assert result["run_count"] is None
