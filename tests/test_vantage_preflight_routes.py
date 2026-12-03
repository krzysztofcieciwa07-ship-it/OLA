import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

import app.main as main_module
from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal
from app.models import ApiKey, Tenant


def _nina_tenant():
    tenant_id = str(uuid.uuid4())
    key = f"nina-vantage-key-{tenant_id}"
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="nina-vantage-preflight-test"))
        db.flush()
        db.add(ApiKey(id=str(uuid.uuid4()), tenant_id=tenant_id,
                      key_hash=api_key_fingerprint(key)))
        db.commit()
    return tenant_id, {"X-API-Key": key}


def test_nina_workflow_vantage_block_precedes_planning_and_is_audited(monkeypatch):
    tenant_id, headers = _nina_tenant()
    writes = []
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.setenv("OLA_VANTAGE_ENABLED", "1")
    monkeypatch.setattr(main_module, "_vantage_preflight", lambda *_args: {
        "route": "nina-workflow",
        "status": "VERIFIED",
        "decision": "BLOCK",
        "effect_authorization": "NONE",
        "task_sha256": "d" * 64,
        "request_id": str(uuid.uuid4()),
        "runtime_commit": "e" * 40,
    })
    monkeypatch.setattr(main_module, "append_record",
                        lambda tenant, kind, payload: writes.append((tenant, kind, payload)) or {"id": "test"})
    class PlannerMustNotRun:
        def plan(self, *_args):
            raise AssertionError("NINA planner must not run after Vantage BLOCK")
    monkeypatch.setattr(main_module, "NinaOrchestrator", PlannerMustNotRun)

    response = TestClient(main_module.app).post(
        "/nina-workflow", headers=headers,
        json={"task": "attempted task", "requested_tools": ["llm_agent"]},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "vantage_block"
    assert len(writes) == 1
    assert writes[0][0] == tenant_id
    assert writes[0][1] == "vantage.preflight"
    assert writes[0][2]["decision"] == "BLOCK"
    assert "task" not in writes[0][2]


def test_nina_run_vantage_unavailable_fails_closed_before_worker(monkeypatch):
    tenant_id, headers = _nina_tenant()
    writes = []
    monkeypatch.setenv("OLA_VANTAGE_ENABLED", "1")
    monkeypatch.setattr(main_module, "_vantage_preflight", lambda *_args: {
        "route": "nina-run",
        "status": "UNAVAILABLE",
        "decision": "BLOCK",
        "failure_code": "transport",
        "effect_authorization": "NONE",
        "task_sha256": "f" * 64,
    })
    monkeypatch.setattr(main_module, "append_record",
                        lambda tenant, kind, payload: writes.append((tenant, kind, payload)) or {"id": "test"})
    from app import nina_execution
    monkeypatch.setattr(nina_execution, "run_nina_task",
                        lambda *_args: (_ for _ in ()).throw(AssertionError("worker must not run")))

    response = TestClient(main_module.app).post(
        "/nina-run", headers=headers,
        json={"task": "attempted task", "requested_tools": ["safe_expression"]},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "vantage_unavailable"
    assert len(writes) == 1
    assert writes[0][0] == tenant_id
    assert writes[0][1] == "vantage.preflight"
    assert writes[0][2]["status"] == "UNAVAILABLE"
