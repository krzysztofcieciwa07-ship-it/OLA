import hashlib
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.main as main_module
from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal
from app.igor_evidence_verifier import verify_chain
from app.execution_safety_gate import ExecutionDecision
from app.models import ApiKey, EvidenceRecord, Tenant


def _tenant():
    tenant_id = str(uuid.uuid4())
    key = f"gate-key-{tenant_id}"
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="agent-run-gate-test"))
        db.flush()
        db.add(ApiKey(id=str(uuid.uuid4()), tenant_id=tenant_id,
                      key_hash=api_key_fingerprint(key)))
        db.commit()
    return tenant_id, {"X-API-Key": key}


def _evidence(tenant_id):
    with SessionLocal() as db:
        rows = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id
        ).order_by(EvidenceRecord.seq.asc())).all()
        return [(row.record_type, json.loads(row.payload_json), {
            "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
            "record_type": row.record_type,
            "prev_hash": row.prev_hash, "record_hash": row.record_hash,
            "payload_json": row.payload_json,
        }) for row in rows]


def test_registered_low_risk_agent_is_allowed_and_decision_is_chained(monkeypatch):
    monkeypatch.setenv("OLA_LLM_PROVIDER", "none")
    monkeypatch.setenv("OLA_LLM_MODE", "deterministic")
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "8" * 40)
    tenant_id, headers = _tenant()

    original_execute = main_module.AGENT_RUN_GATE.execute
    gate_observations = {}

    def observing_execute(**kwargs):
        gate_observations["risk"] = kwargs["risk"]
        gate_observations["action"] = kwargs["action"]
        effect = kwargs["effect"]

        def tracked_effect():
            gate_observations["effect_invoked_from_gate"] = True
            return effect()

        kwargs["effect"] = tracked_effect
        decision = original_execute(**kwargs)
        gate_observations["decision_result"] = decision.result
        return decision

    monkeypatch.setattr(main_module.AGENT_RUN_GATE, "execute", observing_execute)
    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "Calculate 17 * 23"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "VERIFIED"
    assert gate_observations["risk"] == main_module.AGENT_RUN_RISK == "LOW"
    assert gate_observations["action"] == "run_agent_task"
    assert gate_observations["effect_invoked_from_gate"] is True
    assert gate_observations["decision_result"] == response.json()
    assert all(item["invocation_type"] == "local_deterministic_model"
               for item in response.json()["execution"])
    rows = _evidence(tenant_id)
    assert len(rows) == 9  # gate decision, run lifecycle, and six agent records
    assert rows[0][0] == "execution.safety_gate"
    assert rows[0][1]["decision"] == "ALLOW"
    assert rows[0][1]["agent_id"] == "agent-001"
    assert rows[0][1]["risk"] == "LOW"
    assert rows[0][1]["reason"] == "allowlisted_action"
    assert rows[0][1]["task_sha256"] == hashlib.sha256(
        json.dumps("Calculate 17 * 23", separators=(",", ":")).encode()
    ).hexdigest()
    assert rows[1][1]["authorization_mode"] == "NINA_ALLOWLIST"
    assert rows[1][1]["authorized_capabilities"] == ["safe_expression"]
    assert rows[-1][0] == "execution.run.end"
    agent_rows = rows[2:-1]
    assert len(agent_rows) == 6
    assert all(row[1]["authorized_capabilities"] == ["safe_expression"] for row in agent_rows)
    assert verify_chain([row[2] for row in rows]) == (True, "ok")


def test_unknown_agent_is_denied_without_execution(monkeypatch):
    tenant_id, headers = _tenant()
    monkeypatch.setattr(main_module, "run_agent_task", lambda *_: 1 / 0)

    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "unregistered", "task": "do not execute"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "agent run denied by safety gate"
    assert [row[0] for row in _evidence(tenant_id)] == ["execution.safety_gate"]
    assert _evidence(tenant_id)[0][1]["reason"] == "unregistered_agent"


@pytest.mark.parametrize(
    "untrusted_fields",
    [
        {"risk": "LOW"},
        {"risk": "HIGH"},
        {"human_approved": True},
        {"risk": "LOW", "human_approved": True},
    ],
)
def test_client_cannot_supply_risk_or_human_approval(monkeypatch, untrusted_fields):
    tenant_id, headers = _tenant()
    calls = []

    def forbidden_gate_call(**kwargs):
        calls.append(kwargs)
        return ExecutionDecision(status="ALLOW")

    monkeypatch.setattr(main_module.AGENT_RUN_GATE, "execute", forbidden_gate_call)
    monkeypatch.setattr(main_module, "run_agent_task", lambda *_args, **_kwargs: 1 / 0)
    body = {"agent_id": "agent-001", "task": "do not execute", **untrusted_fields}

    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers, json=body,
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "risk and human approval are server-controlled"
    assert calls == []
    assert _evidence(tenant_id) == []


def test_gate_exception_is_denied_without_execution(monkeypatch):
    tenant_id, headers = _tenant()
    monkeypatch.setattr(main_module, "run_agent_task", lambda *_: 1 / 0)

    def broken_gate(**_kwargs):
        raise RuntimeError("gate failed")

    monkeypatch.setattr(main_module.AGENT_RUN_GATE, "execute", broken_gate)
    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "do not execute"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "agent run denied by safety gate"
    assert _evidence(tenant_id)[0][1]["reason"] == "gate_exception"
    assert len(_evidence(tenant_id)) == 1


def test_gate_allow_without_executing_effect_is_rejected(monkeypatch):
    tenant_id, headers = _tenant()
    monkeypatch.setattr(main_module, "run_agent_task", lambda *_args, **_kwargs: 1 / 0)
    monkeypatch.setattr(
        main_module.AGENT_RUN_GATE,
        "execute",
        lambda **_: ExecutionDecision(status="ALLOW"),
    )

    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "do not execute"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "agent run denied by safety gate"
    assert _evidence(tenant_id)[0][1]["decision"] == "DENY"
    assert _evidence(tenant_id)[0][1]["reason"] == "gate_allow_without_effect"


def test_missing_gate_decision_is_denied_without_execution(monkeypatch):
    tenant_id, headers = _tenant()
    monkeypatch.setattr(main_module, "run_agent_task", lambda *_: 1 / 0)
    monkeypatch.setattr(main_module.AGENT_RUN_GATE, "execute", lambda **_: None)

    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "do not execute"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "agent run denied by safety gate"
    assert _evidence(tenant_id)[0][1]["reason"] == "gate_denied_or_missing_decision"


def test_evidence_write_failure_blocks_runtime(monkeypatch):
    _, headers = _tenant()
    monkeypatch.setattr(main_module, "run_agent_task", lambda *_: 1 / 0)

    def broken_evidence(*_args):
        raise RuntimeError("evidence write failed")

    monkeypatch.setattr(main_module, "append_record", broken_evidence)
    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "do not execute"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "gate evidence unavailable"

def test_effect_exception_is_recorded_after_allow_without_false_deny(monkeypatch):
    tenant_id, headers = _tenant()

    def broken_runtime(*_args, **_kwargs):
        raise RuntimeError("runtime failure")

    monkeypatch.setattr(main_module, "run_agent_task", broken_runtime)
    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "Calculate 17 * 23"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "agent execution failed"
    rows = _evidence(tenant_id)
    assert [row[0] for row in rows] == [
        "execution.safety_gate",
        "execution.run.failure",
    ]
    assert rows[0][1]["decision"] == "ALLOW"
    assert rows[1][1]["reason"] == "authorized_effect_failed"


def test_gate_cannot_execute_effect_then_return_non_allow_decision(monkeypatch):
    tenant_id, headers = _tenant()

    def execute_then_block(**kwargs):
        result = kwargs["effect"]()
        return ExecutionDecision(status="BLOCK", result=result)

    monkeypatch.setattr(main_module.AGENT_RUN_GATE, "execute", execute_then_block)
    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "Calculate 17 * 23"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "agent execution result could not be trusted"
    rows = _evidence(tenant_id)
    assert [row[0] for row in rows] == [
        "execution.safety_gate",
        "execution.run.failure",
    ]
    assert rows[0][1]["decision"] == "ALLOW"
    assert rows[1][1]["reason"] == "gate_decision_mismatch_after_effect"


def test_public_agent_run_does_not_invoke_real_llm_without_llm_allowlist(monkeypatch):
    monkeypatch.setenv("OLA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLA_LLM_MODE", "required")
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "8" * 40)
    tenant_id, headers = _tenant()
    calls = []

    def forbidden_provider(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("public /agent-run must not invoke an unauthorized LLM")

    monkeypatch.setattr("app.agent_runtime._invoke_llm", forbidden_provider)
    response = TestClient(main_module.app).post(
        "/agent-run", headers=headers,
        json={"agent_id": "agent-001", "task": "Calculate 17 * 23"},
    )

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "VERIFIED"
    assert result["execution"]
    assert all(item["invocation_type"] == "local_deterministic_model"
               for item in result["execution"])
    assert calls == []
    rows = _evidence(tenant_id)
    assert rows[1][1]["authorization_mode"] == "NINA_ALLOWLIST"
    assert rows[1][1]["authorized_capabilities"] == ["safe_expression"]

