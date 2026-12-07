from app.api_key_hashing import api_key_fingerprint
import hashlib
import uuid

from fastapi.testclient import TestClient

from app.main import app
import app.main as main_module
from app.database import SessionLocal
from app.models import Tenant, ApiKey
import app.agent_runtime as agent_runtime


def _tenant(key):
    with SessionLocal() as db:
        tenant_id = str(uuid.uuid4())
        db.add(Tenant(id=tenant_id, name="parallel-workflow-test"))
        db.commit()
        db.add(ApiKey(id=str(uuid.uuid4()), tenant_id=tenant_id,
                      key_hash=api_key_fingerprint(key)))
        db.commit()
    return tenant_id


def test_workflow_endpoint_is_disabled_by_default(monkeypatch):
    key = f"workflow-gate-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.delenv("OLA_PARALLEL_WORKFLOWS_ENABLED", raising=False)
    response = TestClient(app).post("/nina-workflow",
        headers={"X-API-Key": key}, json={"task": "analyse the goal"})
    assert response.status_code == 503
    assert "disabled" in response.json()["detail"]


def test_workflow_endpoint_runs_real_route_with_mocked_external_model(monkeypatch):
    key = f"workflow-enabled-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.delenv("OLA_REQUIRE_BUILD_INFO", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "e" * 40)
    calls = []

    def fake_provider(agent, task, context):
        calls.append(agent)
        if agent == "nina_dag_planner":
            return {
                "invocation_type": "real_llm", "response_id": "plan-response-id",
                "provider": "ollama", "model": "mock-model",
                "output": '{"nodes":[{"id":"analyst","tool":"llm_agent","task":"analyse","needs":[]},'
                          '{"id":"reviewer","tool":"llm_agent","task":"review","needs":["analyst"]}]}',
            }
        return {
            "invocation_type": "real_llm", "response_id": f"agent-{agent}",
            "provider": "ollama", "model": "mock-model", "output": f"result:{agent}",
        }

    monkeypatch.setattr(agent_runtime, "_invoke_llm", fake_provider)
    response = TestClient(app).post("/nina-workflow",
        headers={"X-API-Key": key}, json={"task": "analyse, review and report"})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "COMPLETED_UNVERIFIED"
    assert body["verified"] is False
    assert body["human_gate"] == "NOT_APPROVED"
    assert len(body["evidence_ids"]) == 10
    assert calls == ["nina_dag_planner", "analyst", "reviewer"]


def test_external_api_cannot_forge_dag_runtime_provenance():
    """Untrusted callers must never create trusted workflow/approval events."""
    from sqlalchemy import select
    from app.models import EvidenceRecord

    key = f"workflow-spoof-{uuid.uuid4()}"
    _tenant(key)
    client = TestClient(app)
    for record_type in (
        "workflow.planned", "task.started", "task.completed",
        "workflow.completed", "human.workflow_approval",
    ):
        result = client.post("/evidence", headers={"X-API-Key": key},
                             json={"record_type": record_type, "payload": {
                                 "event": record_type, "requester_id": "faked-other-user",
                             }})
        assert result.status_code == 403, (record_type, result.text)

    with SessionLocal() as db:
        tenant_id = db.scalar(
            select(ApiKey.tenant_id).where(
                ApiKey.key_hash == api_key_fingerprint(key)
            )
        )
        assert db.scalars(
            select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == tenant_id,
                EvidenceRecord.record_type.in_((
                    "workflow.planned", "task.started", "task.completed",
                    "workflow.completed", "human.workflow_approval",
                ))
            )
        ).first() is None


def test_external_api_still_accepts_unreserved_evidence():
    key = f"workflow-evidence-{uuid.uuid4()}"
    _tenant(key)
    result = TestClient(app).post(
        "/evidence", headers={"X-API-Key": key},
        json={"record_type": "customer.proof", "payload": {"kind": "customer"}},
    )
    assert result.status_code == 200, result.text
    assert result.json()["record_hash"]


def test_nina_parallel_gate_checks_out_exact_head_on_pr_and_runs_on_main_push():
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1]
              / ".github/workflows/nina-parallel-dag.yml").read_text()
    assert "\n  push:\n    branches: [main]\n" in source
    assert "\n  pull_request:\n    branches: [main]\n" in source
    assert "    paths:" not in source  # required gate cannot be skipped by path filters
    assert "ref: ${{ github.event.pull_request.head.sha || github.sha }}" in source
    assert "git rev-parse HEAD" in source


def test_final_production_gate_attests_actual_checked_out_commit():
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1]
              / ".github/workflows/final-production-gate.yml").read_text()
    assert "ref: ${{ steps.target.outputs.sha }}" in source
    assert "git rev-parse HEAD" in source

def test_workflow_runtime_error_does_not_expose_internal_exception(monkeypatch):
    import app.main as main_module
    key = f"workflow-redact-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    def broken_runtime(**kwargs):
        raise RuntimeError("secret-internal-connector-details")
    monkeypatch.setattr(main_module, "run_nina_workflow", broken_runtime)
    response = TestClient(app).post(
        "/nina-workflow", headers={"X-API-Key": key}, json={"task": "analyse"})
    assert response.status_code == 503
    assert response.json()["detail"] == "workflow runtime unavailable"
    assert "secret" not in response.text

def test_parallel_workflow_blocks_duplicate_or_unbounded_tools_before_planner(monkeypatch):
    import app.main as main_module

    key = f"workflow-bounded-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    invoked = []
    monkeypatch.setattr(main_module, "run_nina_workflow",
                        lambda **kwargs: invoked.append(kwargs) or {"status": "SHOULD_NOT_EXECUTE"})
    client = TestClient(app)
    for bad_tools in (["llm_agent", "llm_agent"],
                      ["llm_agent"] * 30, [""]):
        response = client.post(
            "/nina-workflow", headers={"X-API-Key": key},
            json={"task": "review", "requested_tools": bad_tools},
        )
        assert response.status_code == 400, (bad_tools, response.text)
    assert invoked == []


def test_real_ollama_gate_installs_checksum_verified_release():
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] /
              ".github/workflows/nina-parallel-dag.yml").read_text()
    assert 'ollama_version="v0.40.6"' in source
    assert "c164ab8b1b28e2a247c29719b8e404c423c5b83ae64c3ab4e59d50c7ff7fc5e0" in source
    assert "sha256sum --check -" in source
    assert "https://ollama.com/install.sh" not in source


def test_workstation_requires_signed_source_pin_and_hashing_module():
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] /
              "workstation/OLA-Workstation.ps1").read_text()
    assert "426e781ba6e8bc2c17f6ed3bf1150372d673bc07" not in source
    assert "OLA_WORKSTATION_SOURCE_SHA" in source
    assert "OLA_SIGNER_FINGERPRINT" in source
    assert "git verify-commit $SourceCommit" in source
    assert "app/api_key_hashing.py" in source
    assert source.index("git verify-commit") < source.index("docker build")


def test_public_evidence_rejects_non_object_payload_without_poisoning_tenant():
    key = f"evidence-schema-{uuid.uuid4()}"
    _tenant(key)
    client = TestClient(app)
    for payload in (None, [], ["not-an-event"], "scalar", 42):
        res = client.post("/evidence", headers={"X-API-Key": key},
            json={"record_type": "customer.proof", "payload": payload})
        assert res.status_code == 400, (payload, res.text)
    valid = client.post("/evidence", headers={"X-API-Key": key},
        json={"record_type": "customer.proof", "payload": {"kind": "valid"}})
    assert valid.status_code == 200, valid.text



def test_workflow_requires_explicit_llm_agent_capability_before_planning(monkeypatch):
    key = f"workflow-no-planner-cap-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    invoked = []
    monkeypatch.setattr(
        main_module, "run_nina_workflow",
        lambda **kwargs: invoked.append(kwargs) or {"status": "UNEXPECTED"},
    )

    response = TestClient(app).post(
        "/nina-workflow",
        headers={"X-API-Key": key},
        json={"task": "calculate 2+2", "requested_tools": ["safe_expression"]},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "BLOCK"
    assert response.json()["verified"] is False
    assert invoked == [], "planner must not run without explicit llm_agent capability"


def test_workflow_planner_and_nodes_cross_shared_dispatcher_with_start_evidence(monkeypatch):
    from sqlalchemy import select
    from app.models import EvidenceRecord

    key = f"workflow-dispatch-boundary-{uuid.uuid4()}"
    tenant_id = _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.delenv("OLA_REQUIRE_BUILD_INFO", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "f" * 40)

    provider_calls = []
    dispatcher_actions = []
    before_effect_actions = []

    def fake_provider(agent, task, context):
        provider_calls.append(agent)
        assert agent == "nina_dag_planner"
        return {
            "invocation_type": "real_llm",
            "response_id": f"plan-{len(provider_calls)}",
            "provider": "ollama",
            "model": "workflow-test-model",
            "output": (
                '{"nodes":[{"id":"calculator","tool":"safe_expression",'
                '"task":"2+2","needs":[]}]}'
            ),
        }

    monkeypatch.setattr(agent_runtime, "_invoke_llm", fake_provider)
    original_execute = main_module.AGENT_RUN_DISPATCHER.execute

    def observe_dispatch(**kwargs):
        dispatcher_actions.append(kwargs["action"])
        original_before = kwargs.get("before_effect")

        def observe_before_effect():
            before_effect_actions.append(kwargs["action"])
            assert original_before is not None, "every workflow effect requires durable start evidence"
            original_before()

        kwargs["before_effect"] = observe_before_effect
        return original_execute(**kwargs)

    monkeypatch.setattr(main_module.AGENT_RUN_DISPATCHER, "execute", observe_dispatch)

    response = TestClient(app).post(
        "/nina-workflow",
        headers={"X-API-Key": key},
        json={
            "task": "calculate 2+2",
            "requested_tools": ["llm_agent", "safe_expression"],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "COMPLETED_UNVERIFIED", body
    assert body["verified"] is False
    assert provider_calls == ["nina_dag_planner"]
    assert dispatcher_actions == ["llm_agent", "safe_expression"]
    assert before_effect_actions == ["llm_agent", "safe_expression"]

    with SessionLocal() as db:
        records = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    types = [row.record_type for row in records]
    assert "workflow.planner.started" in types
    assert "workflow.planner.completed" in types
    assert "task.started" in types
    assert "task.authorized" in types
    assert "task.completed" in types
    assert types.index("workflow.planner.started") < types.index("workflow.planned")
    assert types.index("task.authorized") < types.index("task.completed")



def test_each_planner_replan_attempt_crosses_dispatcher_and_has_paired_evidence(monkeypatch):
    from sqlalchemy import select
    from app.models import EvidenceRecord

    key = f"workflow-dispatch-replan-{uuid.uuid4()}"
    tenant_id = _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.delenv("OLA_REQUIRE_BUILD_INFO", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "a" * 40)

    provider_calls = []
    actions = []
    original_execute = main_module.AGENT_RUN_DISPATCHER.execute

    def fake_provider(agent, task, context):
        assert agent == "nina_dag_planner"
        provider_calls.append(agent)
        invalid = (
            '{"nodes":[{"id":"worker","tool":"safe_expression",'
            '"task":"2+2","needs":["missing"]}]}'
        )
        valid = (
            '{"nodes":[{"id":"worker","tool":"safe_expression",'
            '"task":"2+2","needs":[]}]}'
        )
        return {
            "invocation_type": "real_llm",
            "response_id": f"planner-{len(provider_calls)}",
            "provider": "ollama",
            "model": "workflow-replan-test",
            "output": invalid if len(provider_calls) == 1 else valid,
        }

    def observe_dispatch(**kwargs):
        actions.append(kwargs["action"])
        return original_execute(**kwargs)

    monkeypatch.setattr(agent_runtime, "_invoke_llm", fake_provider)
    monkeypatch.setattr(main_module.AGENT_RUN_DISPATCHER, "execute", observe_dispatch)
    monkeypatch.setattr(agent_runtime, "_safe_expression", lambda task: "4")

    response = TestClient(app).post(
        "/nina-workflow",
        headers={"X-API-Key": key},
        json={
            "task": "calculate 2+2",
            "requested_tools": ["llm_agent", "safe_expression"],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "COMPLETED_UNVERIFIED", body
    assert body["igor"]["status"] == "VERIFIED", body
    assert body["planner"]["attempts"] == 2, body
    assert provider_calls == ["nina_dag_planner", "nina_dag_planner"]
    assert actions == ["llm_agent", "llm_agent", "safe_expression"]

    with SessionLocal() as db:
        records = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    types = [row.record_type for row in records]
    assert types.count("workflow.planner.started") == 2
    assert types.count("workflow.planner.completed") == 2
    assert types.index("workflow.planner.started") < types.index("workflow.planner.completed")
    assert types.index("workflow.planner.completed") < types.index("workflow.planned")


def test_planner_effect_never_runs_when_start_evidence_write_fails(monkeypatch):
    key = f"workflow-planner-audit-fail-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.delenv("OLA_REQUIRE_BUILD_INFO", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "b" * 40)

    provider_calls = []
    attempted_records = []
    original_append = main_module.append_record

    def fake_provider(agent, task, context):
        provider_calls.append(agent)
        return {
            "invocation_type": "real_llm",
            "response_id": "must-not-be-issued",
            "provider": "ollama",
            "model": "workflow-start-failure",
            "output": '{"nodes":[]}',
        }

    def fail_planner_start(tenant_id, record_type, payload, **kwargs):
        attempted_records.append(record_type)
        if record_type == "workflow.planner.started":
            raise OSError("synthetic trusted evidence outage")
        return original_append(tenant_id, record_type, payload, **kwargs)

    monkeypatch.setattr(agent_runtime, "_invoke_llm", fake_provider)
    monkeypatch.setattr(main_module, "append_record", fail_planner_start)
    response = TestClient(app).post(
        "/nina-workflow",
        headers={"X-API-Key": key},
        json={"task": "plan a safe calculation", "requested_tools": ["llm_agent"]},
    )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "BLOCK", response.json()
    assert provider_calls == []
    assert attempted_records == ["workflow.planner.started"]


def test_node_effect_never_runs_when_authorization_evidence_write_fails(monkeypatch):
    key = f"workflow-node-audit-fail-{uuid.uuid4()}"
    _tenant(key)
    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.delenv("OLA_REQUIRE_BUILD_INFO", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "c" * 40)

    node_effects = []
    attempted_records = []
    original_append = main_module.append_record

    def fake_provider(agent, task, context):
        assert agent == "nina_dag_planner"
        return {
            "invocation_type": "real_llm",
            "response_id": "planner-response-node-audit",
            "provider": "ollama",
            "model": "workflow-node-audit",
            "output": (
                '{"nodes":[{"id":"calculator","tool":"safe_expression",'
                '"task":"2+2","needs":[]}]}'
            ),
        }

    def safe_expression(task):
        node_effects.append(task)
        return "4"

    def fail_node_authorization(tenant_id, record_type, payload, **kwargs):
        attempted_records.append(record_type)
        if record_type == "task.authorized":
            raise OSError("synthetic trusted evidence outage")
        return original_append(tenant_id, record_type, payload, **kwargs)

    monkeypatch.setattr(agent_runtime, "_invoke_llm", fake_provider)
    monkeypatch.setattr(agent_runtime, "_safe_expression", safe_expression)
    monkeypatch.setattr(main_module, "append_record", fail_node_authorization)

    response = TestClient(app).post(
        "/nina-workflow",
        headers={"X-API-Key": key},
        json={
            "task": "calculate 2+2",
            "requested_tools": ["llm_agent", "safe_expression"],
        },
    )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "BLOCK", response.json()
    assert node_effects == []
    assert attempted_records.count("task.authorized") == 1
    assert "task.started" in attempted_records
    assert "task.completed" not in attempted_records
    assert "task.failed" in attempted_records
