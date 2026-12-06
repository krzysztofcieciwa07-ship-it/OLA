import hashlib
import json
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal
from app.main import app
from app.models import ApiKey, EvidenceRecord, Tenant


TASK = "Calculate 17 * 23 and return the verified result."
SOURCE_COMMIT = "a" * 40


def _tenant_and_key(label):
    tenant_id = str(uuid.uuid4())
    api_key = f"{label}-{uuid.uuid4().hex}"
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name=label))
        db.add(ApiKey(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            key_hash=api_key_fingerprint(api_key),
        ))
        db.commit()
    return tenant_id, api_key


def _run(client, api_key):
    return client.post(
        "/nina-run",
        headers={"X-API-Key": api_key},
        json={"task": TASK, "requested_tools": ["safe_expression"]},
    )


def test_nina_run_executes_only_explicitly_requested_capability(monkeypatch):
    import app.agent_runtime as agent_runtime

    monkeypatch.setenv("OLA_LLM_MODE", "deterministic")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", SOURCE_COMMIT)

    llm_calls = []
    tool_calls = []
    original_tool_call = agent_runtime._mcp_tool_call

    def observe_llm(agent, task, context):
        llm_calls.append(agent)
        return None

    def observe_tool(name, arguments):
        tool_calls.append(name)
        return original_tool_call(name, arguments)

    monkeypatch.setattr(agent_runtime, "_invoke_llm", observe_llm)
    monkeypatch.setattr(agent_runtime, "_mcp_tool_call", observe_tool)

    _, api_key = _tenant_and_key("nina-capability-boundary")
    response = _run(TestClient(app), api_key)

    assert response.status_code == 200, response.text
    assert llm_calls == [], "safe_expression must not invoke any LLM role"
    assert tool_calls == [], "safe_expression must not invoke unrequested SHA capability"


def test_nina_run_persists_paired_capability_lifecycle_evidence(monkeypatch):
    monkeypatch.setenv("OLA_LLM_MODE", "deterministic")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", SOURCE_COMMIT)

    tenant_id, api_key = _tenant_and_key("nina-capability-lifecycle")
    response = _run(TestClient(app), api_key)
    assert response.status_code == 200, response.text
    run_id = response.json()["run_id"]

    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()

    events = []
    for row in rows:
        payload = json.loads(row.payload_json)
        if payload.get("run_id") == run_id and row.record_type.startswith("execution.nina."):
            events.append((row.record_type, payload))

    assert [record_type for record_type, _ in events] == [
        "execution.nina.run.start",
        "execution.nina.capability.started",
        "execution.nina.capability.completed",
        "execution.nina.run.end",
    ]

    start = events[0][1]
    effect_started = events[1][1]
    effect_completed = events[2][1]
    end = events[3][1]
    expected_task_digest = hashlib.sha256(TASK.encode("utf-8")).hexdigest()

    assert start["tenant_id"] == tenant_id
    assert start["run_id"] == run_id
    assert start["source_commit"] == SOURCE_COMMIT
    assert start["task_digest"] == expected_task_digest
    assert start["requested_tools"] == ["safe_expression"]
    assert effect_started["capability"] == "safe_expression"
    assert effect_started["effect_id"]
    assert effect_completed["effect_id"] == effect_started["effect_id"]
    assert effect_completed["capability"] == "safe_expression"
    assert end["tenant_id"] == tenant_id
    assert end["source_commit"] == SOURCE_COMMIT
    assert end["task_digest"] == expected_task_digest
    assert end["started_count"] == 1
    assert end["completed_count"] == 1
    assert end["failed_count"] == 0



def _direct_runtime_append(events, *, fail_record_type=None):
    def append(tenant_id, record_type, payload):
        if record_type == fail_record_type:
            raise OSError("synthetic evidence storage failure")
        events.append((record_type, dict(payload)))
        return {
            "id": f"runtime-evidence-{len(events)}",
            "record_hash": f"{len(events):064x}",
        }
    return append


def test_nina_run_start_evidence_failure_blocks_before_any_effect(monkeypatch):
    import app.agent_runtime as agent_runtime
    from app.execution_policy_runtime import AGENT_RUN_DISPATCHER
    from app.nina import NinaTask
    from app.nina_capability_runtime import run_nina_capability_task

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", SOURCE_COMMIT)
    calls = []
    monkeypatch.setattr(
        agent_runtime, "_safe_expression",
        lambda task: calls.append(task) or "391",
    )
    task = NinaTask.create("tenant-no-start", TASK, ["safe_expression"])
    events = []
    result = run_nina_capability_task(
        task,
        dispatcher=AGENT_RUN_DISPATCHER,
        append=_direct_runtime_append(events, fail_record_type="execution.nina.run.start"),
    )

    assert result["status"] == "BLOCK"
    assert result["run_id"]
    assert calls == []
    assert events == []


def test_nina_completion_evidence_failure_is_pending_and_never_retries_effect(monkeypatch):
    import app.agent_runtime as agent_runtime
    from app.execution_policy_runtime import AGENT_RUN_DISPATCHER
    from app.nina import NinaTask
    from app.nina_capability_runtime import run_nina_capability_task

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", SOURCE_COMMIT)
    calls = []
    monkeypatch.setattr(
        agent_runtime, "_safe_expression",
        lambda task: calls.append(task) or "391",
    )
    task = NinaTask.create("tenant-completion-failure", TASK, ["safe_expression"])
    events = []
    result = run_nina_capability_task(
        task,
        dispatcher=AGENT_RUN_DISPATCHER,
        append=_direct_runtime_append(
            events, fail_record_type="execution.nina.capability.completed",
        ),
    )

    assert result["status"] == "FINALIZATION_PENDING"
    assert result["finalization_pending"] is True
    assert calls == [TASK]
    assert [record_type for record_type, _ in events] == [
        "execution.nina.run.start",
        "execution.nina.capability.started",
        "execution.nina.run.end",
    ]
    assert events[-1][1]["status"] == "FINALIZATION_PENDING"
    assert events[-1][1]["started_count"] == 1
    assert events[-1][1]["completed_count"] == 0


def test_nina_terminal_evidence_failure_is_pending_without_effect_retry(monkeypatch):
    import app.agent_runtime as agent_runtime
    from app.execution_policy_runtime import AGENT_RUN_DISPATCHER
    from app.nina import NinaTask
    from app.nina_capability_runtime import run_nina_capability_task

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", SOURCE_COMMIT)
    calls = []
    monkeypatch.setattr(
        agent_runtime, "_safe_expression",
        lambda task: calls.append(task) or "391",
    )
    task = NinaTask.create("tenant-terminal-failure", TASK, ["safe_expression"])
    events = []
    result = run_nina_capability_task(
        task,
        dispatcher=AGENT_RUN_DISPATCHER,
        append=_direct_runtime_append(
            events, fail_record_type="execution.nina.run.end",
        ),
    )

    assert result["status"] == "FINALIZATION_PENDING"
    assert result["finalization_pending"] is True
    assert calls == [TASK]
    assert [record_type for record_type, _ in events] == [
        "execution.nina.run.start",
        "execution.nina.capability.started",
        "execution.nina.capability.completed",
    ]
