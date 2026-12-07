import pytest

from app.nina import NinaOrchestrator, NinaTask
from app.execution_policy_runtime import AGENT_RUN_DISPATCHER


def _append(events):
    def save(tenant_id, record_type, payload):
        events.append((record_type, dict(payload)))
        return {
            "id": f"evidence-{len(events)}",
            "record_hash": f"{len(events):064x}",
        }
    return save


def test_nina_creates_deterministic_task_contract():
    task = NinaTask.create("tenant-1", "Calculate 17 * 23", ["safe_expression"])
    assert task.tenant_id == "tenant-1"
    assert task.task == "Calculate 17 * 23"
    assert task.requested_tools == ("safe_expression",)
    assert task.task_id


def test_nina_rejects_empty_task():
    with pytest.raises(ValueError, match="task is required"):
        NinaTask.create("tenant-1", "", [])


def test_nina_rejects_empty_duplicate_and_malformed_tool_requests():
    for tools in ([], ["safe_expression", "safe_expression"], ["safe_expression", 7], [{}]):
        with pytest.raises(ValueError, match="requested_tools"):
            NinaTask.create("tenant-1", "Calculate 2+2", tools)


def test_nina_denies_unknown_tool():
    orchestrator = NinaOrchestrator()
    task = NinaTask.create("tenant-1", "Calculate 17 * 23", ["shell"])
    decision = orchestrator.plan(task)
    assert decision.status == "BLOCK"
    assert decision.allowed_tools == ()
    assert "unknown tool" in decision.reason


def test_nina_allows_registered_tool():
    orchestrator = NinaOrchestrator()
    task = NinaTask.create("tenant-1", "Calculate 17 * 23", ["safe_expression"])
    decision = orchestrator.plan(task)
    assert decision.status == "ALLOW"
    assert decision.allowed_tools == ("safe_expression",)


def test_nina_explicit_llm_never_uses_deterministic_fallback(monkeypatch):
    import app.agent_runtime as agent_runtime

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "f" * 40)
    monkeypatch.setenv("OLA_LLM_MODE", "deterministic")
    monkeypatch.setattr(agent_runtime, "_invoke_llm", lambda *args: None)
    events = []
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    result = NinaOrchestrator().execute(
        task, dispatcher=AGENT_RUN_DISPATCHER, append=_append(events),
    )
    assert result["status"] == "FAILED"
    assert [kind for kind, _ in events] == [
        "execution.nina.run.start",
        "execution.nina.capability.started",
        "execution.nina.capability.failed",
        "execution.nina.run.end",
    ]
    assert events[-1][1]["status"] == "FAILED"


def test_nina_explicit_llm_requires_real_response_id(monkeypatch):
    import app.agent_runtime as agent_runtime

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "e" * 40)
    monkeypatch.setattr(agent_runtime, "_invoke_llm", lambda *args: {
        "invocation_type": "real_llm", "response_id": None,
        "provider": "ollama", "model": "qwen", "output": "answer",
    })
    events = []
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    result = NinaOrchestrator().execute(
        task, dispatcher=AGENT_RUN_DISPATCHER, append=_append(events),
    )
    assert result["status"] == "FAILED"
    assert events[-1][1]["status"] == "FAILED"


def test_nina_explicit_llm_accepts_complete_real_trace(monkeypatch):
    import app.agent_runtime as agent_runtime

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "d" * 40)
    monkeypatch.setattr(agent_runtime, "_invoke_llm", lambda *args: {
        "invocation_type": "real_llm", "response_id": "r-123",
        "provider": "ollama", "model": "qwen", "output": "analysis complete",
        "prompt_digest": "a" * 64,
    })
    events = []
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    result = NinaOrchestrator().execute(
        task, dispatcher=AGENT_RUN_DISPATCHER, append=_append(events),
    )
    assert result["status"] == "COMPLETED"
    completed = events[2][1]
    assert completed["response_id"] == "r-123"
    assert completed["invocation_type"] == "real_llm"
    assert events[-1][1]["status"] == "COMPLETED"


def test_nina_safe_expression_does_not_invoke_any_llm(monkeypatch):
    import app.agent_runtime as agent_runtime

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "c" * 40)
    llm_calls = []
    monkeypatch.setattr(
        agent_runtime, "_invoke_llm",
        lambda *args: llm_calls.append(args) or None,
    )
    events = []
    task = NinaTask.create("tenant-1", "Calculate 2+2", ["safe_expression"])
    result = NinaOrchestrator().execute(
        task, dispatcher=AGENT_RUN_DISPATCHER, append=_append(events),
    )
    assert result["status"] == "COMPLETED"
    assert llm_calls == []
    assert events[-1][1]["completed_count"] == 1



def test_nina_rejects_task_over_2000_characters():
    with pytest.raises(ValueError, match="2000"):
        NinaTask.create("tenant-1", "x" * 2001, ["safe_expression"])
