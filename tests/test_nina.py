import pytest

from app.nina import NinaOrchestrator, NinaTask


def test_nina_creates_deterministic_task_contract():
    task = NinaTask.create("tenant-1", "Calculate 17 * 23", ["safe_expression"])
    assert task.tenant_id == "tenant-1"
    assert task.task == "Calculate 17 * 23"
    assert task.requested_tools == ("safe_expression",)
    assert task.task_id


def test_nina_rejects_empty_task():
    with pytest.raises(ValueError, match="task is required"):
        NinaTask.create("tenant-1", "", [])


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


def test_nina_explicit_llm_never_verifies_deterministic_fallback(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "fallback",
        "execution": [{"invocation_type": "local_deterministic_model",
                       "provider": "local", "model": "deterministic-runtime-v1"}],
    })
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    result = NinaOrchestrator().execute(task)
    assert result["status"] == "BLOCK"
    assert result["runtime"]["status"] == "VERIFIED"  # captured chain != requested real LLM


def test_nina_explicit_llm_requires_real_response_ids(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "missing-response",
        "execution": [{"invocation_type": "real_llm", "provider": "ollama",
                       "model": "qwen", "response_id": None}],
    })
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    assert NinaOrchestrator().execute(task)["status"] == "BLOCK"


def test_nina_explicit_llm_accepts_complete_real_trace(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "real-response",
        "execution": [{"invocation_type": "real_llm", "provider": "ollama",
                       "model": "qwen", "response_id": "r-123"}],
    })
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    assert NinaOrchestrator().execute(task)["status"] == "VERIFIED"


def test_nina_non_llm_task_keeps_existing_deterministic_contract(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "deterministic",
        "execution": [{"invocation_type": "local_deterministic_model"}],
    })
    task = NinaTask.create("tenant-1", "2+2", ["safe_expression"])
    assert NinaOrchestrator().execute(task)["status"] == "VERIFIED"


def test_nina_rejects_malformed_and_duplicate_capability_requests():
    with pytest.raises(ValueError, match="only non-empty strings"):
        NinaTask.create("tenant-1", "task", ["safe_expression", ["shell"]])
    with pytest.raises(ValueError, match="must not contain duplicates"):
        NinaTask.create("tenant-1", "task", ["safe_expression", "safe_expression"])


def test_nina_passes_exact_planner_allowlist_to_runtime(monkeypatch):
    import app.nina as nina_module
    observed = {}

    def fake_runtime(tenant, task, *, allowed_tools):
        observed["tenant"] = tenant
        observed["task"] = task
        observed["allowed_tools"] = allowed_tools
        return {"status": "VERIFIED", "execution": []}

    monkeypatch.setattr(nina_module, "run_agent_task", fake_runtime)
    task = NinaTask.create("tenant-1", "2+2", ["safe_expression"])
    result = NinaOrchestrator().execute(task)
    assert result["status"] == "VERIFIED"
    assert observed == {
        "tenant": "tenant-1",
        "task": "2+2",
        "allowed_tools": ("safe_expression",),
    }


def test_nina_dispatch_blocks_unrequested_rag_mcp_and_llm(monkeypatch):
    import app.agent_runtime as runtime

    called = []
    monkeypatch.setattr(runtime, "_safe_expression", lambda task: called.append("safe_expression") or "4")
    monkeypatch.setattr(runtime, "_run_rag", lambda *args: called.append("evidence_retriever"))
    monkeypatch.setattr(runtime, "_mcp_tool_call", lambda *args: called.append("sha256"))
    monkeypatch.setattr(runtime, "_invoke_llm", lambda *args: called.append("llm_agent"))

    allowed = ("safe_expression",)
    previous = {"tool_output": "seed"}
    execution = []

    runtime._execute_agent("codeact", "tenant-1", "2+2", previous, execution, allowed)
    rag = runtime._execute_agent("agentic_rag", "tenant-1", "find prior records", previous, execution, allowed)
    mcp = runtime._execute_agent("mcp_tool_use", "tenant-1", "hash this", previous, execution, allowed)
    runtime._execute_agent("react", "tenant-1", "reason", previous, execution, allowed)

    assert called == ["safe_expression"]
    assert rag["capability"] == "not_invoked"
    assert mcp["capability"] == "not_invoked"


def test_nina_dispatch_blocks_safe_expression_when_not_authorized(monkeypatch):
    import app.agent_runtime as runtime

    called = []
    monkeypatch.setattr(runtime, "_safe_expression", lambda task: called.append(task))
    result = runtime._execute_agent(
        "codeact", "tenant-1", "2+2", {"tool_output": "seed"}, [], ()
    )
    assert called == []
    assert result["capability"] == "not_invoked"
    assert result["tool_output"] == "NOT_REQUESTED"


def test_runtime_rejects_unhashable_or_unknown_allowlist_before_execution(monkeypatch):
    from app.agent_runtime import run_agent_task

    monkeypatch.setattr("app.agent_runtime._runtime_source_commit", lambda: "a" * 40)
    monkeypatch.setattr("app.agent_runtime.append_evidence_atomic",
                        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("execution started")))
    malformed = run_agent_task("tenant-1", "task", allowed_tools=["safe_expression", ["shell"]])
    unknown = run_agent_task("tenant-1", "task", allowed_tools=["shell"])
    assert malformed["status"] == "BLOCK"
    assert unknown["status"] == "BLOCK"
