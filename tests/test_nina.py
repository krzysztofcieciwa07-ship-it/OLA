import json
from types import SimpleNamespace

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


def test_nina_rejects_empty_requested_tools():
    with pytest.raises(ValueError, match="requested_tools must not be empty"):
        NinaTask.create("tenant-1", "task", [])


def test_nina_rejects_unbounded_requested_tools():
    with pytest.raises(ValueError, match="requested_tools must be bounded"):
        NinaTask.create("tenant-1", "task", [
            "safe_expression", "local_mcp_tool_registry.sha256",
            "llm_agent", "unregistered-extra",
        ])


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
        "execution": [
            {"agent": agent, "invocation_type": "local_deterministic_model",
             "provider": "local", "model": "deterministic-runtime-v1"}
            for agent in ("codeact", "react", "agentic_rag",
                          "mcp_tool_use", "self_reflection", "multi_agent")
        ],
    })
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    result = NinaOrchestrator().execute(task)
    assert result["status"] == "BLOCK"
    assert result["runtime"]["status"] == "VERIFIED"  # captured chain != requested real LLM


def test_nina_explicit_llm_requires_real_response_ids(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "missing-response",
        "execution": [
            {"agent": agent, "invocation_type": "real_llm", "provider": "ollama",
             "model": "qwen", "response_id": None if agent == "multi_agent" else f"response-{agent}"}
            for agent in ("codeact", "react", "agentic_rag",
                          "mcp_tool_use", "self_reflection", "multi_agent")
        ],
    })
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    assert NinaOrchestrator().execute(task)["status"] == "BLOCK"


def test_nina_explicit_llm_accepts_complete_real_trace(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "real-response",
        "execution": [
            {"agent": agent, "invocation_type": "real_llm", "provider": "ollama",
             "model": "qwen", "response_id": f"response-{agent}"}
            for agent in ("codeact", "react", "agentic_rag",
                          "mcp_tool_use", "self_reflection", "multi_agent")
        ],
    })
    task = NinaTask.create("tenant-1", "review evidence", ["llm_agent"])
    assert NinaOrchestrator().execute(task)["status"] == "VERIFIED"


def test_nina_rejects_incomplete_six_agent_trace(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "incomplete",
        "execution": [{"agent": "codeact", "invocation_type": "local_deterministic_model"}],
    })
    task = NinaTask.create("tenant-1", "2+2", ["safe_expression"])
    result = NinaOrchestrator().execute(task)
    assert result["status"] == "BLOCK"


def test_nina_non_llm_task_keeps_existing_deterministic_contract(monkeypatch):
    import app.nina as nina_module
    monkeypatch.setattr(nina_module, "run_agent_task", lambda tenant, task, **kwargs: {
        "status": "VERIFIED", "run_id": "deterministic",
        "execution": [
            {"agent": agent, "invocation_type": "local_deterministic_model"}
            for agent in ("codeact", "react", "agentic_rag",
                          "mcp_tool_use", "self_reflection", "multi_agent")
        ],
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
        return {
            "status": "VERIFIED",
            "execution": [
                {"agent": agent, "invocation_type": "local_deterministic_model"}
                for agent in ("codeact", "react", "agentic_rag",
                              "mcp_tool_use", "self_reflection", "multi_agent")
            ],
        }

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
    empty = run_agent_task("tenant-1", "task", allowed_tools=[])
    assert malformed["status"] == "BLOCK"
    assert unknown["status"] == "BLOCK"
    assert empty["status"] == "BLOCK"



def _fake_nina_evidence_rows(authorized, *, unauthorized_mcp=False):
    from app.agent_runtime import AGENT_ROLES

    digest = "a" * 64
    commit = "c" * 40
    start_payload = {
        "run_id": "run-1",
        "source_commit": commit,
        "task_digest": digest,
        "authorization_mode": "NINA_ALLOWLIST",
        "authorized_capabilities": list(authorized),
    }
    rows = [SimpleNamespace(
        id="start", tenant_id="tenant-1", seq=1, prev_hash="0" * 64,
        record_hash="b" * 64, record_type="execution.run.start",
        payload_json=json.dumps(start_payload),
    )]
    selected = [(rows[0], start_payload)]
    for index, agent in enumerate(AGENT_ROLES, start=1):
        capability = {
            "codeact": "executed_safe_expression" if "safe_expression" in authorized else "not_invoked",
            "react": "reason_act_observe",
            "agentic_rag": "not_invoked",
            "mcp_tool_use": "invoked_tool" if unauthorized_mcp else "not_invoked",
            "self_reflection": "checked_previous_output",
            "multi_agent": "aggregated_agent_outputs",
        }[agent]
        payload = {
            "run_id": "run-1", "agent": agent, "capability": capability,
            "tool": "test-tool", "tool_output": "PASS" if agent == "self_reflection" else "NOT_REQUESTED",
            "result": "test", "status": "RECORDED",
            "agent_instance_id": f"instance-{index}", "execution_boundary": "in_process",
            "context_digest": f"{index:064x}", "task_digest": digest,
            "input_digest": digest, "model_output_digest": digest,
            "invocation_type": "local_deterministic_model", "model": "deterministic",
            "provider": "local", "response_id": None, "commit": commit,
            "model_output_role": "advisory_only", "action_result_source": "registered_capability",
            "authorization_mode": "NINA_ALLOWLIST",
            "authorized_capabilities": list(authorized),
        }
        row = SimpleNamespace(
            id=f"agent-{index}", tenant_id="tenant-1", seq=index + 1,
            prev_hash="b" * 64, record_hash="b" * 64,
            record_type=f"agent.{agent}", payload_json=json.dumps(payload),
        )
        rows.append(row)
        selected.append((row, payload))
    end_payload = {"run_id": "run-1", "status": "COMPLETED", "completed_agent_count": 6}
    end_row = SimpleNamespace(
        id="end", tenant_id="tenant-1", seq=8, prev_hash="b" * 64,
        record_hash="b" * 64, record_type="execution.run.end",
        payload_json=json.dumps(end_payload),
    )
    rows.append(end_row)
    selected.append((end_row, end_payload))
    return rows, selected


def test_nina_evidence_verifier_accepts_consistent_allowlist(monkeypatch):
    import app.agent_runtime as runtime

    rows, selected = _fake_nina_evidence_rows(["safe_expression"])
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "c" * 40)
    monkeypatch.setattr(runtime, "_run_evidence_rows", lambda tenant, run: (rows, selected))
    monkeypatch.setattr(runtime, "verify_chain", lambda chain: (True, "ok"))
    monkeypatch.setattr(runtime, "trusted_record", lambda record: True)

    result = runtime.verify_agent_run("tenant-1", "run-1")
    assert result["status"] == "VERIFIED"


def test_nina_evidence_verifier_rejects_deterministic_fallback_when_llm_authorized(monkeypatch):
    import app.agent_runtime as runtime

    rows, selected = _fake_nina_evidence_rows(["safe_expression", "llm_agent"])
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "c" * 40)
    monkeypatch.setattr(runtime, "_run_evidence_rows", lambda tenant, run: (rows, selected))
    monkeypatch.setattr(runtime, "verify_chain", lambda chain: (True, "ok"))
    monkeypatch.setattr(runtime, "trusted_record", lambda record: True)

    result = runtime.verify_agent_run("tenant-1", "run-1")
    assert result["status"] == "BLOCK"
    assert "did not produce a real response" in result["reason"]


def test_nina_evidence_verifier_rejects_agent_task_digest_mismatch(monkeypatch):
    import app.agent_runtime as runtime

    rows, selected = _fake_nina_evidence_rows(["safe_expression"])
    row, payload = selected[1]
    payload = {**payload, "task_digest": "f" * 64}
    row.payload_json = json.dumps(payload)
    selected[1] = (row, payload)
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "c" * 40)
    monkeypatch.setattr(runtime, "_run_evidence_rows", lambda tenant, run: (rows, selected))
    monkeypatch.setattr(runtime, "verify_chain", lambda chain: (True, "ok"))
    monkeypatch.setattr(runtime, "trusted_record", lambda record: True)

    result = runtime.verify_agent_run("tenant-1", "run-1")
    assert result["status"] == "BLOCK"
    assert result["reason"] == "agent task digest does not match run start"


def test_nina_evidence_verifier_rejects_inconsistent_capability_label(monkeypatch):
    import app.agent_runtime as runtime

    rows, selected = _fake_nina_evidence_rows(["safe_expression"])
    row, payload = selected[1]
    payload = {**payload, "capability": "not_invoked"}
    row.payload_json = json.dumps(payload)
    selected[1] = (row, payload)
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "c" * 40)
    monkeypatch.setattr(runtime, "_run_evidence_rows", lambda tenant, run: (rows, selected))
    monkeypatch.setattr(runtime, "verify_chain", lambda chain: (True, "ok"))
    monkeypatch.setattr(runtime, "trusted_record", lambda record: True)

    result = runtime.verify_agent_run("tenant-1", "run-1")
    assert result["status"] == "BLOCK"
    assert result["reason"] == "unexpected NINA capability label for codeact"


def test_nina_evidence_verifier_rejects_empty_allowlist(monkeypatch):
    import app.agent_runtime as runtime

    rows, selected = _fake_nina_evidence_rows([])
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "c" * 40)
    monkeypatch.setattr(runtime, "_run_evidence_rows", lambda tenant, run: (rows, selected))
    monkeypatch.setattr(runtime, "verify_chain", lambda chain: (True, "ok"))
    monkeypatch.setattr(runtime, "trusted_record", lambda record: True)

    result = runtime.verify_agent_run("tenant-1", "run-1")
    assert result["status"] == "BLOCK"
    assert "authorization evidence" in result["reason"]


def test_nina_evidence_verifier_rejects_unauthorized_mcp_record(monkeypatch):
    import app.agent_runtime as runtime

    rows, selected = _fake_nina_evidence_rows(["safe_expression"], unauthorized_mcp=True)
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "c" * 40)
    monkeypatch.setattr(runtime, "_run_evidence_rows", lambda tenant, run: (rows, selected))
    monkeypatch.setattr(runtime, "verify_chain", lambda chain: (True, "ok"))
    monkeypatch.setattr(runtime, "trusted_record", lambda record: True)

    result = runtime.verify_agent_run("tenant-1", "run-1")
    assert result["status"] == "BLOCK"
    assert "unauthorized MCP" in result["reason"]
