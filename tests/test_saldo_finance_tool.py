import pytest

from app.nina import NinaOrchestrator, NinaTask, REGISTERED_TOOLS, REGISTERED_WORKFLOW_TOOLS
from app.nina_workflow import run_nina_workflow
from app.workflow_engine import WorkflowNode, WorkflowPlanError


def test_saldo_finance_context_is_registered_only_for_gated_workflows():
    assert "saldo.finance_context" not in REGISTERED_TOOLS
    assert "saldo.finance_context" in REGISTERED_WORKFLOW_TOOLS
    task = NinaTask.create("tenant-owner", "Analyse company finances", ["saldo.finance_context"])
    assert NinaOrchestrator().plan(task).status == "BLOCK"
    decision = NinaOrchestrator(registered_tools=REGISTERED_WORKFLOW_TOOLS).plan(task)
    assert decision.status == "ALLOW"
    assert decision.allowed_tools == ("saldo.finance_context",)


def test_nina_workflow_executes_only_compact_saldo_summary_for_bound_tenant(monkeypatch):
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "a" * 40)
    expected_summary = {
        "schema_version": "1.0",
        "source": {"system": "saldo_finance_hub", "version": "1.4.0"},
        "totals": {
            "business": {"EUR": {"income_minor": 9900, "expense_minor": 2599, "transfer_minor": 0, "count": 2}}
        },
        "transaction_count": 2,
        "sync": {"latest_status": "succeeded", "runs_count": 1},
        "audit": {"events_count": 3},
    }
    calls = []

    from app import saldo_finance
    monkeypatch.setattr(
        saldo_finance, "get_saldo_finance_summary",
        lambda tenant_id: calls.append(tenant_id) or expected_summary,
        raising=False,
    )
    nodes = (WorkflowNode("finance", "saldo.finance_context", "summary", ()),)
    writes = []

    result = run_nina_workflow(
        tenant_id="tenant-owner",
        requester_id="requester-owner",
        goal="Summarize the business cash position",
        allowed_tools=["saldo.finance_context"],
        append=lambda tenant, event, payload: writes.append((tenant, event, payload)) or {"id": str(len(writes))},
        planner=lambda goal, tools: (nodes, {"provider": "ollama", "model": "qwen", "response_id": "plan-1"}),
    )

    assert result["status"] == "COMPLETED_UNVERIFIED"
    assert result["results"]["finance"] == expected_summary
    assert calls == ["tenant-owner"]
    completed = next(item[2] for item in writes if item[1] == "task.completed")
    assert completed["output"] == expected_summary
    assert "description" not in str(completed["output"])


def test_saldo_finance_tool_rejects_freeform_arguments(monkeypatch):
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "b" * 40)
    from app import saldo_finance
    calls = []
    monkeypatch.setattr(
        saldo_finance, "get_saldo_finance_summary",
        lambda tenant_id: calls.append(tenant_id) or {},
        raising=False,
    )
    nodes = (WorkflowNode("finance", "saldo.finance_context", "show every raw transaction", ()),)
    with pytest.raises(WorkflowPlanError, match="summary"):
        run_nina_workflow(
            tenant_id="tenant-owner",
            requester_id="requester-owner",
            goal="Read finances",
            allowed_tools=["saldo.finance_context"],
            append=lambda *args: {"id": "evidence-1"},
            planner=lambda goal, tools: (nodes, {"provider": "test", "model": "test", "response_id": "plan-2"}),
        )
    assert calls == []


def test_saldo_finance_tool_is_not_granted_to_standard_nina_or_when_not_requested():
    standard_task = NinaTask.create("tenant-owner", "Do a normal task", ["safe_expression"])
    standard_decision = NinaOrchestrator().plan(standard_task)
    assert standard_decision.status == "ALLOW"
    assert "saldo.finance_context" not in standard_decision.allowed_tools

    blocked_task = NinaTask.create("tenant-owner", "Do not grant finance access", ["saldo.finance_context"])
    assert NinaOrchestrator().plan(blocked_task).status == "BLOCK"



def test_feature_gated_nina_route_passes_explicit_saldo_capability(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main as ola_main

    monkeypatch.setenv("OLA_PARALLEL_WORKFLOWS_ENABLED", "1")
    monkeypatch.setattr(ola_main, "identity_from_key", lambda _key: ("tenant-owner", "requester-owner"))
    captured = {}

    def fake_run(**kwargs):
        captured.update(kwargs)
        return {"status": "COMPLETED_UNVERIFIED", "verified": False}

    monkeypatch.setattr(ola_main, "run_nina_workflow", fake_run)
    client = TestClient(ola_main.app)
    response = client.post(
        "/nina-workflow",
        headers={"X-API-Key": "valid-tenant-key"},
        json={
            "task": "Summarize private and business finances by currency",
            "requested_tools": ["saldo.finance_context", "llm_agent"],
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "COMPLETED_UNVERIFIED"
    assert captured["tenant_id"] == "tenant-owner"
    assert captured["requester_id"] == "requester-owner"
    assert captured["allowed_tools"] == ("saldo.finance_context", "llm_agent")



def _finance_then_llm_nodes():
    return (
        WorkflowNode("finance", "saldo.finance_context", "summary", ()),
        WorkflowNode("analysis", "llm_agent", "Analyse the financial summary", ("finance",)),
        WorkflowNode("review", "llm_agent", "Review the analysis", ("analysis",)),
    )


def _run_sensitive_workflow(monkeypatch, *, provider, remote_opt_in=None, ollama_url=None):
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "c" * 40)
    monkeypatch.setenv("OLA_LLM_PROVIDER", provider)
    if remote_opt_in is None:
        monkeypatch.delenv("OLA_SALDO_ALLOW_REMOTE_LLM", raising=False)
    else:
        monkeypatch.setenv("OLA_SALDO_ALLOW_REMOTE_LLM", remote_opt_in)
    if ollama_url is not None:
        monkeypatch.setenv("OLLAMA_BASE_URL", ollama_url)

    from app import saldo_finance
    monkeypatch.setattr(
        saldo_finance, "get_saldo_finance_summary",
        lambda tenant_id: {"totals": {"business": {"EUR": {"expense_minor": 2599}}}},
        raising=False,
    )
    executor_calls = []

    def executor(node, deps):
        executor_calls.append((node.id, deps))
        return {"analysis": "summary reviewed", "provider": provider}

    result = run_nina_workflow(
        tenant_id="tenant-owner",
        requester_id="requester-owner",
        goal="Analyse company finances",
        allowed_tools=["saldo.finance_context", "llm_agent"],
        append=lambda tenant, event, payload: {"id": str(len(executor_calls) + 1)},
        planner=lambda goal, tools: (
            _finance_then_llm_nodes(),
            {"provider": "ollama", "model": "qwen", "response_id": "plan-3"},
        ),
        executor=executor,
    )
    return result, executor_calls


def test_nina_blocks_remote_llm_from_receiving_finance_context_by_default(monkeypatch):
    result, executor_calls = _run_sensitive_workflow(monkeypatch, provider="openai")
    assert result["status"] == "BLOCK"
    assert result["failed"]["analysis"] == "WorkflowPlanError"
    assert executor_calls == []


def test_nina_allows_local_ollama_for_sensitive_finance_context(monkeypatch):
    result, executor_calls = _run_sensitive_workflow(
        monkeypatch, provider="ollama", ollama_url="http://127.0.0.1:11434",
    )
    assert result["status"] == "COMPLETED_UNVERIFIED"
    assert [call[0] for call in executor_calls] == ["analysis", "review"]
    assert executor_calls[0][1]["finance"]["totals"]["business"]["EUR"]["expense_minor"] == 2599


def test_nina_allows_remote_llm_finance_flow_only_with_explicit_opt_in(monkeypatch):
    result, executor_calls = _run_sensitive_workflow(
        monkeypatch, provider="openai", remote_opt_in="1",
    )
    assert result["status"] == "COMPLETED_UNVERIFIED"
    assert [call[0] for call in executor_calls] == ["analysis", "review"]
