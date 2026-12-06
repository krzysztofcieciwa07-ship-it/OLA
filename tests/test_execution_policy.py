from app.execution_policy import ExecutionPolicyDispatcher
from app.execution_safety_gate import ExecutionSafetyGate


def test_registered_handler_runs_after_trusted_audit_callback_once():
    events = []
    result_value = {"value": "calculated"}

    def handler(*, value):
        events.append(("handler", value))
        return result_value

    def before_effect():
        events.append(("audit", "persisted"))

    dispatcher = ExecutionPolicyDispatcher(
        gate=ExecutionSafetyGate(allowed_actions={"safe_expression"}),
        handlers={"safe_expression": handler},
    )

    decision = dispatcher.execute(
        agent_id="agent-001",
        action="safe_expression",
        allowed_actions=("safe_expression",),
        context={"value": "calculated"},
        before_effect=before_effect,
    )

    assert decision.status == "ALLOW"
    assert decision.side_effect_count == 1
    assert decision.result is result_value
    assert events == [("audit", "persisted"), ("handler", "calculated")]


def test_dispatcher_blocks_unregistered_action_without_any_callback():
    events = []

    def handler(**_context):
        events.append("handler")

    dispatcher = ExecutionPolicyDispatcher(
        gate=ExecutionSafetyGate(allowed_actions={"safe_expression"}),
        handlers={"safe_expression": handler},
    )

    decision = dispatcher.execute(
        agent_id="agent-001",
        action="shell",
        allowed_actions=("shell",),
        context={},
        before_effect=lambda: events.append("audit"),
    )

    assert decision.status == "BLOCK"
    assert decision.side_effect_count == 0
    assert events == []


def test_dispatcher_enforces_request_specific_allowlist():
    events = []

    def handler(**_context):
        events.append("handler")

    dispatcher = ExecutionPolicyDispatcher(
        gate=ExecutionSafetyGate(allowed_actions={"safe_expression"}),
        handlers={"safe_expression": handler},
    )

    decision = dispatcher.execute(
        agent_id="agent-001",
        action="safe_expression",
        allowed_actions=("llm_agent",),
        context={},
        before_effect=lambda: events.append("audit"),
    )

    assert decision.status == "BLOCK"
    assert decision.side_effect_count == 0
    assert events == []


def test_dispatcher_rejects_duplicate_or_malformed_allowlists():
    events = []

    def handler(**_context):
        events.append("handler")

    dispatcher = ExecutionPolicyDispatcher(
        gate=ExecutionSafetyGate(allowed_actions={"safe_expression"}),
        handlers={"safe_expression": handler},
    )

    duplicate = dispatcher.execute(
        agent_id="agent-001",
        action="safe_expression",
        allowed_actions=("safe_expression", "safe_expression"),
        context={},
        before_effect=lambda: events.append("audit"),
    )
    malformed = dispatcher.execute(
        agent_id="agent-001",
        action="safe_expression",
        allowed_actions=("safe_expression", ""),
        context={},
        before_effect=lambda: events.append("audit"),
    )

    assert duplicate.status == "BLOCK"
    assert malformed.status == "BLOCK"
    assert events == []


def test_dispatcher_never_accepts_high_risk_from_server_audit_callback():
    events = []

    def handler(**_context):
        events.append("handler")

    dispatcher = ExecutionPolicyDispatcher(
        gate=ExecutionSafetyGate(allowed_actions={"run_agent_task"}),
        handlers={"run_agent_task": handler},
    )

    decision = dispatcher.execute(
        agent_id="agent-001",
        action="run_agent_task",
        allowed_actions=("run_agent_task",),
        context={},
        risk="HIGH",
        before_effect=lambda: events.append("audit"),
    )

    assert decision.status == "REVIEW"
    assert decision.side_effect_count == 0
    assert events == []
