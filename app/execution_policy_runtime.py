"""One shared policy dispatcher for agent and NINA capability execution."""
from .execution_policy import ExecutionPolicyDispatcher
from .execution_safety_gate import ExecutionSafetyGate
from .nina_capability_runtime import build_nina_capability_handlers, SUPPORTED_CAPABILITIES


def _execute_agent_run(*, tenant_id, task):
    from . import agent_runtime

    return agent_runtime.run_agent_task(tenant_id, task)


_handlers = {
    "run_agent_task": _execute_agent_run,
    **build_nina_capability_handlers(),
}
AGENT_RUN_GATE = ExecutionSafetyGate(
    allowed_actions={"run_agent_task", *SUPPORTED_CAPABILITIES},
)
AGENT_RUN_DISPATCHER = ExecutionPolicyDispatcher(
    gate=AGENT_RUN_GATE,
    handlers=_handlers,
)
