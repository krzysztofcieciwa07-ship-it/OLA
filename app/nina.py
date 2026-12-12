from dataclasses import dataclass
import uuid

from .agent_runtime import run_agent_task


REGISTERED_TOOLS = ("safe_expression", "local_mcp_tool_registry.sha256", "llm_agent")


@dataclass(frozen=True)
class NinaTask:
    task_id: str
    tenant_id: str
    task: str
    requested_tools: tuple[str, ...]

    @classmethod
    def create(cls, tenant_id: str, task: str, requested_tools: list[str] | tuple[str, ...]):
        if not isinstance(task, str) or not task.strip():
            raise ValueError("task is required")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id is required")
        if (not isinstance(requested_tools, (list, tuple))
                or any(not isinstance(tool, str) or not tool.strip() for tool in requested_tools)):
            raise ValueError("requested_tools must contain only non-empty strings")
        if not requested_tools:
            raise ValueError("requested_tools must not be empty")
        if len(requested_tools) > len(REGISTERED_TOOLS):
            raise ValueError("requested_tools must be bounded")
        if len(set(requested_tools)) != len(requested_tools):
            raise ValueError("requested_tools must not contain duplicates")
        return cls(
            task_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            task=task.strip(),
            requested_tools=tuple(requested_tools),
        )


@dataclass(frozen=True)
class NinaDecision:
    status: str
    reason: str
    allowed_tools: tuple[str, ...]


class NinaOrchestrator:
    """Bounded orchestration facade over the existing OLA runtime.

    NINA decides which registered capabilities may be requested. It does not
    manufacture verification and it does not bypass the OLA execution gate.
    """

    def __init__(self, registered_tools: tuple[str, ...] = REGISTERED_TOOLS):
        self._registered_tools = tuple(registered_tools)

    def plan(self, task: NinaTask) -> NinaDecision:
        unknown = tuple(tool for tool in task.requested_tools if tool not in self._registered_tools)
        if unknown:
            return NinaDecision(
                status="BLOCK",
                reason=f"unknown tool: {', '.join(unknown)}",
                allowed_tools=(),
            )
        return NinaDecision(
            status="ALLOW",
            reason="all requested tools are registered",
            allowed_tools=task.requested_tools,
        )

    def execute(self, task: NinaTask):
        decision = self.plan(task)
        if decision.status != "ALLOW":
            return {
                "task_id": task.task_id,
                "decision": decision,
                "status": "BLOCK",
                "reason": decision.reason,
            }
        # The planner decision is the authorization source; pass its immutable
        # allowlist to the runtime so enforcement happens at each capability dispatch.
        runtime = run_agent_task(task.tenant_id, task.task, allowed_tools=decision.allowed_tools)
        status = runtime.get("status", "UNKNOWN")
        events = runtime.get("execution")
        expected_agents = (
            "codeact", "react", "agentic_rag",
            "mcp_tool_use", "self_reflection", "multi_agent",
        )
        if (not isinstance(events, list)
                or len(events) != len(expected_agents)
                or any(not isinstance(event, dict) for event in events)
                or tuple(event.get("agent") for event in events) != expected_agents):
            status = "BLOCK"
        # A complete six-agent record is not proof of an authorized provider
        # call. Every agent must carry its own real response when llm_agent was
        # explicitly granted; deterministic fallback fails closed.
        if "llm_agent" in task.requested_tools:
            if (not isinstance(events, list) or any(
                not isinstance(event, dict)
                or event.get("invocation_type") != "real_llm"
                or not isinstance(event.get("response_id"), str)
                or not event.get("response_id")
                for event in events
            )):
                status = "BLOCK"
        return {
            "task_id": task.task_id,
            "decision": decision,
            "status": status,
            "runtime": runtime,
        }
