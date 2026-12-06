from dataclasses import dataclass
import uuid

from .nina_capability_runtime import run_nina_capability_task


REGISTERED_TOOLS = (
    "safe_expression",
    "local_mcp_tool_registry.sha256",
    "llm_agent",
)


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
        if not isinstance(requested_tools, (list, tuple)) or not requested_tools:
            raise ValueError("requested_tools must be a nonempty list")
        if (
            len(requested_tools) > len(REGISTERED_TOOLS)
            or any(not isinstance(tool, str) or not tool or tool != tool.strip()
                   for tool in requested_tools)
            or len(set(requested_tools)) != len(requested_tools)
        ):
            raise ValueError("requested_tools must be unique nonempty capability names")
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
    """Bounded orchestration facade; all production execution is dispatcher-bound."""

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

    def execute(self, task: NinaTask, *, dispatcher, append):
        decision = self.plan(task)
        if decision.status != "ALLOW":
            return {
                "task_id": task.task_id,
                "decision": decision,
                "status": "BLOCK",
                "reason": decision.reason,
            }
        runtime = run_nina_capability_task(
            task, dispatcher=dispatcher, append=append,
        )
        return {
            "task_id": task.task_id,
            "decision": decision,
            "status": runtime.get("status", "UNKNOWN"),
            "runtime": runtime,
        }
