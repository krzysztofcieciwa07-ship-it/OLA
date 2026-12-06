"""Shared deny-by-default dispatch boundary for registered execution actions."""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Callable

from .execution_safety_gate import ExecutionDecision


class ExecutionPolicyDispatcher:
    """Invoke only server-registered handlers through the safety gate.

    Request data selects a registered action but can never supply an executable
    callback or extend the handler registry. before_effect is reserved for
    trusted server-side audit work and runs only after the gate authorizes the
    action, immediately before the registered handler.
    """

    def __init__(self, *, gate, handlers: Mapping[str, Callable[..., Any]]):
        if not isinstance(handlers, Mapping) or not handlers:
            raise ValueError("execution handlers must be a non-empty mapping")
        registered = {}
        for action, handler in handlers.items():
            if (not isinstance(action, str) or not action.strip()
                    or not callable(handler)):
                raise ValueError("execution handler registration is invalid")
            registered[action] = handler
        self._gate = gate
        self._handlers = MappingProxyType(registered)

    def execute(
        self,
        *,
        agent_id: str,
        action: str,
        allowed_actions: tuple[str, ...],
        context: Mapping[str, Any],
        risk: str = "LOW",
        before_effect: Callable[[], None] | None = None,
    ) -> ExecutionDecision:
        """Authorize and run exactly one registered effect or return BLOCK."""
        if (not isinstance(agent_id, str) or not agent_id.strip()
                or not isinstance(action, str) or not action.strip()):
            return ExecutionDecision(status="BLOCK")
        if (not isinstance(allowed_actions, (tuple, list)) or not allowed_actions
                or any(not isinstance(item, str) or not item.strip()
                       for item in allowed_actions)
                or len(set(allowed_actions)) != len(allowed_actions)):
            return ExecutionDecision(status="BLOCK")
        if action not in allowed_actions or action not in self._handlers:
            return ExecutionDecision(status="BLOCK")
        if not isinstance(context, Mapping):
            return ExecutionDecision(status="BLOCK")
        call_context = dict(context)
        if any(not isinstance(key, str) for key in call_context):
            return ExecutionDecision(status="BLOCK")
        if before_effect is not None and not callable(before_effect):
            return ExecutionDecision(status="BLOCK")

        handler = self._handlers[action]

        def effect():
            if before_effect is not None:
                before_effect()
            return handler(**call_context)

        decision = self._gate.execute(
            agent_id=agent_id,
            action=action,
            effect=effect,
            risk=risk,
            human_approved=False,
        )
        if not isinstance(decision, ExecutionDecision):
            return ExecutionDecision(status="BLOCK")
        if decision.status == "ALLOW" and (
            type(decision.side_effect_count) is not int
            or decision.side_effect_count != 1
        ):
            return ExecutionDecision(status="BLOCK")
        return decision
