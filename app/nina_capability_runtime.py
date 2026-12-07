"""NINA's capability-scoped runtime. Every effect crosses the shared dispatcher."""
import hashlib
import json
import re
import uuid

from .runtime_provenance import runtime_source_commit


SUPPORTED_CAPABILITIES = (
    "safe_expression",
    "local_mcp_tool_registry.sha256",
    "llm_agent",
)
CAPABILITY_RISKS = {
    "safe_expression": "LOW",
    "local_mcp_tool_registry.sha256": "LOW",
    "llm_agent": "MEDIUM",
}
NINA_AGENT_ID = "agent-001"


class CapabilityExecutionError(RuntimeError):
    """A registered capability could not complete its bounded operation."""


def _sha256_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_digest(value):
    encoded = json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        allow_nan=False,
    )
    return _sha256_text(encoded)


def _execute_safe_expression(*, tenant_id, task, prior_result, planner_context):
    from . import agent_runtime

    output = agent_runtime._safe_expression(task)
    return {
        "capability": "safe_expression",
        "tool": "safe_expression",
        "tool_output": output,
        "result": output,
        "invocation_type": "capability_only",
    }


def _execute_sha256(*, tenant_id, task, prior_result, planner_context):
    from . import agent_runtime

    value = task if prior_result is None else prior_result
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False)
    output = agent_runtime._mcp_tool_call("sha256", {"value": value})
    return {
        "capability": "local_mcp_tool_registry.sha256",
        "tool": "local_mcp_tool_registry.sha256",
        "tool_output": output,
        "result": output,
        "invocation_type": "capability_only",
    }


def _execute_llm_agent(*, tenant_id, task, prior_result, planner_context):
    from . import agent_runtime

    if not isinstance(planner_context, dict):
        raise CapabilityExecutionError("llm_agent requires trusted server context")
    agent_name = planner_context.get("agent", "nina_capability")
    if (
        not isinstance(agent_name, str)
        or re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,39}", agent_name) is None
    ):
        raise CapabilityExecutionError("llm_agent agent identity is invalid")
    response = agent_runtime._invoke_llm(agent_name, task, planner_context)
    if (
        not isinstance(response, dict)
        or response.get("invocation_type") != "real_llm"
        or not isinstance(response.get("response_id"), str)
        or not response["response_id"].strip()
        or not isinstance(response.get("provider"), str)
        or not response["provider"].strip()
        or not isinstance(response.get("model"), str)
        or not response["model"].strip()
        or not isinstance(response.get("output"), str)
        or not response["output"]
    ):
        raise CapabilityExecutionError(
            "llm_agent requires a real provider response and response id"
        )
    return {
        "capability": "llm_agent",
        "tool": "llm_agent",
        "tool_output": response["output"],
        "result": response["output"],
        "invocation_type": "real_llm",
        "provider": response["provider"],
        "model": response["model"],
        "response_id": response["response_id"],
        "prompt_digest": response.get("prompt_digest"),
    }


def build_nina_capability_handlers():
    """Return server-owned capability handlers; request data cannot extend them."""
    return {
        "safe_expression": _execute_safe_expression,
        "local_mcp_tool_registry.sha256": _execute_sha256,
        "llm_agent": _execute_llm_agent,
    }


def run_nina_capability_task(task, *, dispatcher, append):
    """Run requested capabilities in order, persisting a lifecycle around each effect.

    A durable capability.started event is written by the dispatcher's
    before_effect callback. If it cannot be written, the capability handler
    never runs. Completion/finalization failures are surfaced as
    FINALIZATION_PENDING and are never retried in this call.
    """
    if not callable(append):
        raise ValueError("trusted evidence append callback is required")
    if dispatcher is None or not callable(getattr(dispatcher, "execute", None)):
        raise ValueError("shared execution dispatcher is required")

    tenant_id = getattr(task, "tenant_id", None)
    task_id = getattr(task, "task_id", None)
    task_text = getattr(task, "task", None)
    raw_tools = getattr(task, "requested_tools", None)
    if (
        not isinstance(tenant_id, str) or not tenant_id.strip()
        or not isinstance(task_id, str) or not task_id.strip()
        or not isinstance(task_text, str) or not task_text.strip()
        or not isinstance(raw_tools, tuple) or not raw_tools
        or len(raw_tools) > len(SUPPORTED_CAPABILITIES)
        or any(not isinstance(tool, str) or tool not in SUPPORTED_CAPABILITIES
               for tool in raw_tools)
        or len(set(raw_tools)) != len(raw_tools)
    ):
        raise ValueError("invalid NINA capability task contract")

    requested_tools = tuple(raw_tools)
    source_commit = runtime_source_commit()
    if not isinstance(source_commit, str) or re.fullmatch(r"[0-9a-f]{40}", source_commit) is None:
        return {
            "run_id": None, "status": "BLOCK",
            "reason": "runtime source identity unavailable",
            "execution": [], "final_result": None,
        }

    run_id = str(uuid.uuid4())
    task_digest = _sha256_text(task_text)
    tools_list = list(requested_tools)
    tools_digest = _canonical_digest(tools_list)
    identity = {
        "tenant_id": tenant_id,
        "run_id": run_id,
        "task_id": task_id,
        "task_digest": task_digest,
        "requested_tools": tools_list,
        "requested_tools_digest": tools_digest,
        "source_commit": source_commit,
    }
    evidence_ids = []
    started_effects = []
    completed_effects = []
    failed_effects = []
    execution = []
    final_result = None
    prior_result_digest = _canonical_digest(None)
    terminal_status = "COMPLETED"
    finalization_pending = False

    def persist(record_type, extra):
        payload = {"event": record_type, **identity, **extra}
        saved = append(tenant_id, record_type, payload)
        if (
            not isinstance(saved, dict)
            or not isinstance(saved.get("id"), str)
            or not saved["id"]
            or not isinstance(saved.get("record_hash"), str)
            or not saved["record_hash"]
        ):
            raise RuntimeError("NINA lifecycle evidence write was not confirmed")
        evidence_ids.append(saved["id"])
        return saved

    try:
        persist("execution.nina.run.start", {"status": "STARTED"})
    except Exception as exc:
        return {
            "run_id": run_id,
            "status": "BLOCK",
            "reason": f"run-start evidence unavailable: {type(exc).__name__}",
            "source_commit": source_commit,
            "task_digest": task_digest,
            "requested_tools": tools_list,
            "execution": [],
            "final_result": None,
            "evidence_ids": [],
        }

    for ordinal, capability in enumerate(requested_tools):
        effect_id = str(uuid.uuid4())
        started = False

        def record_started():
            nonlocal started
            persist(
                "execution.nina.capability.started",
                {
                    "capability": capability,
                    "effect_id": effect_id,
                    "ordinal": ordinal,
                    "input_digest": _canonical_digest({
                        "task_digest": task_digest,
                        "prior_result_digest": prior_result_digest,
                    }),
                },
            )
            started = True
            started_effects.append(effect_id)

        context = {
            "tenant_id": tenant_id,
            "task": task_text,
            "prior_result": final_result,
            "planner_context": {
                "task_id": task_id,
                "tenant_id": tenant_id,
                "requested_tools": tools_list,
                "requested_tools_digest": tools_digest,
                "prior_result": final_result,
            },
        }

        try:
            decision = dispatcher.execute(
                agent_id=NINA_AGENT_ID,
                action=capability,
                allowed_actions=requested_tools,
                context=context,
                risk=CAPABILITY_RISKS[capability],
                before_effect=record_started,
            )
        except Exception as exc:
            if not started:
                finalization_pending = True
                terminal_status = "FINALIZATION_PENDING"
                break
            try:
                persist(
                    "execution.nina.capability.failed",
                    {
                        "capability": capability,
                        "effect_id": effect_id,
                        "ordinal": ordinal,
                        "error_class": type(exc).__name__,
                    },
                )
                failed_effects.append(effect_id)
                terminal_status = "FAILED"
            except Exception:
                finalization_pending = True
                terminal_status = "FINALIZATION_PENDING"
            break

        if (
            not started
            or getattr(decision, "status", None) != "ALLOW"
            or type(getattr(decision, "side_effect_count", None)) is not int
            or decision.side_effect_count != 1
        ):
            terminal_status = "BLOCKED"
            break

        output = decision.result
        if not isinstance(output, dict) or output.get("capability") != capability:
            finalization_pending = True
            terminal_status = "FINALIZATION_PENDING"
            break

        tool_output = output.get("tool_output")
        output_digest = _canonical_digest(tool_output)
        completion = {
            "capability": capability,
            "effect_id": effect_id,
            "ordinal": ordinal,
            "output_digest": output_digest,
            "invocation_type": output.get("invocation_type"),
        }
        if capability == "llm_agent":
            completion.update({
                "provider": output.get("provider"),
                "model": output.get("model"),
                "response_id": output.get("response_id"),
                "prompt_digest": output.get("prompt_digest"),
            })
        try:
            persist("execution.nina.capability.completed", completion)
        except Exception:
            finalization_pending = True
            terminal_status = "FINALIZATION_PENDING"
            break

        completed_effects.append(effect_id)
        prior_result_digest = output_digest
        execution.append({
            **output,
            "effect_id": effect_id,
            "ordinal": ordinal,
            "output_digest": output_digest,
        })
        final_result = tool_output

    if finalization_pending:
        terminal_status = "FINALIZATION_PENDING"
    elif failed_effects:
        terminal_status = "FAILED"
    elif terminal_status == "COMPLETED" and len(completed_effects) != len(requested_tools):
        terminal_status = "BLOCKED"

    try:
        persist(
            "execution.nina.run.end",
            {
                "status": terminal_status,
                "started_count": len(started_effects),
                "completed_count": len(completed_effects),
                "failed_count": len(failed_effects),
                "effect_ids": list(started_effects),
            },
        )
    except Exception as exc:
        terminal_status = "FINALIZATION_PENDING"
        finalization_pending = True
        reason = f"run-end evidence unavailable: {type(exc).__name__}"
    else:
        reason = None

    return {
        "run_id": run_id,
        "status": terminal_status,
        "reason": reason,
        "tenant_id": tenant_id,
        "task_id": task_id,
        "task": task_text,
        "task_digest": task_digest,
        "source_commit": source_commit,
        "requested_tools": tools_list,
        "requested_tools_digest": tools_digest,
        "execution": execution,
        "final_result": final_result,
        "evidence_ids": evidence_ids,
        "started_count": len(started_effects),
        "completed_count": len(completed_effects),
        "failed_count": len(failed_effects),
        "finalization_pending": finalization_pending,
    }
