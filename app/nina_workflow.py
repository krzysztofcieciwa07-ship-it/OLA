"""Feature-gated NINA DAG workflow; planner and nodes use the shared policy boundary."""
import hashlib
import json
import re
import uuid
from threading import Lock

from .nina_capability_runtime import CAPABILITY_RISKS, NINA_AGENT_ID
from .runtime_provenance import runtime_source_commit
from .workflow_engine import WorkflowEngine, WorkflowPlanError, validate_plan, _digest


SUPPORTED_WORKFLOW_TOOLS = frozenset({
    "safe_expression",
    "local_mcp_tool_registry.sha256",
    "llm_agent",
})


def model_plan(goal, tools, *, independent_only=False, invoke_llm=None):
    if invoke_llm is None:
        from .agent_runtime import _invoke_llm
        invoke_llm = _invoke_llm

    if not isinstance(goal, str) or not goal.strip() or len(goal) > 2000:
        raise WorkflowPlanError("invalid goal")
    contract = (
        'Respond with ONLY JSON: {"nodes":[{"id":"short_unique_id",'
        '"tool":"one_allowed_tool","task":"bounded instruction",'
        '"needs":[]}]}. Generate 1 to 16 useful nodes. '
        'Use dependencies only when needed and parallel independent work. '
        'Every needs entry MUST match an actual id of another node in the '
        'same plan; for independent nodes use needs:[]. '
        'No code fences, no prose. Never request tools outside allowed_tools.'
    )
    if independent_only:
        contract += (
            " The user needs independent work only: create TWO to FOUR "
            "independent llm_agent nodes with needs:[] for every node. "
            "Choose the node identities and the substantive tasks yourself. "
            "Do not create imaginary dependencies or extra joins."
        )
    rejection = None
    for attempt in range(1, 4):
        context = {"contract": contract, "allowed_tools": list(tools)}
        if independent_only:
            context["independent_only"] = True
        if rejection:
            context["revision"] = (
                f"Previous plan rejected: {rejection}. Generate a new plan with "
                "all needs referencing defined node ids (or [] for independent "
                "work), exact required fields, and only allowlisted tools."
            )
        try:
            response = invoke_llm("nina_dag_planner", goal, context)
        except Exception as exc:
            raise WorkflowPlanError(f"planner failed: {type(exc).__name__}") from exc
        if (
            not isinstance(response, dict)
            or response.get("invocation_type") != "real_llm"
            or not isinstance(response.get("response_id"), str)
            or not response["response_id"].strip()
            or not isinstance(response.get("output"), str)
            or not response["output"]
        ):
            raise WorkflowPlanError("real LLM planning and response provenance required")
        try:
            data = json.loads(response["output"])
        except (ValueError, TypeError):
            rejection = "planner output is not strict JSON"
            continue
        try:
            nodes = validate_plan(data, allowed_tools=set(tools))
            if independent_only and (
                not 2 <= len(nodes) <= 4
                or any(node.needs or node.tool != "llm_agent" for node in nodes)
            ):
                raise WorkflowPlanError("independent plan must have 2-4 root LLM nodes")
        except WorkflowPlanError as exc:
            rejection = str(exc)
            continue
        if (
            not isinstance(response.get("provider"), str) or not response["provider"].strip()
            or not isinstance(response.get("model"), str) or not response["model"].strip()
        ):
            raise WorkflowPlanError("planner provider/model provenance is incomplete")
        return nodes, {
            "provider": response["provider"],
            "model": response["model"],
            "response_id": response["response_id"],
            "prompt_digest": response.get("prompt_digest"),
            "attempts": attempt,
        }
    raise WorkflowPlanError(f"planner output invalid after 3 attempts: {rejection}")


def execute_registered_node(node, deps):
    """Legacy deterministic adapter retained for isolated unit tests only."""
    if node.tool == "safe_expression":
        from .agent_runtime import _safe_expression
        return _safe_expression(node.task)
    if node.tool == "local_mcp_tool_registry.sha256":
        from .agent_runtime import _mcp_tool_call
        value = json.dumps(deps, sort_keys=True) if deps else node.task
        return _mcp_tool_call("sha256", {"value": value})
    if node.tool == "llm_agent":
        from .agent_runtime import _invoke_llm
        response = _invoke_llm(node.id, node.task, {"upstream_results": deps})
        if (
            not response
            or response.get("invocation_type") != "real_llm"
            or not response.get("response_id")
            or not response.get("output")
        ):
            raise WorkflowPlanError("real subagent execution and response provenance required")
        return {
            "output": response["output"],
            "provider": response["provider"],
            "model": response["model"],
            "response_id": response["response_id"],
        }
    raise WorkflowPlanError("tool not permitted by workflow executor")


def _hash_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _has_full_effect_decision(decision):
    return (
        getattr(decision, "status", None) == "ALLOW"
        and type(getattr(decision, "side_effect_count", None)) is int
        and decision.side_effect_count == 1
        and isinstance(getattr(decision, "result", None), dict)
    )


def run_nina_workflow(
    *,
    tenant_id,
    requester_id,
    goal,
    allowed_tools,
    append,
    planner=None,
    executor=None,
    dispatcher=None,
    fetch_records=None,
    require_overlap=False,
    expected_provider=None,
):
    """Run a bounded DAG; production planner and every node cross shared policy."""
    if (
        not isinstance(allowed_tools, (list, tuple))
        or not allowed_tools
        or len(allowed_tools) > len(SUPPORTED_WORKFLOW_TOOLS)
        or any(not isinstance(tool, str) or not tool for tool in allowed_tools)
        or len(set(allowed_tools)) != len(allowed_tools)
        or not set(allowed_tools) <= SUPPORTED_WORKFLOW_TOOLS
    ):
        raise WorkflowPlanError("workflow capabilities are invalid or unregistered")
    if not isinstance(goal, str) or not goal.strip() or len(goal) > 2000:
        raise WorkflowPlanError("invalid goal")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise WorkflowPlanError("tenant identity is required")
    if not isinstance(requester_id, str) or not requester_id.strip():
        raise WorkflowPlanError("requester identity is required")
    if not callable(append):
        raise WorkflowPlanError("trusted evidence writer is required")

    source_commit = runtime_source_commit()
    if not isinstance(source_commit, str) or re.fullmatch(r"[0-9a-f]{40}", source_commit) is None:
        raise WorkflowPlanError("runtime source identity unavailable")

    # Explicit callback injection is retained only for deterministic unit tests.
    # The production route supplies the common dispatcher and no direct callbacks.
    test_adapter_mode = dispatcher is None and planner is not None and executor is not None
    if dispatcher is None and not test_adapter_mode:
        if planner is not None or executor is not None:
            raise WorkflowPlanError("custom workflow planner/executor pair is incomplete")
        from .execution_policy_runtime import AGENT_RUN_DISPATCHER
        dispatcher = AGENT_RUN_DISPATCHER
    if dispatcher is not None:
        if planner is not None or executor is not None:
            raise WorkflowPlanError("dispatcher mode does not accept direct planner/executor overrides")
        if "llm_agent" not in allowed_tools:
            raise WorkflowPlanError("workflow planning requires explicit llm_agent capability")

    run_id = str(uuid.uuid4())
    task_digest = _hash_text(goal)
    allowed_tools = tuple(allowed_tools)
    allowed_tools_list = list(allowed_tools)
    allowed_tools_digest = _digest(allowed_tools_list)
    base_context = {
        "tenant_id": tenant_id,
        "run_id": run_id,
        "requester_id": requester_id,
        "commit": source_commit,
        "task_digest": task_digest,
        "allowed_tools": allowed_tools_list,
        "allowed_tools_digest": allowed_tools_digest,
    }
    evidence_ids = []
    node_effect_ids = {}
    node_effect_ids_lock = Lock()
    provenance_holder = {"value": None}

    def persist(record_type, details, *, require_hash):
        payload = {**details, "event": record_type, **base_context}
        saved = append(tenant_id, record_type, payload)
        if (
            not isinstance(saved, dict)
            or not isinstance(saved.get("id"), str)
            or not saved["id"]
            or (require_hash and (
                not isinstance(saved.get("record_hash"), str) or not saved["record_hash"]
            ))
        ):
            raise RuntimeError("workflow evidence write was not confirmed")
        evidence_ids.append(saved["id"])
        return saved

    def record(event):
        if not isinstance(event, dict) or not isinstance(event.get("event"), str):
            raise WorkflowPlanError("workflow engine emitted malformed evidence")
        record_type = event["event"]
        event_payload = dict(event)
        node_id = event_payload.get("node_id")
        if record_type in ("task.completed", "task.failed"):
            with node_effect_ids_lock:
                effect_id = node_effect_ids.get(node_id)
            if effect_id is not None:
                event_payload["effect_id"] = effect_id
        payload = {
            **event_payload,
            **base_context,
            "planner": provenance_holder["value"],
        }
        saved = append(tenant_id, record_type, payload)
        if (
            not isinstance(saved, dict)
            or not isinstance(saved.get("id"), str)
            or not saved["id"]
            or (dispatcher is not None and (
                not isinstance(saved.get("record_hash"), str) or not saved["record_hash"]
            ))
        ):
            raise RuntimeError("workflow evidence write was not confirmed")
        evidence_ids.append(saved["id"])
        if record_type == "task.authorized":
            effect_id = event_payload.get("effect_id")
            try:
                if not isinstance(node_id, str) or not node_id or str(uuid.UUID(effect_id)) != effect_id:
                    raise ValueError("invalid effect binding")
            except (ValueError, TypeError, AttributeError) as exc:
                raise WorkflowPlanError("workflow authorization effect identity is invalid") from exc
            with node_effect_ids_lock:
                if node_id in node_effect_ids:
                    raise WorkflowPlanError("workflow node was authorized more than once")
                node_effect_ids[node_id] = effect_id

    if test_adapter_mode:
        planner_fn = planner
        executor_fn = executor
    else:
        planner_attempts = {"count": 0}

        def invoke_planner(agent, task, context):
            planner_attempts["count"] += 1
            attempt = planner_attempts["count"]
            if attempt > 3 or agent != "nina_dag_planner":
                raise WorkflowPlanError("planner invocation outside retry policy")
            effect_id = str(uuid.uuid4())
            input_digest = _digest({"agent": agent, "task": task, "context": context})
            started = {"value": False}

            def before_planner_effect():
                persist(
                    "workflow.planner.started",
                    {
                        "attempt": attempt,
                        "effect_id": effect_id,
                        "capability": "llm_agent",
                        "agent": agent,
                        "input_digest": input_digest,
                    },
                    require_hash=True,
                )
                started["value"] = True

            try:
                decision = dispatcher.execute(
                    agent_id=NINA_AGENT_ID,
                    action="llm_agent",
                    allowed_actions=allowed_tools,
                    context={
                        "tenant_id": tenant_id,
                        "task": task,
                        "prior_result": None,
                        "planner_context": {
                            **context,
                            "agent": "nina_dag_planner",
                            "workflow_run_id": run_id,
                            "attempt": attempt,
                        },
                    },
                    risk=CAPABILITY_RISKS["llm_agent"],
                    before_effect=before_planner_effect,
                )
            except Exception as exc:
                if started["value"]:
                    try:
                        persist(
                            "workflow.planner.failed",
                            {
                                "attempt": attempt,
                                "effect_id": effect_id,
                                "capability": "llm_agent",
                                "agent": agent,
                                "input_digest": input_digest,
                                "error_class": type(exc).__name__,
                            },
                            require_hash=True,
                        )
                    except Exception:
                        pass
                raise WorkflowPlanError(
                    f"planner dispatcher failed: {type(exc).__name__}"
                ) from exc

            if not started["value"] or not _has_full_effect_decision(decision):
                raise WorkflowPlanError(
                    "planner capability was not authorized and executed exactly once"
                )
            output = decision.result
            if (
                output.get("capability") != "llm_agent"
                or output.get("invocation_type") != "real_llm"
                or not all(
                    isinstance(output.get(key), str) and output[key].strip()
                    for key in ("provider", "model", "response_id", "tool_output")
                )
            ):
                raise WorkflowPlanError("planner did not return real LLM provenance")

            try:
                persist(
                    "workflow.planner.completed",
                    {
                        "attempt": attempt,
                        "effect_id": effect_id,
                        "capability": "llm_agent",
                        "agent": agent,
                        "input_digest": input_digest,
                        "invocation_type": "real_llm",
                        "provider": output["provider"],
                        "model": output["model"],
                        "response_id": output["response_id"],
                        "prompt_digest": output.get("prompt_digest"),
                        "output_digest": _digest(output["tool_output"]),
                    },
                    require_hash=True,
                )
            except Exception as exc:
                # The planner already ran. Never retry an effect whose completion
                # evidence could not be persisted.
                raise WorkflowPlanError(
                    f"planner completion evidence unavailable: {type(exc).__name__}"
                ) from exc
            return {
                "invocation_type": "real_llm",
                "provider": output["provider"],
                "model": output["model"],
                "response_id": output["response_id"],
                "prompt_digest": output.get("prompt_digest"),
                "output": output["tool_output"],
            }

        def planner_fn(goal_text, tools):
            return model_plan(goal_text, tools, invoke_llm=invoke_planner)

        def executor_fn(node, deps):
            effect_id = str(uuid.uuid4())
            input_digest = _digest({"task": node.task, "deps": deps})
            authorized = {"value": False}

            def before_node_effect():
                record({
                    "event": "task.authorized",
                    "node_id": node.id,
                    "capability": node.tool,
                    "tool": node.tool,
                    "effect_id": effect_id,
                    "input_digest": input_digest,
                })
                authorized["value"] = True

            decision = dispatcher.execute(
                agent_id=NINA_AGENT_ID,
                action=node.tool,
                allowed_actions=allowed_tools,
                context={
                    "tenant_id": tenant_id,
                    "task": node.task,
                    "prior_result": deps,
                    "planner_context": {
                        "agent": node.id,
                        "workflow_run_id": run_id,
                        "upstream_results": deps,
                        "allowed_tools": allowed_tools_list,
                        "task_digest": _hash_text(node.task),
                    },
                },
                risk=CAPABILITY_RISKS[node.tool],
                before_effect=before_node_effect,
            )
            if not authorized["value"] or not _has_full_effect_decision(decision):
                raise WorkflowPlanError(
                    "workflow node capability was not authorized and executed exactly once"
                )
            output = decision.result
            if not isinstance(output, dict) or output.get("capability") != node.tool:
                raise WorkflowPlanError("workflow node returned an invalid capability result")
            if node.tool == "llm_agent":
                if (
                    output.get("invocation_type") != "real_llm"
                    or not all(
                        isinstance(output.get(key), str) and output[key].strip()
                        for key in ("provider", "model", "response_id", "tool_output")
                    )
                ):
                    raise WorkflowPlanError("workflow LLM node lacks real response provenance")
                return {
                    "output": output["tool_output"],
                    "provider": output["provider"],
                    "model": output["model"],
                    "response_id": output["response_id"],
                }
            if output.get("invocation_type") != "capability_only":
                raise WorkflowPlanError("deterministic workflow capability provenance is invalid")
            return output.get("tool_output")

    if test_adapter_mode:
        nodes, provenance = planner_fn(goal, allowed_tools)
    else:
        nodes, provenance = planner_fn(goal, allowed_tools)
    nodes = validate_plan(
        {
            "nodes": [
                {"id": node.id, "tool": node.tool, "task": node.task, "needs": list(node.needs)}
                for node in nodes
            ]
        },
        allowed_tools=set(allowed_tools),
    )
    if dispatcher is not None and "llm_agent" not in allowed_tools:
        raise WorkflowPlanError("workflow planning requires explicit llm_agent capability")
    if (
        not isinstance(provenance, dict)
        or not all(
            isinstance(provenance.get(key), str) and provenance[key].strip()
            for key in ("provider", "model", "response_id")
        )
        or type(provenance.get("attempts", 1)) is not int
    ):
        raise WorkflowPlanError("planner provenance is malformed")
    provenance_holder["value"] = provenance

    result = WorkflowEngine(max_workers=4).run(
        nodes, executor_fn, record, run_id=run_id,
    )
    from .igor_workflow import verify_dag_records
    igor = {"status": "UNKNOWN", "reason": "independent evidence reader not configured"}
    if fetch_records is not None:
        igor = verify_dag_records(
            fetch_records(tenant_id),
            tenant_id=tenant_id,
            run_id=run_id,
            expected_commit=source_commit,
            require_overlap=require_overlap,
            expected_provider=expected_provider,
            require_dispatcher_evidence=dispatcher is not None,
        )
    if dispatcher is not None:
        final_status = (
            result["status"]
            if result["status"] == "COMPLETED_UNVERIFIED" and igor["status"] == "VERIFIED"
            else "BLOCK"
        )
    else:
        final_status = (
            result["status"]
            if igor["status"] in ("VERIFIED", "UNKNOWN")
            else "BLOCK"
        )
    return {
        **result,
        "status": final_status,
        "tenant_id": tenant_id,
        "planner": provenance,
        "evidence_ids": evidence_ids,
        "igor": igor,
        "human_gate": "NOT_APPROVED",
        "verified": False,
    }
