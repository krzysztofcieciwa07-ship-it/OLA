"""Feature-gated autonomous workflow planning for the existing NINA runtime.

No implicit deterministic fallback: planning requires a real configured LLM.
All executable capabilities are already allowlisted by NINA.
"""
import json
import ipaddress
import os
from urllib.parse import urlsplit

from .runtime_provenance import runtime_source_commit
from .workflow_engine import WorkflowEngine, WorkflowPlanError, validate_plan


def model_plan(goal, tools, *, independent_only=False):
    from .agent_runtime import _invoke_llm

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
    if "saldo.finance_context" in tools:
        contract += (
            " The saldo.finance_context capability is a read-only source for "
            "the explicitly authorized owner's finance summary. If you use it, "
            "create at most one such node and set its task to the exact string "
            "'summary'. Do not request descriptions, transaction identifiers, "
            "raw records, or audit details. Never infer that this capability "
            "was invoked unless its node actually executes."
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
            # Only the deterministic validator's error, not previous model text.
            # This requests correction from the model; Python never repairs an
            # invalid DAG, silently drops dependencies, or runs fallback steps.
            context["revision"] = (
                f"Previous plan rejected: {rejection}. Generate a new plan with "
                "all needs referencing defined node ids (or [] for independent "
                "work), exact required fields, and only allowlisted tools."
            )
        try:
            response = _invoke_llm("nina_dag_planner", goal, context)
        except Exception as exc:
            raise WorkflowPlanError(f"planner failed: {type(exc).__name__}") from exc
        if (not response or response.get("invocation_type") != "real_llm"
                or not response.get("response_id") or not response.get("output")):
            raise WorkflowPlanError("real LLM planning and response provenance required")
        try:
            data = json.loads(response["output"])
        except (ValueError, TypeError):
            rejection = "planner output is not strict JSON"
            continue
        try:
            nodes = validate_plan(data, allowed_tools=set(tools))
            if independent_only and (not 2 <= len(nodes) <= 4
                                     or any(node.needs or node.tool != "llm_agent"
                                            for node in nodes)):
                raise WorkflowPlanError("independent plan must have 2-4 root LLM nodes")
        except WorkflowPlanError as exc:
            rejection = str(exc)
            continue
        return nodes, {
            "provider": response["provider"], "model": response["model"],
            "response_id": response["response_id"],
            "prompt_digest": response.get("prompt_digest"),
            "attempts": attempt,
        }
    raise WorkflowPlanError(f"planner output invalid after 3 attempts: {rejection}")


def execute_registered_node(node, deps):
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
        if (not response or response.get("invocation_type") != "real_llm"
                or not response.get("response_id") or not response.get("output")):
            raise WorkflowPlanError("real subagent execution and response provenance required")
        return {"output": response["output"], "provider": response["provider"],
                "model": response["model"], "response_id": response["response_id"]}
    raise WorkflowPlanError("tool not permitted by workflow executor")


def run_nina_workflow(*, tenant_id, requester_id, goal, allowed_tools, append,
                      planner=model_plan, executor=execute_registered_node,
                      fetch_records=None, require_overlap=False, expected_provider=None):
    # The route checks NINA policy before calling this service. Defence in depth.
    supported = {"safe_expression", "local_mcp_tool_registry.sha256", "llm_agent", "saldo.finance_context"}
    if not set(allowed_tools) <= supported:
        raise WorkflowPlanError("unregistered workflow tool")
    source_commit = runtime_source_commit()
    if not isinstance(source_commit, str) or not source_commit:
        raise WorkflowPlanError("runtime source identity unavailable")
    nodes, provenance = planner(goal, tuple(allowed_tools))
    nodes = validate_plan({"nodes": [
        {"id": n.id, "tool": n.tool, "task": n.task, "needs": list(n.needs)}
        for n in nodes]}, allowed_tools=set(allowed_tools))
    finance_nodes = [node for node in nodes if node.tool == "saldo.finance_context"]
    if len(finance_nodes) > 1:
        raise WorkflowPlanError("only one Saldo finance summary node is permitted per workflow")
    if finance_nodes and finance_nodes[0].task != "summary":
        raise WorkflowPlanError("saldo.finance_context task must be exactly 'summary'")
    evidence_ids = []
    # Mark the finance node and every transitive dependent as sensitive. This
    # prevents a downstream LLM from receiving financial context indirectly
    # through an intermediate node.
    sensitive_node_ids = {node.id for node in finance_nodes}
    changed = True
    while changed:
        changed = False
        for node in nodes:
            if node.id not in sensitive_node_ids and set(node.needs) & sensitive_node_ids:
                sensitive_node_ids.add(node.id)
                changed = True

    def _local_ollama_for_finance() -> bool:
        if os.getenv("OLA_LLM_PROVIDER", "openai").strip().lower() != "ollama":
            return False
        base_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip()
        try:
            host = (urlsplit(base_url).hostname or "").lower().rstrip(".")
            return host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def record(event):
        payload = {**event, "requester_id": requester_id, "planner": provenance,
                   "commit": source_commit}
        saved = append(tenant_id, event["event"], payload)
        if not isinstance(saved, dict) or not saved.get("id"):
            raise RuntimeError("evidence write was not confirmed")
        evidence_ids.append(saved["id"])

    def execute_with_tenant_binding(node, deps):
        if node.tool == "saldo.finance_context":
            # This capability is not delegated to an LLM-supplied URL or
            # arbitrary tool call. It uses only the tenant already authenticated
            # by OLA and the pinned owner/workspace binding in private config.
            from .saldo_finance import get_saldo_finance_summary
            return get_saldo_finance_summary(tenant_id)
        if node.tool == "llm_agent" and set(node.needs) & sensitive_node_ids:
            remote_opt_in = os.getenv("OLA_SALDO_ALLOW_REMOTE_LLM", "0") == "1"
            if not remote_opt_in and not _local_ollama_for_finance():
                raise WorkflowPlanError(
                    "financial context may only be sent to local Ollama unless OLA_SALDO_ALLOW_REMOTE_LLM=1"
                )
        return executor(node, deps)

    result = WorkflowEngine(max_workers=4).run(nodes, execute_with_tenant_binding, record)
    from .igor_workflow import verify_dag_records
    igor = {"status": "UNKNOWN", "reason": "independent evidence reader not configured"}
    if fetch_records is not None:
        igor = verify_dag_records(
            fetch_records(tenant_id), tenant_id=tenant_id, run_id=result["run_id"],
            expected_commit=source_commit,
            require_overlap=require_overlap, expected_provider=expected_provider,
        )
    final_status = result["status"] if igor["status"] in ("VERIFIED", "UNKNOWN") else "BLOCK"
    return {**result, "status": final_status, "tenant_id": tenant_id, "planner": provenance,
            "evidence_ids": evidence_ids, "igor": igor, "human_gate": "NOT_APPROVED",
            "verified": False}
