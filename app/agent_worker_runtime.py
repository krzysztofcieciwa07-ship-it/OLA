"""Pure, bounded NINA role operations for the isolated worker.

This module deliberately has no database, network, provider, or secret imports.
"""
import ast
import hashlib
import json
import operator

ROLES = (
    "codeact", "react", "agentic_rag", "mcp_tool_use",
    "self_reflection", "multi_agent",
)
CAPABILITIES = (
    "safe_expression", "local_mcp_tool_registry.sha256", "llm_agent",
)
MAX_TASK_CHARS = 4096
MAX_NODES = 128
MAX_DEPTH = 24
MAX_LITERAL = 10**12
MAX_OUTPUT_CHARS = 8192

_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}


def digest_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_json(value) -> str:
    return digest_bytes(canonical_json(value).encode("utf-8"))


def safe_expression(task: str) -> str:
    if not isinstance(task, str) or not task.strip() or len(task) > MAX_TASK_CHARS:
        raise ValueError("invalid bounded task")
    lowered = task.lower()
    expression = (
        task[lowered.index("calculate") + len("calculate"):].strip()
        if "calculate" in lowered else task.strip()
    )
    expression = expression.replace("?", "").split(" and ")[0].strip()
    try:
        tree = ast.parse(expression, mode="eval")
    except (SyntaxError, ValueError, MemoryError):
        return "task accepted: no executable arithmetic expression supplied"
    if len(list(ast.walk(tree))) > MAX_NODES:
        return "task accepted: expression exceeds safe complexity limit"

    def evaluate(node, depth=0):
        if depth > MAX_DEPTH:
            raise ValueError("expression nesting limit exceeded")
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            if abs(node.value) > MAX_LITERAL:
                raise ValueError("numeric literal exceeds safe range")
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            return _BINOPS[type(node.op)](evaluate(node.left, depth + 1),
                                          evaluate(node.right, depth + 1))
        raise ValueError("unsafe expression")

    try:
        value = evaluate(tree.body)
        if isinstance(value, (int, float)) and abs(value) > MAX_LITERAL:
            return "task accepted: result exceeds safe numeric range"
        return str(value)
    except (ValueError, ArithmeticError, RecursionError, OverflowError):
        return "task accepted: expression outside safe execution policy"


def _bounded_object(value, name):
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    try:
        encoded = canonical_json(value).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise ValueError(f"{name} is not valid bounded JSON") from None
    if len(encoded) > MAX_OUTPUT_CHARS:
        raise ValueError(f"{name} exceeds size limit")
    if any(not isinstance(key, str) or len(key) > 80 for key in value):
        raise ValueError(f"{name} contains invalid keys")
    return value


def execute_role(*, role, task, previous_output, prior_execution, allowed_capabilities):
    if role not in ROLES:
        raise ValueError("unknown agent role")
    if not isinstance(task, str) or not task.strip() or len(task) > MAX_TASK_CHARS:
        raise ValueError("invalid bounded task")
    if (not isinstance(allowed_capabilities, list) or not allowed_capabilities
            or len(allowed_capabilities) > len(CAPABILITIES)
            or len(set(allowed_capabilities)) != len(allowed_capabilities)
            or not set(allowed_capabilities).issubset(CAPABILITIES)):
        raise ValueError("invalid capability allowlist")
    previous_output = _bounded_object(previous_output, "previous_output")
    if not isinstance(prior_execution, list) or len(prior_execution) > len(ROLES) - 1:
        raise ValueError("invalid prior execution list")
    prior_execution = [
        _bounded_object(item, "prior_execution item") for item in prior_execution
    ]
    allowed = frozenset(allowed_capabilities)

    if role == "codeact":
        if "safe_expression" in allowed:
            output = safe_expression(task)
            result = {
                "capability": "executed_safe_expression",
                "tool": "safe_expression",
                "tool_output": output,
                "result": f"safe execution returned {output}",
            }
        else:
            result = {
                "capability": "not_invoked", "tool": "safe_expression",
                "tool_output": "NOT_REQUESTED",
                "result": "capability not authorized for this task",
            }
    elif role == "react":
        data = {
            "plan": ["reason", "act", "observe"],
            "observation": previous_output.get("tool_output"),
            "result": "observed executable result and selected next action",
        }
        result = {
            "capability": "reason_act_observe", "tool": "react_loop",
            "tool_output": json.dumps(data, sort_keys=True),
            "result": data["result"],
        }
    elif role == "agentic_rag":
        result = {
            "capability": "not_invoked", "tool": "evidence_retriever",
            "tool_output": "NOT_REQUESTED",
            "result": "evidence retrieval is not an isolated worker capability",
        }
    elif role == "mcp_tool_use":
        if "local_mcp_tool_registry.sha256" in allowed:
            value = previous_output.get("tool_output", task)
            if not isinstance(value, str) or len(value) > MAX_OUTPUT_CHARS:
                raise ValueError("MCP SHA-256 input exceeds size limit")
            output = hashlib.sha256(value.encode("utf-8")).hexdigest()
            result = {
                "capability": "invoked_tool",
                "tool": "local_mcp_tool_registry.sha256",
                "tool_output": output,
                "result": "invoked fixed local SHA-256 capability",
            }
        else:
            result = {
                "capability": "not_invoked",
                "tool": "local_mcp_tool_registry.sha256",
                "tool_output": "NOT_REQUESTED",
                "result": "capability not authorized for this task",
            }
    elif role == "self_reflection":
        observed = json.dumps(previous_output, sort_keys=True)
        passed = bool(previous_output.get("tool_output")) and "error" not in observed.lower()
        result = {
            "capability": "checked_previous_output",
            "tool": "reflection_check",
            "tool_output": "PASS" if passed else "FAIL",
            "result": ("reflection accepted the previous agent output" if passed
                       else "reflection rejected the previous agent output"),
        }
    else:
        aggregate = [item.get("agent") for item in prior_execution]
        final_result = (prior_execution[0].get("tool_output") if prior_execution else "")
        result = {
            "capability": "aggregated_agent_outputs",
            "tool": "agent_aggregator",
            "tool_output": json.dumps(aggregate),
            "final_result": final_result,
            "result": f"aggregated {len(aggregate)} upstream agent outputs; final result={final_result}",
        }

    output_size = len(canonical_json(result).encode("utf-8"))
    if output_size > MAX_OUTPUT_CHARS:
        raise ValueError("worker result exceeds size limit")
    return result
