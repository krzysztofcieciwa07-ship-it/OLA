"""Independent verification of authenticated isolated-worker response evidence."""
import hashlib
import hmac
import json
import os
import re
import uuid

_CHANNEL_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_RESPONSE_BYTES = 16384
PROFILE = "ola-agent-worker-unprivileged-v1"


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_non_finite(value):
    raise ValueError("non-finite JSON value")


def verify_worker_attestation(evidence, expected_role, expected_prior_execution_digest=None):
    """Verify HMAC and bind the signed response to the durable agent evidence.

    The verifier must run in a trusted OLA supervisor environment holding the
    shared worker-channel key. Because the worker and supervisors share this key,
    a valid HMAC proves channel-key possession and body integrity, not unique
    attribution to the worker or semantic correctness of its computation.
    """
    try:
        key_text = os.getenv("OLA_AGENT_WORKER_CHANNEL_KEY", "")
        if not _CHANNEL_KEY_RE.fullmatch(key_text):
            return False, "worker channel key unavailable"
        key = bytes.fromhex(key_text)

        request_id = evidence.get("worker_request_id")
        timestamp = evidence.get("worker_timestamp")
        signature = evidence.get("worker_response_signature")
        body_text = evidence.get("worker_response_body")
        digest = evidence.get("worker_response_digest")
        if not isinstance(request_id, str):
            return False, "worker request id missing"
        uuid.UUID(request_id)
        worker_instance_id = evidence.get("worker_instance_id")
        if not isinstance(worker_instance_id, str):
            return False, "worker instance identity missing"
        uuid.UUID(worker_instance_id)
        if (not isinstance(timestamp, str) or not timestamp.isascii()
                or not timestamp.isdecimal() or len(timestamp) > 12):
            return False, "worker timestamp invalid"
        if not isinstance(signature, str) or not _SIGNATURE_RE.fullmatch(signature):
            return False, "worker response signature invalid"
        if not isinstance(body_text, str):
            return False, "worker response body missing"
        body = body_text.encode("utf-8")
        if not body or len(body) > MAX_RESPONSE_BYTES:
            return False, "worker response body size invalid"
        actual_digest = hashlib.sha256(body).hexdigest()
        if not isinstance(digest, str) or not hmac.compare_digest(actual_digest, digest):
            return False, "worker response digest mismatch"

        message = (
            f"response\n{timestamp}\n{request_id}\n{actual_digest}"
        ).encode("ascii")
        expected_signature = hmac.new(key, message, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_signature, signature):
            return False, "worker response HMAC verification failed"

        response = json.loads(
            body_text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_non_finite,
        )
        expected_keys = {
            "schema", "request_id", "role", "task_digest",
            "input_digest", "prior_execution_digest", "profile",
            "worker_instance_id", "allowed_capabilities", "result",
        }
        if not isinstance(response, dict) or set(response) != expected_keys:
            return False, "worker response schema invalid"
        if (response.get("schema") != "ola.agent-worker-response.v1"
                or response.get("request_id") != request_id
                or response.get("role") != expected_role
                or response.get("profile") != PROFILE
                or response.get("worker_instance_id") != evidence.get("worker_instance_id")):
            return False, "worker response identity or profile mismatch"
        if response.get("task_digest") != evidence.get("task_digest"):
            return False, "worker task digest mismatch"
        if response.get("input_digest") != evidence.get("input_digest"):
            return False, "worker input digest mismatch"
        prior_execution_digest = response.get("prior_execution_digest")
        if (not isinstance(prior_execution_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", prior_execution_digest)
                or prior_execution_digest != evidence.get("worker_prior_execution_digest")):
            return False, "worker prior execution digest mismatch"
        if (expected_prior_execution_digest is not None
                and prior_execution_digest != expected_prior_execution_digest):
            return False, "worker prior execution context digest mismatch"

        capabilities = response.get("allowed_capabilities")
        authorized = evidence.get("authorized_capabilities")
        if (not isinstance(capabilities, list)
                or any(not isinstance(item, str) for item in capabilities)
                or len(capabilities) != len(set(capabilities))
                or not isinstance(authorized, list)
                or sorted(capabilities) != sorted(authorized)):
            return False, "worker capability allowlist binding mismatch"

        result = response.get("result")
        if not isinstance(result, dict):
            return False, "worker result is not an object"
        expected_capabilities = {
            "codeact": (
                "executed_safe_expression" if "safe_expression" in capabilities
                else "not_invoked",
                "safe_expression",
            ),
            "react": ("reason_act_observe", "react_loop"),
            "agentic_rag": ("not_invoked", "evidence_retriever"),
            "mcp_tool_use": (
                "invoked_tool" if "local_mcp_tool_registry.sha256" in capabilities
                else "not_invoked",
                "local_mcp_tool_registry.sha256",
            ),
            "self_reflection": ("checked_previous_output", "reflection_check"),
            "multi_agent": ("aggregated_agent_outputs", "agent_aggregator"),
        }
        expected_labels = expected_capabilities.get(expected_role)
        if expected_labels is None:
            return False, "unknown worker role in attestation"
        expected_result_fields = {
            "multi_agent": {"capability", "tool", "tool_output", "result", "final_result"},
        }.get(
            expected_role,
            {"capability", "tool", "tool_output", "result"},
        )
        if set(result) != expected_result_fields:
            return False, "worker role result schema mismatch"
        if (result.get("capability") != expected_labels[0]
                or result.get("tool") != expected_labels[1]):
            return False, "worker role capability/tool label mismatch"
        for field in expected_result_fields:
            if not isinstance(result[field], str):
                return False, f"worker result field has invalid type: {field}"
        for field in ("capability", "tool", "tool_output", "result", "final_result"):
            if field in result and evidence.get(field) != result[field]:
                return False, f"worker result field mismatch: {field}"
        return True, "worker HMAC, response body, task, input and capability binding verified"
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return False, "worker attestation malformed"
