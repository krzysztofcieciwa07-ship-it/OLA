"""Supervisor-side authenticated client for the isolated agent worker."""
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from urllib.parse import urlsplit

import httpx

from .agent_worker_runtime import MAX_OUTPUT_CHARS, canonical_json

_CHANNEL_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_REQUEST_BYTES = 32768
MAX_RESPONSE_BYTES = 16384
WORKER_PROFILE = "ola-agent-worker-unprivileged-v1"


def _key():
    value = os.getenv("OLA_AGENT_WORKER_CHANNEL_KEY", "")
    if not _CHANNEL_KEY_RE.fullmatch(value):
        raise RuntimeError("isolated agent worker channel key is unavailable")
    return bytes.fromhex(value)


def _worker_url():
    value = os.getenv("OLA_AGENT_WORKER_URL", "").strip()
    if not value:
        raise RuntimeError("isolated agent worker URL is unavailable")
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        raise RuntimeError("isolated agent worker URL is invalid") from None
    if (not host or parsed.username or parsed.password or parsed.query
            or parsed.fragment or parsed.path not in ("", "/")):
        raise RuntimeError("isolated agent worker URL is invalid")
    if parsed.scheme == "http":
        allowed = {
            item.strip().lower().rstrip(".")
            for item in os.getenv("OLA_AGENT_WORKER_ALLOWED_HTTP_HOSTS",
                                  "ola-agent-worker").split(",")
            if item.strip()
        }
        if host not in allowed or port != 8090:
            raise RuntimeError("HTTP worker URL is not an explicitly allowed internal endpoint")
    elif parsed.scheme == "https":
        allowed = {
            item.strip().lower().rstrip(".")
            for item in os.getenv("OLA_AGENT_WORKER_ALLOWED_HTTPS_HOSTS", "").split(",")
            if item.strip()
        }
        if host not in allowed or port not in (None, 443):
            raise RuntimeError("HTTPS worker URL is not explicitly allowlisted")
    else:
        raise RuntimeError("isolated agent worker URL must use internal HTTP or allowlisted HTTPS")
    return value.rstrip("/") + "/v1/execute"


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_non_finite(value):
    raise ValueError("non-finite JSON value")


def _mac(key, direction, timestamp, request_id, body):
    body_digest = hashlib.sha256(body).hexdigest()
    message = f"{direction}\n{timestamp}\n{request_id}\n{body_digest}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _post_limited(url, *, content, headers, timeout, max_bytes,
                  max_duration_seconds):
    """POST with raw wire-byte and total response-duration limits."""
    with httpx.stream(
        "POST",
        url,
        content=content,
        headers=headers,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as response:
        deadline = time.monotonic() + max_duration_seconds
        status = response.status_code
        response_headers = response.headers
        if status != 200:
            return status, response_headers, b""
        content_encoding = response_headers.get("content-encoding", "identity").strip().lower()
        if content_encoding not in ("", "identity"):
            raise RuntimeError("encoded isolated worker responses are not permitted")
        declared_length = response_headers.get("content-length")
        if declared_length is not None:
            if (not declared_length.isascii() or not declared_length.isdecimal()
                    or int(declared_length) > max_bytes):
                raise RuntimeError("isolated worker response exceeds size limit")
        chunks = []
        total = 0
        # Count wire bytes without automatic decompression so compressed expansion
        # cannot allocate an oversized decoded response before the cap is checked.
        for chunk in response.iter_raw(chunk_size=4096):
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError("isolated worker response exceeds size limit")
            if time.monotonic() > deadline:
                raise RuntimeError("isolated worker response exceeded time limit")
            chunks.append(chunk)
        return status, response_headers, b"".join(chunks)


def check_worker_health():
    # Challenge the worker with the channel key before any provider call.
    key = _key()
    request_id = str(uuid.uuid4())
    timestamp = str(int(time.time()))
    payload = {
        "schema": "ola.agent-worker-health-request.v1",
        "request_id": request_id,
    }
    raw = canonical_json(payload).encode("utf-8")
    health_url = _worker_url().removesuffix("/v1/execute") + "/v1/health"
    signature = _mac(key, "health_request", timestamp, request_id, raw)
    status, response_headers, response_body = _post_limited(
        health_url,
        content=raw,
        headers={
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "X-OLA-Worker-Timestamp": timestamp,
            "X-OLA-Worker-Request-ID": request_id,
            "X-OLA-Worker-Signature": signature,
        },
        timeout=httpx.Timeout(3.0, connect=1.5),
        max_bytes=1024,
        max_duration_seconds=4.0,
    )
    if status != 200:
        raise RuntimeError("isolated worker authenticated health check failed")
    if (response_headers.get("X-OLA-Worker-Request-ID") != request_id
            or response_headers.get("X-OLA-Worker-Timestamp") != timestamp):
        raise RuntimeError("isolated worker health identity mismatch")
    expected = _mac(key, "health_response", timestamp, request_id, response_body)
    actual = response_headers.get("X-OLA-Worker-Response-Signature", "")
    if not hmac.compare_digest(expected, actual):
        raise RuntimeError("isolated worker health authentication failed")
    try:
        body = json.loads(
            response_body.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_non_finite,
        )
    except (UnicodeDecodeError, ValueError):
        raise RuntimeError("isolated worker health response is invalid") from None
    if (not isinstance(body, dict)
            or set(body) != {
                "schema", "request_id", "status", "protocol",
                "profile", "worker_instance_id",
            }
            or body.get("schema") != "ola.agent-worker-health-response.v1"
            or body.get("request_id") != request_id
            or body.get("status") != "READY"
            or body.get("protocol") != "ola.agent-worker.v1"
            or body.get("profile") != WORKER_PROFILE):
        raise RuntimeError("isolated worker health contract mismatch")
    instance_id = body.get("worker_instance_id")
    try:
        uuid.UUID(instance_id)
    except (ValueError, TypeError, AttributeError):
        raise RuntimeError("isolated worker instance identity is invalid") from None
    return instance_id


def execute_agent_role(*, role, task, previous_output, prior_execution,
                       allowed_capabilities, worker_instance_id):
    if not isinstance(task, str) or not task.strip() or len(task) > 4096:
        raise ValueError("isolated worker task is invalid")
    request_id = str(uuid.uuid4())
    timestamp = str(int(time.time()))
    prior_execution_payload = [
        {
            "agent": item.get("agent"),
            "capability": item.get("capability"),
            "tool_output": item.get("tool_output"),
        }
        for item in prior_execution
    ]
    prior_execution_digest = hashlib.sha256(
        canonical_json(prior_execution_payload).encode("utf-8")
    ).hexdigest()
    payload = {
        "schema": "ola.agent-worker-request.v1",
        "request_id": request_id,
        "worker_instance_id": worker_instance_id,
        "role": role,
        "task": task,
        "previous_output": previous_output,
        "prior_execution": prior_execution_payload,
        "allowed_capabilities": list(allowed_capabilities),
    }
    body = canonical_json(payload).encode("utf-8")
    if len(body) > MAX_REQUEST_BYTES:
        raise ValueError("isolated worker request exceeds size limit")
    key = _key()
    signature = _mac(key, "request", timestamp, request_id, body)
    status, response_headers, raw = _post_limited(
        _worker_url(),
        content=body,
        headers={
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "X-OLA-Worker-Timestamp": timestamp,
            "X-OLA-Worker-Request-ID": request_id,
            "X-OLA-Worker-Signature": signature,
        },
        timeout=httpx.Timeout(6.0, connect=2.0),
        max_bytes=MAX_RESPONSE_BYTES,
        max_duration_seconds=10.0,
    )
    if status != 200:
        raise RuntimeError(f"isolated worker returned HTTP {status}")
    if (response_headers.get("X-OLA-Worker-Request-ID") != request_id
            or response_headers.get("X-OLA-Worker-Timestamp") != timestamp):
        raise RuntimeError("isolated worker response identity mismatch")
    expected = _mac(key, "response", timestamp, request_id, raw)
    actual = response_headers.get("X-OLA-Worker-Response-Signature", "")
    if not hmac.compare_digest(expected, actual):
        raise RuntimeError("isolated worker response authentication failed")
    try:
        body_data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_non_finite,
        )
    except (UnicodeDecodeError, ValueError):
        raise RuntimeError("isolated worker response is not valid JSON") from None
    expected_keys = {
        "schema", "request_id", "role", "task_digest",
        "input_digest", "prior_execution_digest", "profile",
        "worker_instance_id", "allowed_capabilities", "result",
    }
    if not isinstance(body_data, dict) or set(body_data) != expected_keys:
        raise RuntimeError("isolated worker response schema mismatch")
    task_digest = hashlib.sha256(task.encode("utf-8")).hexdigest()
    input_digest = hashlib.sha256(
        canonical_json(previous_output).encode("utf-8")
    ).hexdigest()
    if (body_data["schema"] != "ola.agent-worker-response.v1"
            or body_data["request_id"] != request_id
            or body_data["role"] != role
            or body_data["task_digest"] != task_digest
            or body_data["input_digest"] != input_digest
            or body_data["prior_execution_digest"] != prior_execution_digest
            or body_data["profile"] != WORKER_PROFILE
            or body_data["worker_instance_id"] != worker_instance_id
            or body_data["allowed_capabilities"] != list(allowed_capabilities)
            or not isinstance(body_data["result"], dict)):
        raise RuntimeError("isolated worker response binding mismatch")
    expected_result_keys = {
        "multi_agent": {"capability", "tool", "tool_output", "result", "final_result"},
    }.get(role, {"capability", "tool", "tool_output", "result"})
    if set(body_data["result"]) != expected_result_keys:
        raise RuntimeError("isolated worker role result schema mismatch")
    if len(canonical_json(body_data["result"]).encode("utf-8")) > MAX_OUTPUT_CHARS:
        raise RuntimeError("isolated worker result exceeds size limit")
    return body_data["result"], {
        "worker_request_id": request_id,
        "worker_instance_id": worker_instance_id,
        "worker_timestamp": timestamp,
        "worker_response_signature": actual,
        "worker_prior_execution_digest": prior_execution_digest,
        "worker_response_body": raw.decode("utf-8"),
        "worker_response_digest": hashlib.sha256(raw).hexdigest(),
        "worker_protocol": "ola.agent-worker.v1",
        "worker_profile": WORKER_PROFILE,
        "execution_boundary": "isolated_worker_container_v1",
    }
