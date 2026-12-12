"""Authenticated HTTP front end for the isolated NINA worker container.

No tenant database, payment, provider, host, or Docker API access belongs here.
"""
import ctypes
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .agent_worker_runtime import ROLES, CAPABILITIES, canonical_json

app = FastAPI(title="OLA Isolated Agent Worker")
MAX_REQUEST_BYTES = 32768
MAX_RESPONSE_BYTES = 16384
MAX_CLOCK_SKEW_SECONDS = 30
MAX_REPLAY_ENTRIES = 4096
REPLAY_TTL_SECONDS = 90
_replay_lock = threading.Lock()
_seen_requests = OrderedDict()
_CHANNEL_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
WORKER_INSTANCE_ID = str(uuid.uuid4())


def _channel_key():
    value = os.getenv("OLA_AGENT_WORKER_CHANNEL_KEY", "")
    if not _CHANNEL_KEY_RE.fullmatch(value):
        raise RuntimeError("agent worker channel key is unavailable")
    return bytes.fromhex(value)


def _mac(key, direction, timestamp, request_id, body):
    body_digest = hashlib.sha256(body).hexdigest()
    message = f"{direction}\n{timestamp}\n{request_id}\n{body_digest}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _remember_request(request_id, now):
    with _replay_lock:
        expired = [
            key for key, stamp in _seen_requests.items()
            if now - stamp > REPLAY_TTL_SECONDS
        ]
        for key in expired:
            _seen_requests.pop(key, None)
        if request_id in _seen_requests:
            return False
        # Never evict a still-live nonce: cache saturation must fail closed,
        # otherwise a replay inside the TTL window could be accepted again.
        if len(_seen_requests) >= MAX_REPLAY_ENTRIES:
            return False
        _seen_requests[request_id] = now
        return True


def _validate_payload(payload, request_id):
    expected = {
        "schema", "request_id", "worker_instance_id", "role", "task",
        "previous_output", "prior_execution", "allowed_capabilities",
    }
    if not isinstance(payload, dict) or set(payload) != expected:
        raise ValueError("request schema mismatch")
    if payload["schema"] != "ola.agent-worker-request.v1":
        raise ValueError("unsupported worker request schema")
    if payload["request_id"] != request_id:
        raise ValueError("request identity mismatch")
    if payload["worker_instance_id"] != WORKER_INSTANCE_ID:
        raise ValueError("worker instance identity mismatch")
    if payload["role"] not in ROLES:
        raise ValueError("unknown agent role")
    task = payload["task"]
    if not isinstance(task, str) or not task.strip() or len(task) > 4096:
        raise ValueError("invalid bounded task")
    caps = payload["allowed_capabilities"]
    if (not isinstance(caps, list) or not caps or len(caps) > len(CAPABILITIES)
            or any(not isinstance(item, str) for item in caps)
            or len(set(caps)) != len(caps) or not set(caps).issubset(CAPABILITIES)):
        raise ValueError("invalid capability allowlist")
    if not isinstance(payload["previous_output"], dict):
        raise ValueError("invalid previous output")
    if not isinstance(payload["prior_execution"], list) or len(payload["prior_execution"]) > 5:
        raise ValueError("invalid prior execution")
    if len(canonical_json(payload).encode("utf-8")) > MAX_REQUEST_BYTES:
        raise ValueError("worker request too large")


def _protect_worker_process():
    # Children share the container UID. Mark the parent non-dumpable so a
    # same-UID child cannot inspect its /proc/<ppid>/environ or ptrace it.
    if not sys.platform.startswith("linux"):
        raise RuntimeError("isolated worker requires Linux process protections")
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4, dumpable = 0
    if result != 0:
        raise RuntimeError("worker parent process protection could not be enabled")


# In the hardened Compose profile Uvicorn itself is PID 1. Protect it
# during module import, before the server starts accepting any HTTP traffic.
if os.getenv("OLA_AGENT_WORKER_PROCESS") == "1":
    _protect_worker_process()


def _run_child(payload):
    _protect_worker_process()
    app_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    child_input = {
        "role": payload["role"],
        "task": payload["task"],
        "previous_output": payload["previous_output"],
        "prior_execution": payload["prior_execution"],
        "allowed_capabilities": payload["allowed_capabilities"],
    }
    raw = canonical_json(child_input).encode("utf-8")
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("worker child input too large")
    env = {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONPATH": app_root,
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
    }
    completed = subprocess.run(
        [sys.executable, "-m", "app.agent_worker_child"],
        input=raw,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
        shell=False,
        close_fds=True,
        cwd=app_root,
        env=env,
    )
    if completed.returncode != 0:
        raise RuntimeError("isolated role process failed")
    if len(completed.stdout) > MAX_RESPONSE_BYTES:
        raise RuntimeError("isolated role output exceeded size limit")
    try:
        result = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RuntimeError("isolated role output was invalid") from None
    if (not isinstance(result, dict) or set(result) != {"status", "result"}
            or result["status"] != "OK" or not isinstance(result["result"], dict)):
        raise RuntimeError("isolated role response schema mismatch")
    return result["result"]


@app.get("/health")
def health():
    try:
        _protect_worker_process()
        _channel_key()
    except RuntimeError:
        return JSONResponse({"status": "BLOCKED"}, status_code=503)
    return {"status": "READY", "protocol": "ola.agent-worker.v1",
            "profile": "ola-agent-worker-unprivileged-v1",
            "worker_instance_id": WORKER_INSTANCE_ID}


@app.post("/v1/health")
async def authenticated_health(request: Request):
    content_length = request.headers.get("content-length", "")
    if content_length:
        if not content_length.isascii() or not content_length.isdecimal():
            return JSONResponse({"detail": "invalid content length"}, status_code=400)
        if int(content_length) > 1024:
            return JSONResponse({"detail": "health request too large"}, status_code=413)
    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > 1024:
            return JSONResponse({"detail": "health request too large"}, status_code=413)
        chunks.append(chunk)
    body = b"".join(chunks)
    timestamp_text = request.headers.get("X-OLA-Worker-Timestamp", "")
    request_id = request.headers.get("X-OLA-Worker-Request-ID", "")
    signature = request.headers.get("X-OLA-Worker-Signature", "")
    if (not timestamp_text.isascii() or not timestamp_text.isdecimal()
            or len(timestamp_text) > 12 or not signature):
        return JSONResponse({"detail": "worker authentication required"}, status_code=401)
    try:
        uuid.UUID(request_id)
        timestamp = int(timestamp_text)
        key = _channel_key()
    except (ValueError, RuntimeError):
        return JSONResponse({"detail": "worker authentication required"}, status_code=401)
    now = int(time.time())
    if abs(now - timestamp) > MAX_CLOCK_SKEW_SECONDS:
        return JSONResponse({"detail": "worker request expired"}, status_code=401)
    expected_mac = _mac(key, "health_request", timestamp_text, request_id, body)
    if not hmac.compare_digest(expected_mac, signature):
        return JSONResponse({"detail": "worker authentication required"}, status_code=401)
    if not _remember_request(request_id, now):
        return JSONResponse({"detail": "worker request replay rejected"}, status_code=409)
    try:
        payload = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON value")),
        )
    except (UnicodeDecodeError, ValueError):
        return JSONResponse({"detail": "invalid health request"}, status_code=400)
    if (not isinstance(payload, dict)
            or set(payload) != {"schema", "request_id"}
            or payload.get("schema") != "ola.agent-worker-health-request.v1"
            or payload.get("request_id") != request_id):
        return JSONResponse({"detail": "invalid health request"}, status_code=400)
    try:
        _protect_worker_process()
    except RuntimeError:
        return JSONResponse({"detail": "worker process protection unavailable"}, status_code=503)

    response_body = canonical_json({
        "schema": "ola.agent-worker-health-response.v1",
        "request_id": request_id,
        "status": "READY",
        "protocol": "ola.agent-worker.v1",
        "profile": "ola-agent-worker-unprivileged-v1",
        "worker_instance_id": WORKER_INSTANCE_ID,
    }).encode("utf-8")
    response_signature = _mac(
        key, "health_response", timestamp_text, request_id, response_body
    )
    # Return the exact bytes covered by the HMAC. Re-serializing the
    # parsed object can reorder JSON fields and invalidate the signature.
    return Response(
        content=response_body,
        media_type="application/json",
        headers={
            "X-OLA-Worker-Response-Signature": response_signature,
            "X-OLA-Worker-Timestamp": timestamp_text,
            "X-OLA-Worker-Request-ID": request_id,
        },
    )


@app.post("/v1/execute")
async def execute(request: Request):
    content_length = request.headers.get("content-length", "")
    if content_length:
        if not content_length.isascii() or not content_length.isdecimal():
            return JSONResponse({"detail": "invalid content length"}, status_code=400)
        if int(content_length) > MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "request too large"}, status_code=413)
    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "request too large"}, status_code=413)
        chunks.append(chunk)
    body = b"".join(chunks)
    timestamp_text = request.headers.get("X-OLA-Worker-Timestamp", "")
    request_id = request.headers.get("X-OLA-Worker-Request-ID", "")
    signature = request.headers.get("X-OLA-Worker-Signature", "")
    if (not timestamp_text.isascii() or not timestamp_text.isdecimal()
            or len(timestamp_text) > 12 or not signature):
        return JSONResponse({"detail": "worker authentication required"}, status_code=401)
    try:
        uuid.UUID(request_id)
        timestamp = int(timestamp_text)
        key = _channel_key()
    except (ValueError, RuntimeError):
        return JSONResponse({"detail": "worker authentication required"}, status_code=401)
    now = int(time.time())
    if abs(now - timestamp) > MAX_CLOCK_SKEW_SECONDS:
        return JSONResponse({"detail": "worker request expired"}, status_code=401)
    expected_mac = _mac(key, "request", timestamp_text, request_id, body)
    if not hmac.compare_digest(expected_mac, signature):
        return JSONResponse({"detail": "worker authentication required"}, status_code=401)
    if not _remember_request(request_id, now):
        return JSONResponse({"detail": "worker request replay rejected"}, status_code=409)
    try:
        payload = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON value")),
        )
        _validate_payload(payload, request_id)
        result = _run_child(payload)
        response_body = canonical_json({
            "schema": "ola.agent-worker-response.v1",
            "request_id": request_id,
            "role": payload["role"],
            "task_digest": hashlib.sha256(payload["task"].encode("utf-8")).hexdigest(),
            "input_digest": hashlib.sha256(
                canonical_json(payload["previous_output"]).encode("utf-8")
            ).hexdigest(),
            "prior_execution_digest": hashlib.sha256(
                canonical_json(payload["prior_execution"]).encode("utf-8")
            ).hexdigest(),
            "profile": "ola-agent-worker-unprivileged-v1",
            "worker_instance_id": WORKER_INSTANCE_ID,
            "allowed_capabilities": payload["allowed_capabilities"],
            "result": result,
        }).encode("utf-8")
        if len(response_body) > MAX_RESPONSE_BYTES:
            raise RuntimeError("worker response too large")
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return JSONResponse({"detail": "invalid worker request"}, status_code=400)
    except subprocess.TimeoutExpired:
        return JSONResponse({"detail": "isolated role timed out"}, status_code=504)
    except Exception:
        return JSONResponse({"detail": "isolated role execution failed"}, status_code=503)

    response_signature = _mac(
        key, "response", timestamp_text, request_id, response_body
    )
    # Preserve the signed canonical body byte-for-byte on the wire.
    return Response(
        content=response_body,
        media_type="application/json",
        headers={"X-OLA-Worker-Response-Signature": response_signature,
                 "X-OLA-Worker-Timestamp": timestamp_text,
                 "X-OLA-Worker-Request-ID": request_id},
    )
