import hashlib
import hmac
import json
import os
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app import agent_worker
from app.agent_worker_client import execute_agent_role, _worker_url, _post_limited


CHANNEL_KEY = "ab" * 32


def _mac(direction, timestamp, request_id, body):
    digest = hashlib.sha256(body).hexdigest()
    message = f"{direction}\n{timestamp}\n{request_id}\n{digest}".encode("ascii")
    return hmac.new(bytes.fromhex(CHANNEL_KEY), message, hashlib.sha256).hexdigest()


def _payload(role="codeact", *, request_id=None, capabilities=None):
    request_id = request_id or str(uuid.uuid4())
    return {
        "schema": "ola.agent-worker-request.v1",
        "request_id": request_id,
        "worker_instance_id": agent_worker.WORKER_INSTANCE_ID,
        "role": role,
        "task": "Calculate 17 * 23 and return 391",
        "previous_output": {"task_digest": "a" * 64},
        "prior_execution": [],
        "allowed_capabilities": capabilities or ["safe_expression"],
    }





def _install_httpx_stream_adapter(monkeypatch, server, *, expected_path=None, on_request=None):
    from contextlib import contextmanager
    import httpx

    @contextmanager
    def fake_stream(method, url, **kwargs):
        assert method == "POST"
        assert kwargs["headers"].get("Accept-Encoding") == "identity"
        if expected_path is not None:
            assert url.endswith(expected_path), url
        if on_request is not None:
            on_request(url, kwargs)
        response = server.post(
            url, content=kwargs["content"], headers=kwargs["headers"]
        )

        class StreamedTestResponse:
            status_code = response.status_code
            headers = response.headers

            @staticmethod
            def iter_raw(chunk_size=None):
                if response.content:
                    yield response.content

        yield StreamedTestResponse()

    monkeypatch.setattr(httpx, "stream", fake_stream)


def _post(client, payload, *, signature_override=None, body_override=None):
    body = body_override or json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    timestamp = str(int(time.time()))
    request_id = payload["request_id"]
    signature = signature_override or _mac("request", timestamp, request_id, body)
    return client.post(
        "/v1/execute",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-OLA-Worker-Timestamp": timestamp,
            "X-OLA-Worker-Request-ID": request_id,
            "X-OLA-Worker-Signature": signature,
        },
    )


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)
    return TestClient(agent_worker.app)


def test_worker_executes_codeact_in_a_bounded_child_process(client):
    response = _post(client, _payload())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["schema"] == "ola.agent-worker-response.v1"
    assert data["role"] == "codeact"
    assert data["result"]["capability"] == "executed_safe_expression"
    assert data["result"]["tool_output"] == "391"
    assert data["profile"] == "ola-agent-worker-unprivileged-v1"
    expected = _mac(
        "response",
        response.headers["X-OLA-Worker-Timestamp"],
        response.headers["X-OLA-Worker-Request-ID"],
        response.content,
    )
    assert hmac.compare_digest(
        expected, response.headers["X-OLA-Worker-Response-Signature"]
    )


def test_worker_never_runs_unregistered_mcp_when_not_allowlisted(client):
    payload = _payload(role="mcp_tool_use", capabilities=["safe_expression"])
    response = _post(client, payload)
    assert response.status_code == 200
    assert response.json()["result"]["capability"] == "not_invoked"
    assert response.json()["result"]["tool_output"] == "NOT_REQUESTED"


def test_worker_rejects_missing_or_invalid_authentication(client):
    payload = _payload()
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    response = client.post(
        "/v1/execute", content=body,
        headers={
            "Content-Type": "application/json",
            "X-OLA-Worker-Timestamp": timestamp,
            "X-OLA-Worker-Request-ID": payload["request_id"],
            "X-OLA-Worker-Signature": "0" * 64,
        },
    )
    assert response.status_code == 401


def test_worker_rejects_replayed_request_id(client):
    payload = _payload()
    first = _post(client, payload)
    second = _post(client, payload)
    assert first.status_code == 200
    assert second.status_code == 409


def test_worker_rejects_unknown_role_and_capability(client):
    unknown_role = _payload(role="shell")
    assert _post(client, unknown_role).status_code == 400
    unknown_cap = _payload(capabilities=["shell"])
    assert _post(client, unknown_cap).status_code == 400


def test_worker_rejects_duplicate_json_keys(client):
    payload = _payload()
    request_id = payload["request_id"]
    timestamp = str(int(time.time()))
    body = (
        '{"schema":"ola.agent-worker-request.v1",'
        '"request_id":"' + request_id + '","request_id":"' + request_id + '",'
        '"worker_instance_id":"' + agent_worker.WORKER_INSTANCE_ID + '",'
        '"role":"codeact","task":"Calculate 17 * 23",'
        '"previous_output":{},"prior_execution":[],'
        '"allowed_capabilities":["safe_expression"]}'
    ).encode()
    response = client.post(
        "/v1/execute", content=body,
        headers={
            "X-OLA-Worker-Timestamp": timestamp,
            "X-OLA-Worker-Request-ID": request_id,
            "X-OLA-Worker-Signature": _mac("request", timestamp, request_id, body),
        },
    )
    assert response.status_code == 400


def test_worker_rejects_oversized_streamed_body(client):
    response = client.post(
        "/v1/execute",
        content=b"x" * 32769,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_supervisor_client_authenticates_and_binds_worker_response(monkeypatch):
    server = TestClient(agent_worker.app)
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://ola-agent-worker:8090")
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)

    _install_httpx_stream_adapter(
        monkeypatch, server, expected_path="/v1/execute"
    )
    result, metadata = execute_agent_role(
        role="codeact",
        task="Calculate 17 * 23 and return 391",
        previous_output={"task_digest": "a" * 64},
        prior_execution=[],
        allowed_capabilities=("safe_expression",),
        worker_instance_id=agent_worker.WORKER_INSTANCE_ID,
    )
    assert result["tool_output"] == "391"
    assert metadata["worker_instance_id"] == agent_worker.WORKER_INSTANCE_ID
    assert metadata["execution_boundary"] == "isolated_worker_container_v1"
    assert metadata["worker_protocol"] == "ola.agent-worker.v1"
    uuid.UUID(metadata["worker_request_id"])
    assert metadata["worker_timestamp"].isascii()
    assert metadata["worker_timestamp"].isdecimal()
    assert len(metadata["worker_response_signature"]) == 64
    assert len(metadata["worker_response_body"].encode("utf-8")) <= 16384
    assert len(metadata["worker_response_digest"]) == 64
    assert all(char in "0123456789abcdef" for char in metadata["worker_response_digest"])


def test_supervisor_rejects_unallowlisted_worker_endpoint(monkeypatch):
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://attacker.example:8090")
    with pytest.raises(RuntimeError, match="not an explicitly allowed internal endpoint"):
        _worker_url()


def test_worker_health_discloses_protocol_profile_and_instance_id(monkeypatch):
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)
    response = TestClient(agent_worker.app).get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body == {
        "status": "READY",
        "protocol": "ola.agent-worker.v1",
        "profile": "ola-agent-worker-unprivileged-v1",
        "worker_instance_id": agent_worker.WORKER_INSTANCE_ID,
    }
    uuid.UUID(body["worker_instance_id"])



def test_worker_child_environment_excludes_supervisor_credentials(monkeypatch):
    from app.agent_worker import _run_child
    import subprocess

    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            args, 0,
            stdout=b'{"status":"OK","result":{"capability":"not_invoked"}}',
            stderr=b"",
        )

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-be-forwarded")
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "must-not-be-forwarded")
    monkeypatch.setenv("DATABASE_URL", "must-not-be-forwarded")
    protection_calls = []
    monkeypatch.setattr(
        "app.agent_worker._protect_worker_process",
        lambda: protection_calls.append(True),
    )
    monkeypatch.setattr("app.agent_worker.subprocess.run", fake_run)
    result = _run_child(_payload())

    child_env = captured["kwargs"]["env"]
    assert protection_calls == [True]
    assert result == {"capability": "not_invoked"}
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["close_fds"] is True
    assert captured["kwargs"]["timeout"] == 5
    assert set(child_env) == {"PATH", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "LANG"}
    assert "OLA_AGENT_WORKER_CHANNEL_KEY" not in child_env
    assert "OPENAI_API_KEY" not in child_env
    assert "OLA_API_KEY_PEPPER" not in child_env
    assert "DATABASE_URL" not in child_env


def test_container_runtime_fails_closed_when_isolated_worker_is_unconfigured(monkeypatch):
    from app.agent_runtime import run_agent_task
    from app.database import SessionLocal
    from app.models import EvidenceRecord, Tenant
    from sqlalchemy import select

    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="isolated-worker-missing-config"))
        db.commit()

    monkeypatch.setenv("OLA_REQUIRE_BUILD_INFO", "1")
    monkeypatch.delenv("OLA_AGENT_EXECUTION_MODE", raising=False)
    monkeypatch.delenv("OLA_AGENT_WORKER_CHANNEL_KEY", raising=False)
    monkeypatch.delenv("OLA_AGENT_WORKER_URL", raising=False)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "e" * 40)
    monkeypatch.setattr("app.agent_runtime._runtime_source_commit", lambda: "e" * 40)

    result = run_agent_task(
        tenant_id, "Calculate 17 * 23", allowed_tools=["safe_expression"]
    )
    assert result["status"] == "FAILED"
    assert result["execution"] == []
    assert result["evidence_count"] == 0
    with SessionLocal() as db:
        types = db.scalars(
            select(EvidenceRecord.record_type)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq)
        ).all()
    assert types == [
        "execution.run.start", "execution.run.error", "execution.run.end"
    ]



def test_supervisor_health_challenge_authenticates_channel_before_provider(monkeypatch):
    from app.agent_worker_client import check_worker_health
    import httpx

    server = TestClient(agent_worker.app)
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://ola-agent-worker:8090")
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)

    _install_httpx_stream_adapter(
        monkeypatch, server, expected_path="/v1/health"
    )
    monkeypatch.setattr(
        httpx, "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("supervisor must use authenticated health challenge")
        ),
    )
    check_worker_health()


def test_supervisor_health_challenge_fails_on_channel_key_mismatch(monkeypatch):
    from app.agent_worker_client import check_worker_health

    server = TestClient(agent_worker.app)
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://ola-agent-worker:8090")
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)
    monkeypatch.setattr(agent_worker, "_channel_key", lambda: bytes.fromhex("cd" * 32))

    _install_httpx_stream_adapter(monkeypatch, server)
    with pytest.raises(RuntimeError, match="authenticated health check failed"):
        check_worker_health()



def test_nina_llm_calls_remain_in_supervisor_while_roles_use_isolated_worker(monkeypatch):
    from app.agent_runtime import AGENT_ROLES, verify_agent_run
    from app.database import SessionLocal
    from app.models import Tenant
    from app.nina import NinaOrchestrator, NinaTask

    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="isolated-worker-llm-supervisor-test"))
        db.commit()

    monkeypatch.setenv("OLA_AGENT_EXECUTION_MODE", "isolated_worker")
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://ola-agent-worker:8090")
    monkeypatch.setenv("OLA_LLM_MODE", "required")
    monkeypatch.setenv("OLA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLA_LLM_MODEL", "test-ollama-model")
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "f" * 40)

    import app.agent_runtime as runtime
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "f" * 40)
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)

    trace = []
    provider_calls = []

    def fake_provider(agent, task, context):
        provider_calls.append(agent)
        trace.append(("provider", agent))
        return {
            "provider": "ollama",
            "model": "test-ollama-model",
            "invocation_type": "real_llm",
            "prompt_digest": "a" * 64,
            "output": f"advisory output for {agent}",
            "response_id": f"ollama-test:{agent}",
        }

    monkeypatch.setattr(runtime, "_invoke_llm", fake_provider)
    worker = TestClient(agent_worker.app)

    _install_httpx_stream_adapter(
        monkeypatch, worker,
        on_request=lambda url, kwargs: trace.append(
            ("worker", url.rsplit("/", 1)[-1])
        ),
    )
    result = NinaOrchestrator().execute(
        NinaTask.create(
            tenant_id,
            "Calculate 17 * 23 and return 391",
            ["safe_expression", "llm_agent"],
        )
    )

    assert result["status"] == "VERIFIED", result
    runtime_result = result["runtime"]
    assert runtime_result["status"] == "VERIFIED", runtime_result
    assert runtime_result["final_result"] == "391"
    assert provider_calls == AGENT_ROLES
    assert trace[0] == ("worker", "health")
    expected = []
    for role in AGENT_ROLES:
        expected.extend([("worker", "execute"), ("provider", role)])
    assert trace[1:] == expected
    assert all(
        item["execution_boundary"] == "isolated_worker_container_v1"
        for item in runtime_result["execution"]
    )
    assert len({
        item["worker_instance_id"] for item in runtime_result["execution"]
    }) == 1
    assert all(
        item["invocation_type"] == "real_llm"
        and item["response_id"].startswith("ollama-test:")
        for item in runtime_result["execution"]
    )
    assert verify_agent_run(tenant_id, runtime_result["run_id"])["status"] == "VERIFIED"



def test_worker_parent_process_protection_is_required_for_health(monkeypatch):
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    calls = []

    def protect():
        calls.append("protected")

    monkeypatch.setattr(agent_worker, "_protect_worker_process", protect)
    response = TestClient(agent_worker.app).get("/health")
    assert response.status_code == 200
    assert calls == ["protected"]



def test_replay_cache_saturation_fails_closed_without_evicting_live_nonce(monkeypatch):
    agent_worker._seen_requests.clear()
    monkeypatch.setattr(agent_worker, "MAX_REPLAY_ENTRIES", 1)
    now = int(time.time())
    assert agent_worker._remember_request("first", now) is True
    assert agent_worker._remember_request("second", now) is False
    assert agent_worker._remember_request("first", now) is False
    assert list(agent_worker._seen_requests) == ["first"]


def test_authenticated_health_rejects_oversized_chunked_body(client):
    response = client.post(
        "/v1/health",
        content=iter([b"x" * 700, b"x" * 700]),
        headers={"Transfer-Encoding": "chunked"},
    )
    assert response.status_code == 413


def test_worker_rejects_non_finite_json_values(client):
    payload = _payload()
    payload["previous_output"] = {"untrusted": float("nan")}
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    response = client.post(
        "/v1/execute",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-OLA-Worker-Timestamp": timestamp,
            "X-OLA-Worker-Request-ID": payload["request_id"],
            "X-OLA-Worker-Signature": _mac("request", timestamp, payload["request_id"], body),
        },
    )
    assert response.status_code == 400



def _attested_worker_evidence(*, allowed=("safe_expression",)):
    from app.agent_worker_runtime import canonical_json

    request_id = str(uuid.uuid4())
    timestamp = str(int(time.time()))
    task = "Calculate 17 * 23 and return 391"
    previous = {"task_digest": "a" * 64}
    result = {
        "capability": "executed_safe_expression",
        "tool": "safe_expression",
        "tool_output": "391",
        "result": "safe execution returned 391",
    }
    response = {
        "schema": "ola.agent-worker-response.v1",
        "request_id": request_id,
        "role": "codeact",
        "worker_instance_id": agent_worker.WORKER_INSTANCE_ID,
        "task_digest": hashlib.sha256(task.encode()).hexdigest(),
        "input_digest": hashlib.sha256(canonical_json(previous).encode()).hexdigest(),
        "prior_execution_digest": hashlib.sha256(canonical_json([]).encode()).hexdigest(),
        "profile": "ola-agent-worker-unprivileged-v1",
        "allowed_capabilities": list(allowed),
        "result": result,
    }
    body = canonical_json(response).encode()
    digest = hashlib.sha256(body).hexdigest()
    message = f"response\n{timestamp}\n{request_id}\n{digest}".encode("ascii")
    signature = hmac.new(bytes.fromhex(CHANNEL_KEY), message, hashlib.sha256).hexdigest()
    evidence = {
        "worker_request_id": request_id,
        "worker_instance_id": agent_worker.WORKER_INSTANCE_ID,
        "worker_timestamp": timestamp,
        "worker_response_signature": signature,
        "worker_response_body": body.decode("utf-8"),
        "worker_response_digest": digest,
        "worker_protocol": "ola.agent-worker.v1",
        "worker_profile": "ola-agent-worker-unprivileged-v1",
        "task_digest": response["task_digest"],
        "input_digest": response["input_digest"],
        "worker_prior_execution_digest": response["prior_execution_digest"],
        "authorized_capabilities": sorted(allowed),
        **result,
    }
    return evidence


def test_independent_worker_attestation_verifies_exact_signed_body(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert ok, reason


def test_independent_worker_attestation_rejects_modified_body(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    evidence["worker_response_body"] = evidence["worker_response_body"].replace('"391"', '"392"')
    evidence["worker_response_digest"] = hashlib.sha256(
        evidence["worker_response_body"].encode()
    ).hexdigest()
    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert not ok
    assert reason == "worker response HMAC verification failed"


def test_independent_worker_attestation_binds_exact_capability_allowlist(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    evidence["authorized_capabilities"] = ["llm_agent"]
    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert not ok
    assert reason == "worker capability allowlist binding mismatch"



def test_independent_worker_attestation_rejects_incomplete_signed_role_result(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation
    from app.agent_worker_runtime import canonical_json

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    response = json.loads(evidence["worker_response_body"])
    del response["result"]["tool"]
    body = canonical_json(response).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    message = (
        f"response\n{evidence['worker_timestamp']}\n"
        f"{evidence['worker_request_id']}\n{digest}"
    ).encode("ascii")
    signature = hmac.new(
        bytes.fromhex(CHANNEL_KEY), message, hashlib.sha256
    ).hexdigest()
    evidence["worker_response_body"] = body.decode("utf-8")
    evidence["worker_response_digest"] = digest
    evidence["worker_response_signature"] = signature

    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert not ok
    assert reason == "worker role result schema mismatch"



def test_worker_rejects_signed_request_from_previous_instance(client, monkeypatch):
    payload = _payload()
    old_instance = payload["worker_instance_id"]
    new_instance = str(uuid.uuid4())
    assert old_instance != new_instance
    monkeypatch.setattr(agent_worker, "WORKER_INSTANCE_ID", new_instance)
    response = _post(client, payload)
    assert response.status_code == 400
    assert response.json()["detail"] == "invalid worker request"



def test_linux_parent_protection_can_be_enabled_in_short_lived_process():
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from app.agent_worker import _protect_worker_process; _protect_worker_process()",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
    assert result.returncode == 0, result.stderr



def test_worker_health_blocks_when_channel_key_is_missing(monkeypatch):
    monkeypatch.delenv("OLA_AGENT_WORKER_CHANNEL_KEY", raising=False)
    monkeypatch.setattr(agent_worker, "_protect_worker_process", lambda: None)
    response = TestClient(agent_worker.app).get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "BLOCKED"}



def test_independent_worker_attestation_rejects_wrong_role_tool_label(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation
    from app.agent_worker_runtime import canonical_json

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    response = json.loads(evidence["worker_response_body"])
    response["result"]["tool"] = "shell"
    body = canonical_json(response).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    message = (
        f"response\n{evidence['worker_timestamp']}\n"
        f"{evidence['worker_request_id']}\n{digest}"
    ).encode("ascii")
    signature = hmac.new(
        bytes.fromhex(CHANNEL_KEY), message, hashlib.sha256
    ).hexdigest()
    evidence["worker_response_body"] = body.decode("utf-8")
    evidence["worker_response_digest"] = digest
    evidence["worker_response_signature"] = signature

    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert not ok
    assert reason == "worker role capability/tool label mismatch"



def test_independent_worker_attestation_rejects_extra_signed_role_result_field(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation
    from app.agent_worker_runtime import canonical_json

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    response = json.loads(evidence["worker_response_body"])
    response["result"]["unexpected"] = "extra"
    body = canonical_json(response).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    message = (
        f"response\n{evidence['worker_timestamp']}\n"
        f"{evidence['worker_request_id']}\n{digest}"
    ).encode("ascii")
    signature = hmac.new(
        bytes.fromhex(CHANNEL_KEY), message, hashlib.sha256
    ).hexdigest()
    evidence["worker_response_body"] = body.decode("utf-8")
    evidence["worker_response_digest"] = digest
    evidence["worker_response_signature"] = signature

    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert not ok
    assert reason == "worker role result schema mismatch"



def test_supervisor_response_stream_limit_stops_before_reading_excess_body(monkeypatch):
    import httpx

    chunks_read = []

    class OversizedResponse:
        status_code = 200
        headers = {"content-encoding": "identity"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_raw(self, chunk_size=None):
            chunks_read.append("first")
            yield b"123"
            chunks_read.append("second")
            yield b"456"
            chunks_read.append("third")
            yield b"never-read"

    monkeypatch.setattr(httpx, "stream", lambda *args, **kwargs: OversizedResponse())
    with pytest.raises(RuntimeError, match="response exceeds size limit"):
        _post_limited(
            "http://ola-agent-worker:8090/v1/execute",
            content=b"request",
            headers={},
            timeout=1,
            max_bytes=4,
            max_duration_seconds=1,
        )
    assert chunks_read == ["first", "second"]


def test_supervisor_rejects_encoded_worker_response_before_reading_body(monkeypatch):
    class EncodedResponse:
        status_code = 200
        headers = {"content-encoding": "gzip"}
        iterated = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_raw(self, chunk_size=None):
            self.iterated = True
            yield b"compressed"

    response = EncodedResponse()
    monkeypatch.setattr("httpx.stream", lambda *args, **kwargs: response)
    with pytest.raises(RuntimeError, match="encoded isolated worker responses"):
        _post_limited(
            "http://ola-agent-worker:8090/v1/execute",
            content=b"request",
            headers={},
            timeout=1,
            max_bytes=16,
            max_duration_seconds=1,
        )
    assert response.iterated is False


def test_supervisor_response_content_length_rejected_before_stream_read(monkeypatch):
    import httpx

    class DeclaredOversizeResponse:
        status_code = 200
        headers = {"content-length": "999999999"}
        iterated = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_raw(self, chunk_size=None):
            self.iterated = True
            yield b"x"

    response = DeclaredOversizeResponse()
    monkeypatch.setattr(httpx, "stream", lambda *args, **kwargs: response)
    with pytest.raises(RuntimeError, match="response exceeds size limit"):
        _post_limited(
            "http://ola-agent-worker:8090/v1/health",
            content=b"request",
            headers={},
            timeout=1,
            max_bytes=4,
            max_duration_seconds=1,
        )
    assert response.iterated is False



def test_independent_worker_attestation_binds_prior_execution_digest(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    evidence["worker_prior_execution_digest"] = "f" * 64
    ok, reason = verify_worker_attestation(evidence, "codeact")
    assert not ok
    assert reason == "worker prior execution digest mismatch"



def test_supervisor_response_total_duration_limit_stops_slow_stream(monkeypatch):
    chunks_read = []
    times = iter((100.0, 100.5, 102.0))
    last_time = [102.0]

    def fake_monotonic():
        try:
            last_time[0] = next(times)
        except StopIteration:
            pass
        return last_time[0]

    class SlowResponse:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_raw(self, chunk_size=None):
            chunks_read.append("first")
            yield b"1"
            chunks_read.append("second")
            yield b"2"
            chunks_read.append("third")
            yield b"never-read"

    monkeypatch.setattr(
        "app.agent_worker_client.time.monotonic", fake_monotonic
    )
    monkeypatch.setattr(
        "httpx.stream", lambda *args, **kwargs: SlowResponse()
    )
    with pytest.raises(RuntimeError, match="response exceeded time limit"):
        _post_limited(
            "http://ola-agent-worker:8090/v1/execute",
            content=b"request",
            headers={},
            timeout=1,
            max_bytes=100,
            max_duration_seconds=1,
        )
    assert chunks_read == ["first", "second"]



def test_independent_worker_attestation_rejects_context_digest_not_reconstructed_from_prior_agents(monkeypatch):
    from app.agent_worker_attestation import verify_worker_attestation

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    evidence = _attested_worker_evidence()
    evidence["worker_prior_execution_digest"] = hashlib.sha256(
        b"[]"
    ).hexdigest()
    ok, reason = verify_worker_attestation(
        evidence,
        "codeact",
        expected_prior_execution_digest="f" * 64,
    )
    assert not ok
    assert reason == "worker prior execution context digest mismatch"



def test_supervisor_rejects_compressed_worker_response_before_read(monkeypatch):
    import httpx

    class CompressedResponse:
        status_code = 200
        headers = {"content-encoding": "gzip", "content-length": "128"}
        iterated = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_raw(self, chunk_size=None):
            self.iterated = True
            yield b"compressed"

    response = CompressedResponse()
    monkeypatch.setattr(httpx, "stream", lambda *args, **kwargs: response)
    with pytest.raises(RuntimeError, match="encoded isolated worker responses are not permitted"):
        _post_limited(
            "http://ola-agent-worker:8090/v1/execute",
            content=b"request",
            headers={"Accept-Encoding": "identity"},
            timeout=1,
            max_bytes=16,
            max_duration_seconds=1,
        )
    assert response.iterated is False
