import hashlib
import hmac
import json
import os
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app import agent_worker
from app.agent_worker_client import execute_agent_role, _worker_url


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
        "role": role,
        "task": "Calculate 17 * 23 and return 391",
        "previous_output": {"task_digest": "a" * 64},
        "prior_execution": [],
        "allowed_capabilities": capabilities or ["safe_expression"],
    }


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

    import httpx

    def fake_post(url, **kwargs):
        assert url == "http://ola-agent-worker:8090/v1/execute"
        response = server.post(url, content=kwargs["content"], headers=kwargs["headers"])
        return response

    monkeypatch.setattr(httpx, "post", fake_post)
    result, metadata = execute_agent_role(
        role="codeact",
        task="Calculate 17 * 23 and return 391",
        previous_output={"task_digest": "a" * 64},
        prior_execution=[],
        allowed_capabilities=("safe_expression",),
    )
    assert result["tool_output"] == "391"
    assert metadata["execution_boundary"] == "isolated_worker_container_v1"
    assert metadata["worker_protocol"] == "ola.agent-worker.v1"
    uuid.UUID(metadata["worker_request_id"])
    assert len(metadata["worker_response_digest"]) == 64
    assert all(char in "0123456789abcdef" for char in metadata["worker_response_digest"])


def test_supervisor_rejects_unallowlisted_worker_endpoint(monkeypatch):
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://attacker.example:8090")
    with pytest.raises(RuntimeError, match="not an explicitly allowed internal endpoint"):
        _worker_url()


def test_worker_health_discloses_only_protocol_profile():
    response = TestClient(agent_worker.app).get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "READY",
        "protocol": "ola.agent-worker.v1",
        "profile": "ola-agent-worker-unprivileged-v1",
    }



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
    monkeypatch.setattr("app.agent_worker.subprocess.run", fake_run)
    result = _run_child(_payload())

    child_env = captured["kwargs"]["env"]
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

    def fake_post(url, **kwargs):
        assert url == "http://ola-agent-worker:8090/v1/health"
        return server.post(url, content=kwargs["content"], headers=kwargs["headers"])

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(
        httpx, "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("supervisor must use authenticated health challenge")
        ),
    )
    check_worker_health()


def test_supervisor_health_challenge_fails_on_channel_key_mismatch(monkeypatch):
    from app.agent_worker_client import check_worker_health
    import httpx

    server = TestClient(agent_worker.app)
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://ola-agent-worker:8090")
    monkeypatch.setattr(agent_worker, "_channel_key", lambda: bytes.fromhex("cd" * 32))

    def fake_post(url, **kwargs):
        return server.post(url, content=kwargs["content"], headers=kwargs["headers"])

    monkeypatch.setattr(httpx, "post", fake_post)
    with pytest.raises(RuntimeError, match="authenticated health check failed"):
        check_worker_health()



def test_nina_llm_calls_remain_in_supervisor_while_roles_use_isolated_worker(monkeypatch):
    from app.agent_runtime import AGENT_ROLES, verify_agent_run
    from app.database import SessionLocal
    from app.models import Tenant
    from app.nina import NinaOrchestrator, NinaTask
    import httpx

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

    def fake_post(url, **kwargs):
        path = url.rsplit("/", 1)[-1]
        trace.append(("worker", path))
        return worker.post(url, content=kwargs["content"], headers=kwargs["headers"])

    monkeypatch.setattr(httpx, "post", fake_post)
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
        expected.extend([("provider", role), ("worker", "execute")])
    assert trace[1:] == expected
    assert all(
        item["execution_boundary"] == "isolated_worker_container_v1"
        for item in runtime_result["execution"]
    )
    assert all(
        item["invocation_type"] == "real_llm"
        and item["response_id"].startswith("ollama-test:")
        for item in runtime_result["execution"]
    )
    assert verify_agent_run(tenant_id, runtime_result["run_id"])["status"] == "VERIFIED"



def test_same_uid_child_cannot_read_worker_parent_environment(monkeypatch):
    from app.agent_worker import _protect_worker_process
    import subprocess
    import sys

    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    _protect_worker_process()
    probe = (
        "import os; "
        "path=f'/proc/{os.getppid()}/environ'; "
        "data=open(path, 'rb').read(); "
        "print('CHANNEL_KEY_VISIBLE' if b'OLA_AGENT_WORKER_CHANNEL_KEY=' in data else 'BLOCKED')"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=3,
        check=False,
        close_fds=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "BLOCKED"



def test_nina_blocks_before_provider_when_worker_channel_key_mismatches(monkeypatch):
    from app.agent_runtime import run_agent_task
    from app.database import SessionLocal
    from app.models import Tenant
    import app.agent_runtime as runtime
    import httpx

    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="worker-key-mismatch-no-provider-test"))
        db.commit()

    monkeypatch.setenv("OLA_AGENT_EXECUTION_MODE", "isolated_worker")
    monkeypatch.setenv("OLA_AGENT_WORKER_CHANNEL_KEY", CHANNEL_KEY)
    monkeypatch.setenv("OLA_AGENT_WORKER_URL", "http://ola-agent-worker:8090")
    monkeypatch.setenv("OLA_LLM_MODE", "required")
    monkeypatch.setenv("OLA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLA_LLM_MODEL", "test-ollama-model")
    monkeypatch.setattr(runtime, "_runtime_source_commit", lambda: "f" * 40)
    monkeypatch.setattr(
        agent_worker, "_channel_key", lambda: bytes.fromhex("cd" * 32)
    )

    worker = TestClient(agent_worker.app)

    def fake_post(url, **kwargs):
        return worker.post(url, content=kwargs["content"], headers=kwargs["headers"])

    monkeypatch.setattr(httpx, "post", fake_post)
    provider_calls = []

    def forbidden_provider(*args, **kwargs):
        provider_calls.append((args, kwargs))
        raise AssertionError("provider must not be called when worker HMAC preflight fails")

    monkeypatch.setattr(runtime, "_invoke_llm", forbidden_provider)
    result = run_agent_task(
        tenant_id,
        "Calculate 17 * 23",
        allowed_tools=("safe_expression", "llm_agent"),
    )

    assert result["status"] == "FAILED", result
    assert provider_calls == []
    assert result["execution"] == []
