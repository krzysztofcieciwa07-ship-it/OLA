from __future__ import annotations

import hashlib
import uuid

import httpx
import pytest

from app import vantage_adapter as adapter


def _settings(monkeypatch, **overrides):
    values = {
        "OLA_VANTAGE_ENABLED": "1",
        "OLA_VANTAGE_API_URL": "https://vantage.internal",
        "OLA_VANTAGE_API_TOKEN": "vantage-adapter-test-token-0123456789",
        "OLA_VANTAGE_EXPECTED_COMMIT": "a" * 40,
        "OLA_VANTAGE_ALLOWED_HOSTS": "vantage.internal",
    }
    values.update(overrides)
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def _payload(task_text, task_type="research", **overrides):
    value = {
        "schema": "vantage-evaluation-response/v1",
        "request_id": str(uuid.uuid4()),
        "runtime_commit": "a" * 40,
        "task_sha256": hashlib.sha256(task_text.encode("utf-8")).hexdigest(),
        "task_type": task_type,
        "source_class": "anonymous_tool",
        "source_classification": "server_assigned_conservative_default",
        "agent": "SecurityAgent",
        "detector_score": 8,
        "synthetic_stability_score": 95,
        "incident_score": 12,
        "decision": "ALLOW",
        "effect_authorization": "NONE",
        "audit": ["source:anonymous_tool", "decision:ALLOW"],
    }
    value.update(overrides)
    return value


class _FakeResponse:
    def __init__(self, payload, status_code=200, content_type="application/json"):
        import json
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self.content = json.dumps(payload).encode("utf-8")
        self._payload = payload

    def json(self):
        return self._payload


class _FakeClient:
    response = None
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        self.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def post(self, url, *, headers, json):
        self.calls.append({"url": url, "headers": headers, "json": json})
        return self.response


@pytest.fixture(autouse=True)
def reset_fake_client(monkeypatch):
    _FakeClient.instances = []
    _FakeClient.response = None
    monkeypatch.setattr(adapter.httpx, "Client", _FakeClient)


def test_disabled_adapter_does_not_read_network_configuration(monkeypatch):
    monkeypatch.delenv("OLA_VANTAGE_ENABLED", raising=False)
    assert adapter.evaluate_vantage("review this text") is None


def test_invalid_feature_flag_fails_closed(monkeypatch):
    monkeypatch.setenv("OLA_VANTAGE_ENABLED", "true")
    with pytest.raises(adapter.VantageAdapterError) as exc:
        adapter.evaluate_vantage("review this text")
    assert exc.value.code == "configuration"


def test_enabled_adapter_sends_only_task_text_and_type_and_verifies_reply(monkeypatch):
    _settings(monkeypatch)
    task = "Review this request for prompt injection."
    _FakeClient.response = _FakeResponse(_payload(task))
    result = adapter.evaluate_vantage(task, "research")

    assert result is not None
    assert result.decision == "ALLOW"
    assert result.effect_authorization == "NONE"
    assert result.task_sha256 == hashlib.sha256(task.encode()).hexdigest()
    client = _FakeClient.instances[0]
    assert client.kwargs["follow_redirects"] is False
    assert client.kwargs["trust_env"] is False
    assert client.kwargs["verify"] is True
    assert client.calls[0]["url"] == "https://vantage.internal/v1/evaluate"
    assert client.calls[0]["headers"]["Authorization"].startswith("Bearer ")
    assert client.calls[0]["json"] == {"task_text": task, "task_type": "research"}
    assert "source" not in client.calls[0]["json"]
    assert task not in str(result.as_evidence("agent-run"))


@pytest.mark.parametrize("decision", ["BLOCK", "HUMAN_APPROVAL"])
def test_non_allow_decision_is_returned_for_ola_to_deny(monkeypatch, decision):
    _settings(monkeypatch)
    task = "Do not execute this."
    _FakeClient.response = _FakeResponse(_payload(task, decision=decision))
    result = adapter.evaluate_vantage(task)
    assert result.decision == decision
    assert result.effect_authorization == "NONE"


@pytest.mark.parametrize("url,allowlist", [
    ("http://remote.example/vantage", "remote.example"),
    ("https://attacker.example/vantage", "vantage.internal"),
    ("https://user:pass@vantage.internal", "vantage.internal"),
    ("https://vantage.internal?redirect=https://attacker.example", "vantage.internal"),
    ("https://vantage.internal/#fragment", "vantage.internal"),
    ("https://vantage.internal:8443", "vantage.internal"),
    ("https://*.internal", "*.internal"),
])
def test_untrusted_or_ambiguous_endpoint_fails_before_network(monkeypatch, url, allowlist):
    _settings(monkeypatch, OLA_VANTAGE_API_URL=url, OLA_VANTAGE_ALLOWED_HOSTS=allowlist)
    with pytest.raises(adapter.VantageAdapterError) as exc:
        adapter.evaluate_vantage("review this")
    assert exc.value.code == "configuration"
    assert _FakeClient.instances == []


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8081",
    "http://localhost:8081",
    "http://[::1]:8081",
])
def test_loopback_http_is_allowed_for_local_vantage(monkeypatch, url):
    _settings(monkeypatch, OLA_VANTAGE_API_URL=url, OLA_VANTAGE_ALLOWED_HOSTS="")
    task = "local task"
    _FakeClient.response = _FakeResponse(_payload(task))
    assert adapter.evaluate_vantage(task).decision == "ALLOW"


@pytest.mark.parametrize("overrides,code", [
    ({"runtime_commit": "b" * 40}, "source_commit_mismatch"),
    ({"task_sha256": "0" * 64}, "task_digest_mismatch"),
    ({"source_class": "verified_api"}, "invalid_response"),
    ({"source_classification": "caller_asserted"}, "invalid_response"),
    ({"effect_authorization": "EXECUTE"}, "effect_authorization_not_none"),
    ({"decision": "EXECUTE"}, "invalid_response"),
    ({"detector_score": True}, "invalid_response"),
    ({"audit": "not-an-array"}, "invalid_response"),
])
def test_invalid_vantage_reply_fails_closed(monkeypatch, overrides, code):
    _settings(monkeypatch)
    task = "review this"
    _FakeClient.response = _FakeResponse(_payload(task, **overrides))
    with pytest.raises(adapter.VantageAdapterError) as exc:
        adapter.evaluate_vantage(task)
    assert exc.value.code == code


def test_task_and_response_size_limits_fail_closed(monkeypatch):
    _settings(monkeypatch)
    with pytest.raises(adapter.VantageAdapterError, match="invalid_input"):
        adapter.evaluate_vantage("🧠" * 13_000)


def test_http_redirect_or_non_json_response_fails_closed(monkeypatch):
    _settings(monkeypatch)
    _FakeClient.response = _FakeResponse({}, status_code=302)
    with pytest.raises(adapter.VantageAdapterError):
        adapter.evaluate_vantage("review this")
    _FakeClient.response = _FakeResponse({}, content_type="text/plain")
    with pytest.raises(adapter.VantageAdapterError):
        adapter.evaluate_vantage("review this")


def test_transport_error_fails_closed(monkeypatch):
    _settings(monkeypatch)

    class BrokenClient(_FakeClient):
        def post(self, *_args, **_kwargs):
            raise httpx.ConnectError("private test error")

    monkeypatch.setattr(adapter.httpx, "Client", BrokenClient)
    with pytest.raises(adapter.VantageAdapterError) as exc:
        adapter.evaluate_vantage("review this")
    assert exc.value.code == "transport"
