import io
import json
import uuid

import httpx
from sqlalchemy import select

from app.chat_runtime import chat
from app.database import SessionLocal
from app.models import EvidenceRecord, Tenant


def _tenant():
    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="chat-runtime-test"))
        db.commit()
    return tenant_id


def test_ollama_chat_uses_explicit_internal_host_allowlist_and_records_evidence(monkeypatch):
    tenant_id = _tenant()
    calls = []

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"model": "qwen2.5:0.5b-instruct", "message": {"content": "Wynik z lokalnej NINY."}}

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        return Response()

    monkeypatch.setenv("NINA_CHAT_PROVIDER", "ollama")
    monkeypatch.setenv("NINA_CHAT_MODEL", "qwen2.5:0.5b-instruct")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama:11434")
    monkeypatch.setenv("OLA_OLLAMA_HTTP_ALLOWED_HOSTS", "ollama")
    monkeypatch.setattr(httpx, "post", fake_post)

    result = chat(tenant_id, [{"role": "user", "content": "Cześć"}])

    assert result["status"] == "COMPLETED_UNVERIFIED"
    assert result["provider"] == "ollama"
    assert result["model"] == "qwen2.5:0.5b-instruct"
    assert result["message"] == "Wynik z lokalnej NINY."
    assert calls[0][0] == "http://ollama:11434/api/chat"
    assert calls[0][1]["follow_redirects"] is False
    assert calls[0][1]["trust_env"] is False
    assert calls[0][1]["json"]["stream"] is False
    assert calls[0][1]["json"]["messages"][0]["role"] == "system"

    with SessionLocal() as db:
        row = db.scalar(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .where(EvidenceRecord.record_type == "chat.completed")
        )
    assert row is not None
    assert '"provider":"ollama"' in row.payload_json
    assert '"response_digest":' in row.payload_json


def test_ollama_chat_blocks_unallowlisted_internal_host_without_network_call(monkeypatch):
    tenant_id = _tenant()
    calls = []

    def forbidden(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("unapproved Ollama host must be rejected before network access")

    monkeypatch.setenv("NINA_CHAT_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://attacker.internal:11434")
    monkeypatch.delenv("OLA_OLLAMA_HTTP_ALLOWED_HOSTS", raising=False)
    monkeypatch.setattr(httpx, "post", forbidden)

    result = chat(tenant_id, [{"role": "user", "content": "Cześć"}])

    assert result["status"] == "BLOCK"
    assert "allowlist" in result["reason"].lower() or "approved" in result["reason"].lower()
    assert calls == []


def test_ollama_chat_blocks_nonstandard_internal_port(monkeypatch):
    tenant_id = _tenant()
    monkeypatch.setenv("NINA_CHAT_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama:8080")
    monkeypatch.setenv("OLA_OLLAMA_HTTP_ALLOWED_HOSTS", "ollama")

    result = chat(tenant_id, [{"role": "user", "content": "Cześć"}])

    assert result["status"] == "BLOCK"
    assert "port" in result["reason"].lower()


def test_ollama_chat_blocks_malformed_provider_payload(monkeypatch):
    tenant_id = _tenant()

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return ["not", "an", "object"]

    monkeypatch.setenv("NINA_CHAT_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: Response())

    result = chat(tenant_id, [{"role": "user", "content": "Cześć"}])

    assert result["status"] == "BLOCK"
    assert result["reason"] == "Ollama response contained no message text"



def test_openai_chat_preserves_the_current_default_model(monkeypatch):
    tenant_id = _tenant()
    calls = []

    def fake_urlopen(request, timeout):
        calls.append((json.loads(request.data), timeout))
        return io.BytesIO(b'{"output_text":"Model default verified","output":[]}')

    monkeypatch.delenv("NINA_CHAT_PROVIDER", raising=False)
    monkeypatch.delenv("NINA_CHAT_MODEL", raising=False)
    monkeypatch.delenv("OLA_LLM_MODEL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-api-key")
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    result = chat(tenant_id, [{"role": "user", "content": "Test"}])

    assert result["status"] == "COMPLETED_UNVERIFIED"
    assert result["provider"] == "openai"
    assert calls[0][0]["model"] == "gpt-6-luna"
    assert calls[0][1] == 45
