import hashlib
import json
import os
import urllib.error
import urllib.request
from typing import Any

SYSTEM_PROMPT = """You are NINA, a precise execution assistant.
Be useful, concise, and honest. Never claim an action was executed unless the execution endpoint returned VERIFIED evidence.
When a user asks for an action that requires execution, explain that the verified execution path is /nina-run.
"""


def _record_chat(tenant_id: str, *, provider: str, model: str, message_count: int, text: str) -> None:
    from .main import append_record

    append_record(
        tenant_id,
        "chat.completed",
        {
            "provider": provider,
            "model": model,
            "message_count": message_count,
            "response_digest": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        },
    )


def _chat_with_ollama(
    tenant_id: str,
    messages: list[dict[str, str]],
    model: str,
) -> dict[str, Any]:
    from .agent_runtime import _validate_ollama_base_url

    base_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
    try:
        base_url = _validate_ollama_base_url(base_url)
    except RuntimeError as exc:
        # Preserve the policy category without returning raw exception text.
        detail = str(exc).lower()
        if "port" in detail:
            reason = "Ollama provider port is not allowlisted"
        elif "allowlist" in detail or "approved" in detail or "host" in detail:
            reason = "Ollama provider host is not allowlisted"
        else:
            reason = "Ollama provider configuration is invalid"
        return {"status": "BLOCK", "reason": reason}

    import httpx

    payload = {
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}] + messages[-20:],
        "stream": False,
        "options": {"temperature": 0},
    }
    try:
        response = httpx.post(
            base_url + "/api/chat",
            json=payload,
            timeout=min(60.0, max(1.0, float(os.getenv("NINA_CHAT_TIMEOUT", "45")))),
            follow_redirects=False,
            trust_env=False,
        )
        response.raise_for_status()
        body = response.json()
    except (httpx.HTTPError, TimeoutError, ValueError) as exc:
        return {"status": "BLOCK", "reason": f"LLM request failed: {exc.__class__.__name__}"}

    message = body.get("message") if isinstance(body, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str) or not content.strip():
        return {"status": "BLOCK", "reason": "Ollama response contained no message text"}

    _record_chat(
        tenant_id,
        provider="ollama",
        model=model,
        message_count=len(messages),
        text=content,
    )
    return {
        "status": "COMPLETED_UNVERIFIED",
        "message": content,
        "provider": "ollama",
        "model": model,
    }


def _chat_with_openai(
    tenant_id: str,
    messages: list[dict[str, str]],
    model: str,
) -> dict[str, Any]:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return {
            "status": "BLOCK",
            "reason": "OPENAI_API_KEY is not configured",
            "message": "NINA conversational LLM access is not configured yet.",
        }

    payload = {"model": model, "input": [{"role": "system", "content": SYSTEM_PROMPT}] + messages[-20:]}
    req = urllib.request.Request(
        "https://api.openai.com/v1/responses",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            data = json.load(response)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        return {"status": "BLOCK", "reason": f"LLM request failed: {exc.__class__.__name__}"}

    text = data.get("output_text")
    if not text:
        for item in data.get("output", []):
            for part in item.get("content", []):
                if part.get("type") == "output_text":
                    text = part.get("text")
                    break
            if text:
                break
    if not text:
        return {"status": "BLOCK", "reason": "LLM returned no output"}

    _record_chat(
        tenant_id,
        provider="openai",
        model=model,
        message_count=len(messages),
        text=text,
    )
    return {"status": "COMPLETED_UNVERIFIED", "message": text, "provider": "openai", "model": model}


def chat(tenant_id: str, messages: list[dict[str, str]]) -> dict[str, Any]:
    provider = os.getenv("NINA_CHAT_PROVIDER", "openai").strip().lower()
    model = os.getenv(
        "NINA_CHAT_MODEL",
        os.getenv("OLA_LLM_MODEL", os.getenv("OLLAMA_MODEL", "gpt-6-luna")),
    ).strip()
    if not model:
        return {"status": "BLOCK", "reason": "NINA_CHAT_MODEL must be explicitly configured"}

    if provider == "ollama":
        return _chat_with_ollama(tenant_id, messages, model)
    if provider == "openai":
        return _chat_with_openai(tenant_id, messages, model)
    return {"status": "BLOCK", "reason": "NINA_CHAT_PROVIDER must be openai or ollama"}
