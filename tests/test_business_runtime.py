import hashlib

import pytest

from app.business_runtime import run_invoice_verify_task
from app.invoice_verify import canonical_json, make_invoice_verify_task, InvoiceVerificationRejected


def model_output():
    return canonical_json({
        "supplier": "ACME NV",
        "invoice_number": "INV-001",
        "currency": "EUR",
        "issue_date": "2026-12-01",
        "line_items": [{"description": "Consulting", "net_amount": "100.00", "vat_rate_percent": "21"}],
        "stated_totals": {"net": "100.00", "vat": "21.00", "gross": "121.00"},
        "unresolved_items": [],
        "model_discrepancies": [],
    })


def response(**overrides):
    data = {
        "provider": "ollama",
        "model": "qwen2.5:7b-instruct",
        "invocation_type": "real_llm",
        "prompt_digest": "a" * 64,
        "response_id": "ollama:" + "b" * 64,
        "response_id_kind": "body_sha256_reference",
        "output": model_output(),
    }
    data.update(overrides)
    return data


def setup_model(monkeypatch):
    monkeypatch.setenv("OLA_LLM_MODE", "required")
    monkeypatch.setenv("OLA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLA_LLM_MODEL", "qwen2.5:7b-instruct")


def test_invoice_runtime_requires_explicit_real_model_configuration(monkeypatch):
    monkeypatch.setenv("OLA_LLM_MODE", "deterministic")
    monkeypatch.setenv("OLA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLA_LLM_MODEL", "qwen2.5:7b-instruct")
    calls = []
    with pytest.raises(InvoiceVerificationRejected):
        run_invoice_verify_task("tenant-1", "requester-1", make_invoice_verify_task("invoice"),
                                ["invoice.verify"], model_invoker=lambda *args: calls.append(args))
    assert calls == []


def test_invoice_runtime_emits_decimal_result_only_with_real_llm_evidence(monkeypatch):
    setup_model(monkeypatch)
    calls = []
    def invoke(agent, task, context):
        calls.append((agent, task, context))
        return response()
    result = run_invoice_verify_task(
        "tenant-1", "requester-1", make_invoice_verify_task("real invoice text"),
        ["invoice.verify"],
        execution_context={
            "order_id": "order-1", "execution_job_id": "job-1", "request_hash": "c" * 64,
        },
        model_invoker=invoke,
    )
    business = result["business_result"]
    assert calls[0][0] == "invoice.verify"
    assert result["status"] == "BUSINESS_RESULT_READY"
    assert business["calculation"]["net"] == "100.00"
    assert business["calculation"]["vat"] == "21.00"
    assert business["calculation"]["gross"] == "121.00"
    assert business["bindings"]["request_hash"] == "c" * 64
    assert business["payment_action"] == "NONE"
    assert result["model_evidence"]["real_llm_invoked"] is True
    assert result["business_result_sha256"] == hashlib.sha256(
        canonical_json(business).encode("utf-8")
    ).hexdigest()


def test_invoice_runtime_rejects_missing_response_id_and_invalid_invoice_content(monkeypatch):
    setup_model(monkeypatch)
    with pytest.raises(InvoiceVerificationRejected):
        run_invoice_verify_task(
            "tenant-1", "requester-1", make_invoice_verify_task("invoice"),
            ["invoice.verify"], model_invoker=lambda *args: response(response_id=None),
        )
    with pytest.raises(InvoiceVerificationRejected):
        run_invoice_verify_task(
            "tenant-1", "requester-1", make_invoice_verify_task("invoice"),
            ["invoice.verify"], model_invoker=lambda *args: response(output="not-json"),
        )
