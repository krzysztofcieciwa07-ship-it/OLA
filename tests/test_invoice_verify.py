import hashlib
import json

import pytest

from app.invoice_verify import (
    SERVICE_ID, SERVICE_VERSION, InvoiceVerificationRejected, build_business_result,
    canonical_json, parse_invoice_model_output, parse_invoice_verify_task,
    validate_business_result_digest,
)


def contract(text="invoice sample"):
    return canonical_json({"service_id": SERVICE_ID, "service_version": SERVICE_VERSION, "invoice_text": text})


def extraction():
    return {
        "supplier": "ACME NV", "invoice_number": "INV-001", "currency": "EUR", "issue_date": "2026-12-01",
        "line_items": [
            {"description": "Consulting", "net_amount": "100.00", "vat_rate_percent": "21"},
            {"description": "Hosting", "net_amount": "50.00", "vat_rate_percent": "6"},
        ],
        "stated_totals": {"net": "150.00", "vat": "24.00", "gross": "174.00"},
        "unresolved_items": [], "model_discrepancies": [],
    }


def model_evidence():
    profile = {"provider": "ollama", "model": "qwen2.5:7b-instruct", "invocation_type": "real_llm"}
    return {
        "real_llm_invoked": True, **profile,
        "profile_id": "ollama:qwen2.5:7b-instruct",
        "profile_sha256": hashlib.sha256(canonical_json(profile).encode()).hexdigest(),
        "prompt_sha256": "b" * 64, "response_sha256": "c" * 64,
        "response_id": "ollama:" + "d" * 64,
        "response_id_is_provider_native": False,
        "provider_response_id_kind": "body_sha256_reference",
    }


def test_invoice_task_accepts_only_the_pinned_contract():
    assert parse_invoice_verify_task(contract("actual invoice"))["invoice_text"] == "actual invoice"
    from app.nina import NinaOrchestrator, NinaTask, REGISTERED_TOOLS
    task = NinaTask.create("tenant-1", contract(), ["invoice.verify"])
    assert "invoice.verify" not in REGISTERED_TOOLS
    assert NinaOrchestrator().plan(task).status == "BLOCK"
    assert NinaOrchestrator(registered_tools=("invoice.verify",)).plan(task).status == "ALLOW"


@pytest.mark.parametrize("task", [
    "not-json",
    canonical_json({"service_id": "invoice.other", "service_version": "1.0.0", "invoice_text": "x"}),
    canonical_json({"service_id": "invoice.verify", "service_version": "9.9.9", "invoice_text": "x"}),
    canonical_json({"service_id": "invoice.verify", "service_version": "1.0.0"}),
    '{"service_id":"invoice.verify","service_id":"invoice.other","service_version":"1.0.0","invoice_text":"x"}',
])
def test_invoice_task_rejects_unknown_version_missing_and_malformed_contract(task):
    with pytest.raises(InvoiceVerificationRejected):
        parse_invoice_verify_task(task)


def test_invoice_result_uses_decimal_per_rate_subtotal_and_never_authorizes_payment():
    task = parse_invoice_verify_task(contract())
    result, digest = build_business_result(
        task, parse_invoice_model_output(canonical_json(extraction())), model_evidence(),
        execution_context={"tenant_id": "tenant-1", "order_id": "order-1",
                           "execution_job_id": "job-1", "requester_id": "requester-1",
                           "request_hash": "e" * 64},
        run_id="run-1", invoice_text_sha256=hashlib.sha256(b"invoice sample").hexdigest(),
    )
    assert result["calculation"]["net"] == "150.00"
    assert result["calculation"]["vat"] == "24.00"
    assert result["calculation"]["gross"] == "174.00"
    assert result["calculation"]["rounding_policy"] == "per_vat_rate_subtotal_half_up"
    assert result["verification_status"] == "VERIFIED"
    assert result["payment_action"] == "NONE"
    assert result["bindings"]["order_id"] == "order-1"
    assert validate_business_result_digest(result, digest)


def test_invoice_result_requires_real_llm_profile_and_response_evidence():
    invalid = model_evidence()
    invalid["real_llm_invoked"] = False
    with pytest.raises(InvoiceVerificationRejected):
        build_business_result(
            parse_invoice_verify_task(contract()), parse_invoice_model_output(canonical_json(extraction())),
            invalid, execution_context={}, run_id="run-1", invoice_text_sha256="f" * 64,
        )


def test_invoice_result_flags_mismatch_and_unresolved_items():
    raw = extraction()
    raw["stated_totals"]["gross"] = "173.99"
    raw["unresolved_items"] = ["discount treatment unclear"]
    result, _ = build_business_result(
        parse_invoice_verify_task(contract()), parse_invoice_model_output(canonical_json(raw)),
        model_evidence(), execution_context={}, run_id="run-2", invoice_text_sha256="f" * 64,
    )
    assert result["verification_status"] == "MISMATCH"
    assert result["discrepancies"][0]["field"] == "gross"
    assert result["payment_action"] == "NONE"


def test_missing_optional_invoice_fields_are_reported_as_unresolved():
    raw = extraction()
    raw["supplier"] = "   "
    raw["invoice_number"] = None
    raw["issue_date"] = ""
    result, _ = build_business_result(
        parse_invoice_verify_task(contract()),
        parse_invoice_model_output(canonical_json(raw)),
        model_evidence(),
        execution_context={},
        run_id="run-missing-fields",
        invoice_text_sha256="f" * 64,
    )
    assert result["verification_status"] == "REVIEW_REQUIRED"
    assert any("supplier" in item for item in result["unresolved_items"])
    assert any("invoice_number" in item for item in result["unresolved_items"])
    assert any("issue_date" in item for item in result["unresolved_items"])



def test_independent_igor_verifies_invoice_result_and_rejects_recomputed_arithmetic_tampering():
    context = {
        "tenant_id": "tenant-1",
        "order_id": "order-1",
        "execution_job_id": "job-1",
        "requester_id": "requester-1",
        "request_hash": "e" * 64,
    }
    source_sha = hashlib.sha256(b"invoice sample").hexdigest()
    result, digest = build_business_result(
        parse_invoice_verify_task(contract("invoice sample")),
        parse_invoice_model_output(canonical_json(extraction())),
        model_evidence(),
        execution_context=context,
        run_id="igor-run-1",
        invoice_text_sha256=source_sha,
    )
    from app.igor_evidence_verifier import verify_invoice_business_result

    ok, reason = verify_invoice_business_result(
        result,
        digest,
        expected_bindings=context,
        expected_invoice_text_sha256=source_sha,
    )
    assert ok, reason

    # Recompute the public digest after tampering: IGOR must still reject the
    # arithmetic, not merely rely on the result hash.
    tampered = {**result, "calculation": {**result["calculation"], "gross": "999.99"}}
    tampered_digest = hashlib.sha256(canonical_json(tampered).encode("utf-8")).hexdigest()
    ok, reason = verify_invoice_business_result(
        tampered,
        tampered_digest,
        expected_bindings=context,
        expected_invoice_text_sha256=source_sha,
    )
    assert not ok
    assert "independent Decimal recomputation" in reason


def test_independent_igor_rejects_wrong_invoice_bindings_even_with_valid_digest():
    context = {
        "tenant_id": "tenant-1",
        "order_id": "order-1",
        "execution_job_id": "job-1",
        "requester_id": "requester-1",
        "request_hash": "e" * 64,
    }
    source_sha = hashlib.sha256(b"invoice sample").hexdigest()
    result, digest = build_business_result(
        parse_invoice_verify_task(contract("invoice sample")),
        parse_invoice_model_output(canonical_json(extraction())),
        model_evidence(),
        execution_context=context,
        run_id="igor-run-2",
        invoice_text_sha256=source_sha,
    )
    from app.igor_evidence_verifier import verify_invoice_business_result

    wrong_bindings = {**context, "order_id": "different-order"}
    ok, reason = verify_invoice_business_result(
        result,
        digest,
        expected_bindings=wrong_bindings,
        expected_invoice_text_sha256=source_sha,
    )
    assert not ok
    assert "bindings do not match" in reason



def test_service_specific_evidence_verifier_has_no_six_record_limit(monkeypatch):
    from app.igor_evidence_verifier import canonical_json as _unused
    import scripts.verify_business_invoice as invoice_evidence_verifier

    context = {
        "tenant_id": "tenant-1",
        "order_id": "order-1",
        "execution_job_id": "job-1",
        "requester_id": "requester-1",
        "request_hash": "e" * 64,
    }
    source_sha = hashlib.sha256(b"invoice sample").hexdigest()
    result, digest = build_business_result(
        parse_invoice_verify_task(contract("invoice sample")),
        parse_invoice_model_output(canonical_json(extraction())),
        model_evidence(),
        execution_context=context,
        run_id="verify-run-1",
        invoice_text_sha256=source_sha,
    )
    payload = {
        "schema": "ola.invoice-runtime-result-evidence.v1",
        "run_id": "verify-run-1",
        "order_id": context["order_id"],
        "execution_job_id": context["execution_job_id"],
        "requester_id": context["requester_id"],
        "request_hash": context["request_hash"],
        "task_sha256": context["request_hash"],
        "service_id": SERVICE_ID,
        "service_version": SERVICE_VERSION,
        "invoice_text_sha256": source_sha,
        "result": result,
        "result_sha256": digest,
        "model_evidence": result["model_evidence"],
        "source_commit": "a" * 40,
        "igor_verification": {
            "status": "VERIFIED",
            "verifier": "app.igor_evidence_verifier.verify_invoice_business_result",
        },
    }
    rows = [{
        "id": f"other-{index}",
        "tenant_id": context["tenant_id"],
        "seq": index,
        "record_type": "revenue.execution_started",
        "payload_json": "{}",
        "prev_hash": "0" * 64,
        "record_hash": f"{index:064x}",
    } for index in range(9)]
    runtime_row = {
        "id": "runtime-evidence-1",
        "tenant_id": context["tenant_id"],
        "seq": 9,
        "record_type": "provenance.runtime",
        "payload_json": json.dumps(payload, sort_keys=True),
        "prev_hash": "0" * 64,
        "record_hash": "f" * 64,
    }
    rows.append(runtime_row)
    monkeypatch.setattr(invoice_evidence_verifier, "verify_chain", lambda _rows: (True, "ok"))
    monkeypatch.setattr(invoice_evidence_verifier, "trusted_record", lambda _row: True)

    ok, proof = invoice_evidence_verifier.verify_invoice_runtime_evidence(
        rows,
        tenant_id=context["tenant_id"],
        execution_job_id=context["execution_job_id"],
        run_id="verify-run-1",
    )
    assert ok, proof
    assert proof["status"] == "VERIFIED"
    assert proof["tenant_evidence_record_count"] == 10
    assert proof["independent_igor"] == "VERIFIED"
    assert proof["raw_invoice_text_emitted"] is False
    assert "invoice_text" not in payload


def test_service_specific_evidence_verifier_rejects_duplicate_matching_runtime_records(monkeypatch):
    import scripts.verify_business_invoice as invoice_evidence_verifier

    payload = {
        "run_id": "duplicate-run",
        "execution_job_id": "job-1",
    }
    row = {
        "id": "runtime-duplicate",
        "tenant_id": "tenant-1",
        "seq": 0,
        "record_type": "provenance.runtime",
        "payload_json": json.dumps(payload),
        "prev_hash": "0" * 64,
        "record_hash": "1" * 64,
    }
    monkeypatch.setattr(invoice_evidence_verifier, "verify_chain", lambda _rows: (True, "ok"))
    ok, proof = invoice_evidence_verifier.verify_invoice_runtime_evidence(
        [row, {**row, "id": "runtime-duplicate-2", "seq": 1}],
        tenant_id="tenant-1",
        execution_job_id="job-1",
        run_id="duplicate-run",
    )
    assert not ok
    assert proof["matching_runtime_records"] == 2
