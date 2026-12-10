import hashlib

from app.invoice_verify import canonical_json
from scripts.spike_invoice_verify import compare_expected, run_spike, spike_exit_code


def _model_evidence():
    profile = {"provider": "ollama", "model": "qwen3.5:4b", "invocation_type": "real_llm"}
    return {
        "real_llm_invoked": True,
        **profile,
        "profile_sha256": hashlib.sha256(canonical_json(profile).encode("utf-8")).hexdigest(),
        "prompt_sha256": "b" * 64,
        "response_sha256": "c" * 64,
        "response_id": "ollama:" + "d" * 64,
        "response_id_is_provider_native": False,
        "provider_response_id_kind": "body_sha256_reference",
    }


def _output(invoice_text="private invoice body"):
    business = {
        "invoice": {"currency": "EUR", "supplier": "ACME"},
        "calculation": {"net": "100.00", "vat": "21.00", "gross": "121.00"},
        "verification_status": "VERIFIED",
        "payment_action": "NONE",
        "invoice_text_sha256": hashlib.sha256(invoice_text.encode("utf-8")).hexdigest(),
    }
    return {
        "run_id": "run-synthetic",
        "business_result_sha256": hashlib.sha256(canonical_json(business).encode("utf-8")).hexdigest(),
        "model_evidence": _model_evidence(),
        "payment_action": "NONE",
        "business_result": business,
    }


def test_spike_compares_owner_expected_values_and_reports_no_invoice_text():
    output = _output()
    report = run_spike([{
        "case_id": "invoice-1",
        "invoice_text": "private invoice body",
        "expected": {"currency": "EUR", "net": "100.00", "vat": "21.00", "gross": "121.00"},
    }], verifier=lambda _text: output)
    row = report["results"][0]
    assert report["invoice_count"] == 1
    assert report["read_correctly"] == 1
    assert report["incorrect_or_failed"] == 0
    assert row["model_evidence"] == _model_evidence()
    assert row["run_id"] == "run-synthetic"
    assert row["payment_action"] == "NONE"
    assert "private invoice body" not in str(report)


def test_spike_fails_closed_when_real_model_evidence_is_missing():
    output = _output()
    output.pop("model_evidence")
    report = run_spike([{
        "case_id": "invoice-no-model-evidence",
        "invoice_text": "private invoice body",
        "expected": {"gross": "121.00"},
    }], verifier=lambda _text: output)
    assert report["incorrect_or_failed"] == 1
    assert report["read_correctly"] == 0
    assert report["results"][0]["status"] == "ERROR"
    assert report["results"][0]["error"] == "complete real-model invocation evidence is missing"


def test_spike_rejects_input_or_business_result_digest_mismatch():
    output = _output()
    output["business_result"]["invoice_text_sha256"] = "0" * 64
    report = run_spike([{
        "case_id": "invoice-input-binding-mismatch",
        "invoice_text": "private invoice body",
        "expected": {"gross": "121.00"},
    }], verifier=lambda _text: output)
    assert report["incorrect_or_failed"] == 1
    assert report["read_correctly"] == 0
    assert "exact input text" in report["results"][0]["error"]


def test_spike_rejects_payment_authorization_in_business_result():
    output = _output()
    output["business_result"]["payment_action"] = "PAY"
    output["business_result_sha256"] = hashlib.sha256(
        canonical_json(output["business_result"]).encode("utf-8")
    ).hexdigest()
    report = run_spike([{
        "case_id": "invoice-payment-side-effect",
        "invoice_text": "private invoice body",
        "expected": {"gross": "121.00"},
    }], verifier=lambda _text: output)
    assert report["incorrect_or_failed"] == 1
    assert "must not authorize payment" in report["results"][0]["error"]


def test_spike_summarizes_24_cases_and_keeps_each_model_proof_separate():
    cases = [{
        "case_id": f"synthetic-{index:02d}",
        "invoice_text": f"fictional invoice text {index}",
        "expected": {"currency": "EUR", "net": "100.00", "vat": "21.00", "gross": "121.00"},
    } for index in range(1, 25)]
    invocation = iter(range(1, 25))

    def verifier(invoice_text):
        index = next(invocation)
        output = _output(invoice_text)
        output["run_id"] = f"run-{index}"
        output["model_evidence"]["prompt_sha256"] = f"{index + 200:064x}"
        output["model_evidence"]["response_sha256"] = f"{index + 300:064x}"
        output["model_evidence"]["response_id"] = "ollama:" + f"{index + 300:064x}"
        return output

    report = run_spike(cases, verifier=verifier)
    assert report["invoice_count"] == 24
    assert report["read_correctly"] == 24
    assert report["incorrect_or_failed"] == 0
    assert len({row["run_id"] for row in report["results"]}) == 24
    assert len({row["input_sha256"] for row in report["results"]}) == 24
    assert len({row["business_result_sha256"] for row in report["results"]}) == 24
    assert all(row["model_evidence"]["real_llm_invoked"] is True for row in report["results"])
    assert all("fictional invoice text" not in str(row) for row in report["results"])


def test_spike_exit_status_fails_closed_for_mismatches_and_empty_runs():
    assert spike_exit_code({"invoice_count": 1, "incorrect_or_failed": 0}) == 0
    assert spike_exit_code({"invoice_count": 1, "incorrect_or_failed": 1}) == 1
    assert spike_exit_code({"invoice_count": 1, "incorrect_or_failed": 2}) == 1
    assert spike_exit_code({"invoice_count": 0, "incorrect_or_failed": 0}) == 1


def test_spike_rejects_non_real_llm_invocation_type():
    output = _output()
    output["model_evidence"]["invocation_type"] = "mock"
    report = run_spike([{
        "case_id": "invoice-mock-model",
        "invoice_text": "private invoice body",
        "expected": {"gross": "121.00"},
    }], verifier=lambda _text: output)
    assert report["incorrect_or_failed"] == 1
    assert report["read_correctly"] == 0
    assert "complete real-model invocation evidence" in report["results"][0]["error"]
