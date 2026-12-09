from scripts.spike_invoice_verify import compare_expected, run_spike, spike_exit_code


def _model_evidence():
    return {
        "real_llm_invoked": True,
        "provider": "ollama",
        "model": "qwen3.5:4b",
        "profile_sha256": "a" * 64,
        "prompt_sha256": "b" * 64,
        "response_sha256": "c" * 64,
        "response_id": "ollama:" + "d" * 64,
        "response_id_is_provider_native": False,
        "provider_response_id_kind": "body_sha256_reference",
    }


def _output():
    return {
        "run_id": "run-synthetic",
        "business_result_sha256": "e" * 64,
        "model_evidence": _model_evidence(),
        "business_result": {
            "invoice": {"currency": "EUR", "supplier": "ACME"},
            "calculation": {"net": "100.00", "vat": "21.00", "gross": "121.00"},
            "verification_status": "VERIFIED",
            "payment_action": "NONE",
            "invoice_text_sha256": "f" * 64,
        },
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
    assert report["results"][0]["status"] == "ERROR"
    assert report["results"][0]["error"] == "complete real-model invocation evidence is missing"


def test_spike_summarizes_24_cases_and_keeps_each_model_proof_separate():
    cases = [{
        "case_id": f"synthetic-{index:02d}",
        "invoice_text": f"fictional invoice text {index}",
        "expected": {"currency": "EUR", "net": "100.00", "vat": "21.00", "gross": "121.00"},
    } for index in range(1, 25)]
    invocation = iter(range(1, 25))

    def verifier(_text):
        index = next(invocation)
        output = _output()
        output["run_id"] = f"run-{index}"
        output["business_result_sha256"] = f"{index:064x}"
        output["business_result"]["invoice_text_sha256"] = f"{index + 100:064x}"
        output["model_evidence"]["prompt_sha256"] = f"{index + 200:064x}"
        output["model_evidence"]["response_sha256"] = f"{index + 300:064x}"
        return output

    report = run_spike(cases, verifier=verifier)
    assert report["invoice_count"] == 24
    assert report["read_correctly"] == 24
    assert report["incorrect_or_failed"] == 0
    assert len({row["run_id"] for row in report["results"]}) == 24
    assert all(row["model_evidence"]["real_llm_invoked"] is True for row in report["results"])
    assert all("fictional invoice text" not in str(row) for row in report["results"])


def test_spike_exit_status_fails_closed_for_mismatches_and_empty_runs():
    assert spike_exit_code({"invoice_count": 1, "incorrect_or_failed": 0}) == 0
    assert spike_exit_code({"invoice_count": 1, "incorrect_or_failed": 1}) == 1
    assert spike_exit_code({"invoice_count": 1, "incorrect_or_failed": 2}) == 1
    assert spike_exit_code({"invoice_count": 0, "incorrect_or_failed": 0}) == 1
