from scripts.spike_invoice_verify import compare_expected, run_spike


def test_spike_compares_owner_expected_values_and_reports_no_invoice_text():
    output = {
        "business_result_sha256": "a" * 64,
        "business_result": {
            "invoice": {"currency": "EUR", "supplier": "ACME"},
            "calculation": {"net": "100.00", "vat": "21.00", "gross": "121.00"},
            "verification_status": "VERIFIED",
        },
    }
    report = run_spike([{
        "case_id": "invoice-1",
        "invoice_text": "private invoice body",
        "expected": {"currency": "EUR", "net": "100.00", "vat": "21.00", "gross": "121.00"},
    }], verifier=lambda _text: output)
    assert report["invoice_count"] == 1
    assert report["read_correctly"] == 1
    assert report["incorrect_or_failed"] == 0
    assert "private invoice body" not in str(report)
