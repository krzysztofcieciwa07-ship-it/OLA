#!/usr/bin/env python3
"""Compare real-model invoice.verify output with owner-supplied expected values."""
import argparse
import json
from collections import Counter
from pathlib import Path

from app.business_runtime import run_invoice_verify_text


_FIELD_PATHS = {
    "supplier": ("invoice", "supplier"),
    "invoice_number": ("invoice", "invoice_number"),
    "currency": ("invoice", "currency"),
    "issue_date": ("invoice", "issue_date"),
    "net": ("calculation", "net"),
    "vat": ("calculation", "vat"),
    "gross": ("calculation", "gross"),
    "verification_status": ("verification_status",),
    "recommendation": ("recommendation",),
    "payment_action": ("payment_action",),
}


def compare_expected(business_result, expected):
    if not isinstance(expected, dict) or not expected:
        raise ValueError("each case requires a non-empty expected object")
    mismatches = []
    compared = {}
    for field, expected_value in expected.items():
        path = _FIELD_PATHS.get(field)
        if path is None:
            raise ValueError(f"unsupported expected field: {field}")
        actual = business_result
        for key in path:
            actual = actual[key]
        compared[field] = {"expected": expected_value, "actual": actual}
        if actual != expected_value:
            mismatches.append(field)
    return {"matches": not mismatches, "mismatched_fields": mismatches, "compared": compared}


def run_spike(cases, verifier=run_invoice_verify_text):
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases must be a non-empty list")
    results = []
    mismatch_fields = Counter()
    read_ok = 0
    for index, case in enumerate(cases):
        case_id = case.get("case_id", f"case-{index + 1}") if isinstance(case, dict) else f"case-{index + 1}"
        try:
            if not isinstance(case, dict):
                raise ValueError("case must be an object")
            invoice_text = case.get("invoice_text")
            expected = case.get("expected")
            if not isinstance(invoice_text, str) or not invoice_text.strip():
                raise ValueError("invoice_text is missing")
            output = verifier(invoice_text)
            business = output.get("business_result")
            if not isinstance(business, dict):
                raise ValueError("business_result is missing")
            comparison = compare_expected(business, expected)
            if comparison["matches"]:
                read_ok += 1
            for field in comparison["mismatched_fields"]:
                mismatch_fields[field] += 1
            results.append({
                "case_id": case_id,
                "input_sha256": business.get("invoice_text_sha256"),
                "business_result_sha256": output.get("business_result_sha256"),
                "status": business.get("verification_status"),
                **comparison,
            })
        except Exception as exc:
            # Provider/parser exception text may echo invoice content or prompts.
            # Persist a stable code and exception class only; never serialize the
            # raw message into a report that may be shared with reviewers.
            results.append({
                "case_id": case_id,
                "status": "ERROR",
                "error_code": "INVOICE_VERIFICATION_FAILED",
                "error_type": type(exc).__name__,
                "diagnostic": "details_withheld_to_protect_invoice_content",
                "matches": False,
                "mismatched_fields": ["model_or_parse_error"],
            })
            mismatch_fields["model_or_parse_error"] += 1
    count = len(cases)
    return {
        "schema": "ola.invoice-verify-spike-report.v1",
        "invoice_count": count,
        "read_correctly": read_ok,
        "incorrect_or_failed": count - read_ok,
        "systematic_error_fields": [
            {"field": field, "count": n}
            for field, n in mismatch_fields.most_common()
        ],
        "systematic": any(n >= 2 for n in mismatch_fields.values()),
        "results": results,
    }


def spike_exit_code(report):
    """Return a failing process status when any invoice mismatches or errors."""
    if report.get("invoice_count", 0) < 1 or report.get("incorrect_or_failed") != 0:
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", required=True, help="JSON file containing owner-provided invoice text and expected values")
    parser.add_argument("--output", help="Optional path for the report JSON")
    args = parser.parse_args()
    payload = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    report = run_spike(payload.get("cases"))
    rendered = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return spike_exit_code(report)


if __name__ == "__main__":
    raise SystemExit(main())
