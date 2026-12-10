#!/usr/bin/env python3
"""Compare real-model invoice.verify output with owner-supplied expected values."""
import argparse
import json
from collections import Counter
from pathlib import Path

import hashlib

from app.business_runtime import run_invoice_verify_text
from app.invoice_verify import canonical_json, validate_business_result_digest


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
            model_evidence = output.get("model_evidence")
            required_model_evidence = {
                "real_llm_invoked", "invocation_type", "provider", "model", "profile_sha256",
                "prompt_sha256", "response_sha256", "response_id",
                "response_id_is_provider_native", "provider_response_id_kind",
            }
            if (
                not isinstance(model_evidence, dict)
                or model_evidence.get("real_llm_invoked") is not True
                or model_evidence.get("invocation_type") != "real_llm"
                or not required_model_evidence.issubset(model_evidence)
            ):
                raise ValueError("complete real-model invocation evidence is missing")
            run_id = output.get("run_id")
            result_sha256 = output.get("business_result_sha256")
            if not isinstance(run_id, str) or not run_id:
                raise ValueError("runtime run_id is missing")
            if not _is_sha256(result_sha256):
                raise ValueError("business_result_sha256 is missing or invalid")
            input_sha256 = hashlib.sha256(invoice_text.encode("utf-8")).hexdigest()
            if business.get("invoice_text_sha256") != input_sha256:
                raise ValueError("business result is not bound to the exact input text")
            if not validate_business_result_digest(business, result_sha256):
                raise ValueError("business_result_sha256 does not match the canonical result")
            provider = model_evidence.get("provider")
            model = model_evidence.get("model")
            if not isinstance(provider, str) or not provider or not isinstance(model, str) or not model:
                raise ValueError("model provider or model name is missing")
            profile = {"provider": provider, "model": model, "invocation_type": "real_llm"}
            expected_profile_sha256 = hashlib.sha256(
                canonical_json(profile).encode("utf-8")
            ).hexdigest()
            if model_evidence.get("profile_sha256") != expected_profile_sha256:
                raise ValueError("model profile digest does not match the provider/model")
            for digest_name in ("prompt_sha256", "response_sha256"):
                if not _is_sha256(model_evidence.get(digest_name)):
                    raise ValueError(f"{digest_name} is missing or invalid")
            if not isinstance(model_evidence.get("response_id"), str) or not model_evidence["response_id"]:
                raise ValueError("model response reference is missing")
            if not isinstance(model_evidence.get("response_id_is_provider_native"), bool):
                raise ValueError("model response-reference kind is missing")
            if not isinstance(model_evidence.get("provider_response_id_kind"), str) or not model_evidence["provider_response_id_kind"]:
                raise ValueError("provider response-reference kind is missing")
            if output.get("payment_action") != "NONE" or business.get("payment_action") != "NONE":
                raise ValueError("invoice spike must not authorize payment")
            comparison = compare_expected(business, expected)
            if comparison["matches"]:
                read_ok += 1
            for field in comparison["mismatched_fields"]:
                mismatch_fields[field] += 1
            results.append({
                "case_id": case_id,
                "run_id": run_id,
                "input_sha256": business.get("invoice_text_sha256"),
                "business_result_sha256": result_sha256,
                "status": business.get("verification_status"),
                "payment_action": business.get("payment_action"),
                "model_evidence": {
                    key: model_evidence[key]
                    for key in sorted(required_model_evidence)
                },
                **comparison,
            })
        except Exception as exc:
            results.append({
                "case_id": case_id,
                "status": "ERROR",
                "error_type": type(exc).__name__,
                "error": str(exc)[:300],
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


def _is_sha256(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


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
