"""Pinned invoice.verify contract and deterministic Decimal result builder."""
import hashlib
import json
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

SERVICE_ID = "invoice.verify"
SERVICE_VERSION = "1.0.0"
MAX_TEXT_CHARS = 100_000
MAX_LINES = 1_000
CENT = Decimal("0.01")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


class InvoiceVerificationRejected(ValueError):
    """Invoice contract, model response, or provenance is not acceptable."""


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvoiceVerificationRejected("duplicate JSON object key")
        result[key] = value
    return result


def _json_object(raw, label):
    if not isinstance(raw, str) or not raw.strip():
        raise InvoiceVerificationRejected(f"{label} must be a non-empty JSON object")
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        if isinstance(exc, InvoiceVerificationRejected):
            raise
        raise InvoiceVerificationRejected(f"{label} is invalid JSON") from exc
    if not isinstance(value, dict):
        raise InvoiceVerificationRejected(f"{label} must be a JSON object")
    return value


def make_invoice_verify_task(invoice_text):
    if not isinstance(invoice_text, str) or not invoice_text.strip() or len(invoice_text) > MAX_TEXT_CHARS:
        raise InvoiceVerificationRejected("invoice_text must be non-empty and at most 100000 characters")
    return canonical_json({"service_id": SERVICE_ID, "service_version": SERVICE_VERSION, "invoice_text": invoice_text})


def parse_invoice_verify_task(task):
    value = _json_object(task, "invoice.verify task")
    if set(value) != {"service_id", "service_version", "invoice_text"}:
        raise InvoiceVerificationRejected("invoice.verify task fields do not match the pinned contract")
    if value["service_id"] != SERVICE_ID:
        raise InvoiceVerificationRejected("unsupported invoice service identifier")
    if value["service_version"] != SERVICE_VERSION:
        raise InvoiceVerificationRejected("unsupported invoice service version")
    text = value["invoice_text"]
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT_CHARS:
        raise InvoiceVerificationRejected("invoice_text must be non-empty and at most 100000 characters")
    return {"service_id": SERVICE_ID, "service_version": SERVICE_VERSION, "invoice_text": text}


def _decimal(value, label):
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise InvoiceVerificationRejected(f"{label} must be a decimal string")
    try:
        parsed = Decimal(value.strip())
    except (InvalidOperation, ValueError) as exc:
        raise InvoiceVerificationRejected(f"{label} is not a valid decimal") from exc
    if not parsed.is_finite() or abs(parsed) > Decimal("1000000000000000"):
        raise InvoiceVerificationRejected(f"{label} is outside the supported numeric range")
    return parsed


def _money(value):
    return format(value.quantize(CENT, rounding=ROUND_HALF_UP), ".2f")


def _rate(value):
    return format(value.normalize(), "f")


def parse_invoice_model_output(raw_output):
    value = _json_object(raw_output, "invoice model response")
    required = {"supplier", "invoice_number", "currency", "issue_date", "line_items",
                "stated_totals", "unresolved_items", "model_discrepancies"}
    if set(value) != required:
        raise InvoiceVerificationRejected("invoice model response does not match the extraction schema")
    for field in ("supplier", "invoice_number", "issue_date"):
        item = value[field]
        if item is not None and (not isinstance(item, str) or len(item) > 256):
            raise InvoiceVerificationRejected(f"{field} is invalid")
    for field in ("supplier", "invoice_number", "issue_date"):
        if isinstance(value[field], str) and not value[field].strip():
            value[field] = None
    if value["issue_date"] is not None:
        from datetime import date
        try:
            date.fromisoformat(value["issue_date"])
        except ValueError as exc:
            raise InvoiceVerificationRejected("issue_date must use ISO YYYY-MM-DD or null") from exc
    currency = value["currency"]
    if not isinstance(currency, str) or not CURRENCY_RE.fullmatch(currency):
        raise InvoiceVerificationRejected("currency must be a three-letter uppercase code")
    line_items = value["line_items"]
    if not isinstance(line_items, list) or not 1 <= len(line_items) <= MAX_LINES:
        raise InvoiceVerificationRejected("line_items must contain 1..1000 entries")
    normalized_lines = []
    for index, line in enumerate(line_items):
        if not isinstance(line, dict) or set(line) != {"description", "net_amount", "vat_rate_percent"}:
            raise InvoiceVerificationRejected(f"line_items[{index}] has an invalid shape")
        description = line["description"]
        if not isinstance(description, str) or not description.strip() or len(description) > 500:
            raise InvoiceVerificationRejected(f"line_items[{index}].description is invalid")
        net = _decimal(line["net_amount"], f"line_items[{index}].net_amount")
        rate = _decimal(line["vat_rate_percent"], f"line_items[{index}].vat_rate_percent")
        if rate < 0 or rate > 100:
            raise InvoiceVerificationRejected(f"line_items[{index}] VAT rate is outside 0..100")
        normalized_lines.append({
            "description": description.strip(),
            "net_amount": net.quantize(CENT, rounding=ROUND_HALF_UP),
            "vat_rate_percent": rate,
        })
    totals = value["stated_totals"]
    if not isinstance(totals, dict) or set(totals) != {"net", "vat", "gross"}:
        raise InvoiceVerificationRejected("stated_totals must contain exactly net, vat and gross")
    normalized_totals = {
        key: None if amount is None else _decimal(amount, f"stated_totals.{key}").quantize(CENT, rounding=ROUND_HALF_UP)
        for key, amount in totals.items()
    }
    unresolved = value["unresolved_items"]
    if not isinstance(unresolved, list) or len(unresolved) > 100:
        raise InvoiceVerificationRejected("unresolved_items must be a list of at most 100 entries")
    if any(not isinstance(item, str) or not item.strip() or len(item) > 1000 for item in unresolved):
        raise InvoiceVerificationRejected("unresolved_items contains an invalid entry")
    model_discrepancies = value["model_discrepancies"]
    if not isinstance(model_discrepancies, list) or len(model_discrepancies) > 100:
        raise InvoiceVerificationRejected("model_discrepancies must be a list of at most 100 entries")
    normalized_discrepancies = []
    for index, item in enumerate(model_discrepancies):
        if not isinstance(item, dict) or set(item) != {"code", "detail"}:
            raise InvoiceVerificationRejected(f"model_discrepancies[{index}] has an invalid shape")
        code, detail = item["code"], item["detail"]
        if not isinstance(code, str) or not code.strip() or not isinstance(detail, str) or not detail.strip():
            raise InvoiceVerificationRejected(f"model_discrepancies[{index}] is invalid")
        normalized_discrepancies.append({"code": code.strip()[:100], "detail": detail.strip()[:1000]})
    return {
        "supplier": value["supplier"].strip() if value["supplier"] else None,
        "invoice_number": value["invoice_number"].strip() if value["invoice_number"] else None,
        "currency": currency,
        "issue_date": value["issue_date"],
        "line_items": normalized_lines,
        "stated_totals": normalized_totals,
        "unresolved_items": [item.strip() for item in unresolved],
        "model_discrepancies": normalized_discrepancies,
    }


def _validate_model_evidence(evidence):
    if not isinstance(evidence, dict) or evidence.get("real_llm_invoked") is not True:
        raise InvoiceVerificationRejected("a real model invocation is mandatory")
    if evidence.get("invocation_type") != "real_llm":
        raise InvoiceVerificationRejected("invoice verification requires invocation_type=real_llm")
    for field in ("provider", "model", "profile_id", "response_id"):
        if not isinstance(evidence.get(field), str) or not evidence[field].strip():
            raise InvoiceVerificationRejected(f"model evidence {field} is missing")
    if evidence["provider"] not in {"openai", "ollama"}:
        raise InvoiceVerificationRejected("unsupported model provider")
    for field in ("profile_sha256", "prompt_sha256", "response_sha256"):
        if not SHA256_RE.fullmatch(evidence.get(field) or ""):
            raise InvoiceVerificationRejected(f"model evidence {field} is invalid")
    profile = {
        "provider": evidence["provider"],
        "model": evidence["model"],
        "invocation_type": evidence["invocation_type"],
    }
    expected_profile_sha256 = hashlib.sha256(canonical_json(profile).encode("utf-8")).hexdigest()
    if evidence["profile_sha256"] != expected_profile_sha256:
        raise InvoiceVerificationRejected("model profile digest does not match the pinned provider/model profile")
    if (not isinstance(evidence.get("provider_response_id_kind"), str)
            or not isinstance(evidence.get("response_id_is_provider_native"), bool)):
        raise InvoiceVerificationRejected("model response ID provenance kind is missing")


def build_business_result(contract, extracted, model_evidence, *, execution_context=None, run_id, invoice_text_sha256):
    if contract.get("service_id") != SERVICE_ID or contract.get("service_version") != SERVICE_VERSION:
        raise InvoiceVerificationRejected("result does not match the pinned invoice.verify contract")
    if not isinstance(run_id, str) or not run_id:
        raise InvoiceVerificationRejected("run_id is required")
    if not SHA256_RE.fullmatch(invoice_text_sha256 or ""):
        raise InvoiceVerificationRejected("invoice_text_sha256 is invalid")
    _validate_model_evidence(model_evidence)

    net_by_rate = {}
    lines = []
    for item in extracted["line_items"]:
        net = item["net_amount"].quantize(CENT, rounding=ROUND_HALF_UP)
        rate = item["vat_rate_percent"]
        net_by_rate[rate] = net_by_rate.get(rate, Decimal("0.00")) + net
        lines.append({
            "description": item["description"],
            "net_amount": _money(net),
            "vat_rate_percent": _rate(rate),
        })
    net_total = sum(net_by_rate.values(), Decimal("0.00")).quantize(CENT, rounding=ROUND_HALF_UP)
    # VAT is rounded once per rate subtotal; policy is explicit and testable.
    vat_by_rate = {
        rate: (base * rate / Decimal("100")).quantize(CENT, rounding=ROUND_HALF_UP)
        for rate, base in net_by_rate.items()
    }
    vat_total = sum(vat_by_rate.values(), Decimal("0.00")).quantize(CENT, rounding=ROUND_HALF_UP)
    gross_total = (net_total + vat_total).quantize(CENT, rounding=ROUND_HALF_UP)
    calculated = {"net": net_total, "vat": vat_total, "gross": gross_total}
    discrepancies = list(extracted["model_discrepancies"])
    unresolved = list(extracted["unresolved_items"])
    for field in ("supplier", "invoice_number", "issue_date"):
        if extracted[field] is None:
            unresolved.append(f"invoice {field} was not extracted")
    stated = extracted["stated_totals"]
    for field in ("net", "vat", "gross"):
        if stated[field] is None:
            unresolved.append(f"invoice stated {field} total was not extracted")
        elif stated[field] != calculated[field]:
            discrepancies.append({
                "code": f"{field.upper()}_TOTAL_MISMATCH",
                "field": field,
                "stated": _money(stated[field]),
                "calculated": _money(calculated[field]),
            })
    if discrepancies:
        status, recommendation = "MISMATCH", "MANUAL_RECONCILIATION_REQUIRED"
    elif unresolved:
        status, recommendation = "REVIEW_REQUIRED", "MANUAL_REVIEW_REQUIRED"
    else:
        status, recommendation = "VERIFIED", "READY_FOR_IGOR_AND_MANUAL_REVIEW"

    context = execution_context or {}
    result = {
        "schema": "ola.business.invoice-verification.v1",
        "service_id": SERVICE_ID,
        "service_version": SERVICE_VERSION,
        "run_id": run_id,
        "bindings": {key: context.get(key) for key in
                     ("tenant_id", "order_id", "execution_job_id", "requester_id", "request_hash")},
        "invoice_text_sha256": invoice_text_sha256,
        "invoice": {
            "supplier": extracted["supplier"],
            "invoice_number": extracted["invoice_number"],
            "currency": extracted["currency"],
            "issue_date": extracted["issue_date"],
            "line_items": lines,
        },
        "stated_totals": {key: None if stated[key] is None else _money(stated[key]) for key in ("net", "vat", "gross")},
        "calculation": {
            "net": _money(net_total),
            "vat": _money(vat_total),
            "gross": _money(gross_total),
            "rounding_policy": "per_vat_rate_subtotal_half_up",
            "vat_by_rate": [
                {"vat_rate_percent": _rate(rate), "net": _money(net_by_rate[rate]), "vat": _money(vat_by_rate[rate])}
                for rate in sorted(net_by_rate)
            ],
        },
        "verification_status": status,
        "discrepancies": discrepancies,
        "unresolved_items": unresolved,
        "recommendation": recommendation,
        "payment_action": "NONE",
        "model_evidence": dict(model_evidence),
    }
    digest = hashlib.sha256(canonical_json(result).encode("utf-8")).hexdigest()
    return result, digest


def validate_business_result_digest(result, digest):
    if not isinstance(result, dict) or not SHA256_RE.fullmatch(digest or ""):
        return False
    return hashlib.sha256(canonical_json(result).encode("utf-8")).hexdigest() == digest
