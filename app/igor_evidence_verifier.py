"""Independent evidence verifier for IGOR.

This module intentionally does not import app.hashchain or app.evidence_v4.
It independently implements the historical V1/V2/V3 readers and the V4
storage-envelope contract. It is read-only and never signs evidence.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import uuid
from typing import Any, Mapping
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

GENESIS_HASH = "0" * 64
V2_META_KEY = "__ola_evidence_v2__"
V4_META_KEY = "__ola_evidence_v4__"
V5_META_KEY = "__ola_evidence_v5__"
V4_DOMAIN = "OLA-EVIDENCE-CHAIN-V4"
V5_DOMAIN = "OLA-EVIDENCE-CHAIN-V5"
V3_DOMAIN = "OLA-EVIDENCE-CHAIN-V3"
V2_DOMAIN = "OLA-EVIDENCE-CHAIN-V2"
V3_PEPPER_ENV = "OLA_API_KEY_PEPPER"
V4_KEYRING_ENV = "OLA_EVIDENCE_V4_KEYRING_JSON"
V4_ACTIVE_KEY_ENV = "OLA_EVIDENCE_V4_ACTIVE_KEY_ID"
V5_KEYRING_ENV = "OLA_EVIDENCE_V5_KEYRING_JSON"
V5_ACTIVE_KEY_ENV = "OLA_EVIDENCE_V5_ACTIVE_KEY_ID"
MAX_PAYLOAD_BYTES = 1_048_576
MAX_JSON_DEPTH = 32
MAX_KEYRING_ENTRIES = 32
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
TRUSTED_PRODUCER = "ola_runtime"
PUBLIC_PRODUCER = "tenant_api"
PRIVILEGED_PREFIXES = (
    "workflow.", "task.", "human.", "agent.", "provenance.", "decision.",
    "execution.", "verification.", "stripe.", "revenue.",
)


class IndependentEvidenceError(ValueError):
    pass


def _reject_duplicate_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    )


def _depth(value, level=0):
    if level > MAX_JSON_DEPTH:
        raise IndependentEvidenceError("payload depth limit exceeded")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise IndependentEvidenceError("non-string JSON member")
            _depth(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, level + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise IndependentEvidenceError("non-finite JSON number")


def _json_object(raw, *, strict=False):
    if not isinstance(raw, str):
        raise IndependentEvidenceError("invalid payload_json")
    if strict and len(raw.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise IndependentEvidenceError("V4 payload size limit exceeded")
    try:
        if strict:
            value = json.loads(raw, object_pairs_hook=_reject_duplicate_members)
        else:
            value = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as exc:
        raise IndependentEvidenceError("invalid payload_json") from exc
    if not isinstance(value, dict):
        raise IndependentEvidenceError("payload must be an object")
    if strict:
        _depth(value)
        if _canonical(value) != raw:
            raise IndependentEvidenceError("V4 payload is not canonical")
    return value


def _keyring(environ):
    raw = environ.get(V4_KEYRING_ENV, "")
    active = environ.get(V4_ACTIVE_KEY_ENV, "")
    if not raw or not active:
        raise IndependentEvidenceError("V4 keyring unavailable")
    try:
        encoded_keys = json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except (TypeError, ValueError) as exc:
        raise IndependentEvidenceError("invalid V4 keyring JSON") from exc
    if not isinstance(encoded_keys, dict) or not encoded_keys or len(encoded_keys) > MAX_KEYRING_ENTRIES:
        raise IndependentEvidenceError("invalid V4 keyring size")
    keys = {}
    for key_id, encoded in encoded_keys.items():
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
            raise IndependentEvidenceError("invalid V4 key identifier")
        if not isinstance(encoded, str):
            raise IndependentEvidenceError("invalid V4 key encoding")
        try:
            key = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise IndependentEvidenceError("invalid V4 key encoding") from exc
        if len(key) < 32:
            raise IndependentEvidenceError("V4 key shorter than 256 bits")
        keys[key_id] = key
    if active not in keys:
        raise IndependentEvidenceError("active V4 key is absent")
    return keys


def _legacy_metadata(payload, record):
    meta = payload.get(V2_META_KEY)
    if meta is None:
        return 1, None
    if not isinstance(meta, dict) or set(meta) != {"version", "record_type", "producer"}:
        raise IndependentEvidenceError("legacy evidence metadata malformed")
    version = meta["version"]
    if type(version) is not int or version not in (2, 3):
        raise IndependentEvidenceError("unsupported legacy evidence version")
    if meta["record_type"] != record.get("record_type"):
        raise IndependentEvidenceError("legacy record type binding mismatch")
    producer = meta["producer"]
    if producer not in (TRUSTED_PRODUCER, PUBLIC_PRODUCER):
        raise IndependentEvidenceError("legacy producer invalid")
    if is_privileged_type(record.get("record_type")) and producer != TRUSTED_PRODUCER:
        raise IndependentEvidenceError("untrusted producer on privileged record")
    return version, producer


def is_privileged_type(record_type):
    return isinstance(record_type, str) and record_type.startswith(PRIVILEGED_PREFIXES)


def _legacy_digest(record, payload, version, producer, environ):
    tenant = record["tenant_id"]
    seq = record["seq"]
    previous = record["prev_hash"]
    record_type = record["record_type"]
    payload_json = record["payload_json"]
    if version == 1:
        material = f"{tenant}|{seq}|{previous}|{payload_json}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()
    common = {
        "tenant_id": tenant,
        "seq": seq,
        "prev_hash": previous,
        "record_type": record_type,
        "producer": producer,
        "payload_json": payload_json,
    }
    if version == 2:
        material = _canonical({"domain": V2_DOMAIN, **common}).encode("utf-8")
        return hashlib.sha256(material).hexdigest()
    pepper = environ.get(V3_PEPPER_ENV, "")
    if not isinstance(pepper, str) or len(pepper.encode("utf-8")) < 32:
        raise IndependentEvidenceError("historical V3 pepper unavailable")
    derived_key = hmac.new(
        pepper.encode("utf-8"), b"OLA-EVIDENCE-CHAIN-KEY-V3", hashlib.sha256
    ).digest()
    material = _canonical({"domain": V3_DOMAIN, **common}).encode("utf-8")
    return hmac.new(derived_key, material, hashlib.sha256).hexdigest()


def _v4_digest(record, payload, environ):
    if V2_META_KEY in payload:
        raise IndependentEvidenceError("V4 payload contains legacy V2 metadata")
    metadata = payload.get(V4_META_KEY)
    if not isinstance(metadata, dict) or set(metadata) != {"version", "key_id", "record_type", "producer"}:
        raise IndependentEvidenceError("V4 metadata malformed")
    if type(metadata["version"]) is not int or metadata["version"] != 4:
        raise IndependentEvidenceError("unsupported V4 version")
    key_id = metadata["key_id"]
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
        raise IndependentEvidenceError("invalid V4 key_id")
    if metadata["record_type"] != record.get("record_type"):
        raise IndependentEvidenceError("V4 record type binding mismatch")
    producer = metadata["producer"]
    if producer not in (TRUSTED_PRODUCER, PUBLIC_PRODUCER):
        raise IndependentEvidenceError("V4 producer invalid")
    if is_privileged_type(record.get("record_type")) and producer != TRUSTED_PRODUCER:
        raise IndependentEvidenceError("untrusted V4 producer on privileged record")
    keys = _keyring(environ)
    key = keys.get(key_id)
    if key is None:
        raise IndependentEvidenceError("unknown V4 key_id")
    envelope = {
        "domain": V4_DOMAIN,
        "version": 4,
        "key_id": key_id,
        "tenant_id": record["tenant_id"],
        "seq": record["seq"],
        "prev_hash": record["prev_hash"],
        "record_type": record["record_type"],
        "producer": producer,
        "payload_json": record["payload_json"],
    }
    material = _canonical(envelope).encode("utf-8")
    if len(material) > MAX_PAYLOAD_BYTES:
        raise IndependentEvidenceError("V4 authenticated material exceeds size limit")
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def _v5_digest(record, payload, environ):
    """Independently verify V5; record.id is part of the authenticated envelope."""
    if V2_META_KEY in payload or V4_META_KEY in payload:
        raise IndependentEvidenceError("V5 payload contains legacy version metadata")
    metadata = payload.get(V5_META_KEY)
    if not isinstance(metadata, dict) or set(metadata) != {"version", "key_id", "record_type", "producer"}:
        raise IndependentEvidenceError("V5 metadata malformed")
    if type(metadata["version"]) is not int or metadata["version"] != 5:
        raise IndependentEvidenceError("unsupported V5 version")
    key_id = metadata["key_id"]
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
        raise IndependentEvidenceError("invalid V5 key_id")
    if metadata["record_type"] != record.get("record_type"):
        raise IndependentEvidenceError("V5 record type binding mismatch")
    producer = metadata["producer"]
    if producer not in (TRUSTED_PRODUCER, PUBLIC_PRODUCER):
        raise IndependentEvidenceError("V5 producer invalid")
    if is_privileged_type(record.get("record_type")) and producer != TRUSTED_PRODUCER:
        raise IndependentEvidenceError("untrusted V5 producer on privileged record")

    record_id = record.get("id")
    if not isinstance(record_id, str):
        raise IndependentEvidenceError("V5 record id is required")
    try:
        if str(uuid.UUID(record_id)) != record_id:
            raise ValueError("noncanonical UUID")
    except (ValueError, TypeError, AttributeError) as exc:
        raise IndependentEvidenceError("V5 record id must be a lowercase canonical UUID") from exc

    raw = environ.get(V5_KEYRING_ENV, "")
    active = environ.get(V5_ACTIVE_KEY_ENV, "")
    if not raw or not active:
        raise IndependentEvidenceError("V5 keyring unavailable")
    try:
        encoded_keys = json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except (TypeError, ValueError, RecursionError) as exc:
        raise IndependentEvidenceError("invalid V5 keyring JSON") from exc
    if not isinstance(encoded_keys, dict) or not encoded_keys or len(encoded_keys) > MAX_KEYRING_ENTRIES:
        raise IndependentEvidenceError("invalid V5 keyring size")
    keys = {}
    for candidate_id, encoded in encoded_keys.items():
        if not isinstance(candidate_id, str) or not KEY_ID_PATTERN.fullmatch(candidate_id):
            raise IndependentEvidenceError("invalid V5 key identifier")
        if not isinstance(encoded, str):
            raise IndependentEvidenceError("invalid V5 key encoding")
        try:
            key = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise IndependentEvidenceError("invalid V5 key encoding") from exc
        if len(key) < 32:
            raise IndependentEvidenceError("V5 key shorter than 256 bits")
        keys[candidate_id] = key
    if active not in keys:
        raise IndependentEvidenceError("active V5 key is absent")
    key = keys.get(key_id)
    if key is None:
        raise IndependentEvidenceError("unknown V5 key_id")

    envelope = {
        "domain": V5_DOMAIN,
        "version": 5,
        "key_id": key_id,
        "id": record_id,
        "tenant_id": record["tenant_id"],
        "seq": record["seq"],
        "prev_hash": record["prev_hash"],
        "record_type": record["record_type"],
        "producer": producer,
        "payload_json": record["payload_json"],
    }
    material = _canonical(envelope).encode("utf-8")
    if len(material) > MAX_PAYLOAD_BYTES:
        raise IndependentEvidenceError("V5 authenticated material exceeds size limit")
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def evidence_version(record):
    payload = _json_object(record.get("payload_json"), strict=False)
    version_keys = [key for key in (V2_META_KEY, V4_META_KEY, V5_META_KEY) if key in payload]
    if len(version_keys) > 1:
        raise IndependentEvidenceError("ambiguous evidence version metadata")
    if V5_META_KEY in payload:
        meta = payload[V5_META_KEY]
        if (not isinstance(meta, dict) or type(meta.get("version")) is not int
                or meta["version"] != 5):
            raise IndependentEvidenceError("invalid V5 metadata")
        return 5
    if V4_META_KEY in payload:
        meta = payload[V4_META_KEY]
        if not isinstance(meta, dict) or type(meta.get("version")) is not int or meta["version"] != 4:
            raise IndependentEvidenceError("invalid V4 metadata")
        return 4
    version, _ = _legacy_metadata(payload, record)
    return version


def verify_chain(records, environ=None):
    env = os.environ if environ is None else environ
    if not isinstance(records, (list, tuple)) or not records:
        return False, "empty evidence chain"
    expected_prev = GENESIS_HASH
    expected_seq = 0
    expected_tenant = None
    v5_seen = False
    seen_record_ids = set()
    try:
        for record in records:
            if not isinstance(record, Mapping):
                return False, "record must be an object"
            tenant = record.get("tenant_id")
            if not isinstance(tenant, str) or not tenant:
                return False, "tenant_id invalid"
            if expected_tenant is None:
                expected_tenant = tenant
            elif tenant != expected_tenant:
                return False, "tenant boundary mismatch"
            seq = record.get("seq")
            if type(seq) is not int or seq != expected_seq:
                return False, "sequence mismatch"
            previous = record.get("prev_hash")
            if not isinstance(previous, str) or not HASH_PATTERN.fullmatch(previous):
                return False, "predecessor hash malformed"
            if previous != expected_prev:
                return False, "predecessor mismatch"
            record_type = record.get("record_type")
            if not isinstance(record_type, str) or not record_type:
                return False, "record_type invalid"
            record_id = record.get("id")
            if record_id is not None:
                if not isinstance(record_id, str) or not record_id:
                    return False, "record id malformed"
                if record_id in seen_record_ids:
                    return False, "duplicate evidence record id"
                seen_record_ids.add(record_id)
            supplied = record.get("record_hash")
            if not isinstance(supplied, str) or not HASH_PATTERN.fullmatch(supplied):
                return False, "record_hash malformed"
            payload = _json_object(record.get("payload_json"), strict=False)
            version = evidence_version(record)
            if v5_seen and version != 5:
                return False, "evidence version downgrade after V5"
            if version == 5:
                v5_seen = True
            if version in (4, 5):
                payload = _json_object(record["payload_json"], strict=True)
                expected = _v4_digest(record, payload, env) if version == 4 else _v5_digest(record, payload, env)
            else:
                version, producer = _legacy_metadata(payload, record)
                expected = _legacy_digest(record, payload, version, producer, env)
            if not hmac.compare_digest(expected, supplied):
                return False, "record hash mismatch"
            expected_prev = supplied
            expected_seq += 1
        return True, "ok"
    except IndependentEvidenceError as exc:
        # Preserve bounded, verifier-authored diagnostics for auditability.
        # Parser and runtime exceptions remain deliberately non-descriptive.
        return False, str(exc)
    except (TypeError, KeyError, ValueError, OverflowError, RecursionError):
        return False, "evidence verification failed closed"


def trusted_record(record):
    """Trust policy only; caller must first verify the complete tenant chain."""
    try:
        payload = _json_object(record.get("payload_json"), strict=False)
        if V5_META_KEY in payload:
            if V2_META_KEY in payload or V4_META_KEY in payload:
                return False
            meta = payload[V5_META_KEY]
            version = meta.get("version") if isinstance(meta, dict) else None
            producer = meta.get("producer") if isinstance(meta, dict) else None
            bound_type = meta.get("record_type") if isinstance(meta, dict) else None
            return (
                type(version) is int and version == 5
                and bound_type == record.get("record_type")
                and producer == TRUSTED_PRODUCER
                and is_privileged_type(record.get("record_type"))
            )
        if V4_META_KEY in payload:
            if V2_META_KEY in payload:
                return False
            meta = payload[V4_META_KEY]
            version = meta.get("version") if isinstance(meta, dict) else None
            producer = meta.get("producer") if isinstance(meta, dict) else None
            bound_type = meta.get("record_type") if isinstance(meta, dict) else None
            return (
                type(version) is int and version == 4
                and bound_type == record.get("record_type")
                and producer == TRUSTED_PRODUCER
                and is_privileged_type(record.get("record_type"))
            )
        version, producer = _legacy_metadata(payload, record)
        return (
            version in (2, 3)
            and producer == TRUSTED_PRODUCER
            and is_privileged_type(record.get("record_type"))
        )
    except (IndependentEvidenceError, TypeError, KeyError, ValueError):
        return False


def verify_invoice_business_result(
    result: Mapping[str, Any],
    result_sha256: str,
    *,
    expected_bindings: Mapping[str, str] | None = None,
    expected_invoice_text_sha256: str | None = None,
) -> tuple[bool, str]:
    """Independently verify invoice.verify result identity, provenance and arithmetic.

    This verifier intentionally does not import the invoice runtime or its validators.
    It recomputes line extensions, per-rate VAT, totals, status and result digest.
    The original invoice text is never required or retained by this function.
    """
    def reject(reason: str) -> tuple[bool, str]:
        return False, reason

    def money(value: object, field: str) -> Decimal:
        if not isinstance(value, str) or not value or len(value) > 64:
            raise ValueError(f"{field} must be a decimal string")
        parsed = Decimal(value)
        if not parsed.is_finite() or abs(parsed) > Decimal("1000000000000000"):
            raise ValueError(f"{field} is outside the supported numeric range")
        normalized = parsed.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if value != f"{normalized:.2f}":
            raise ValueError(f"{field} is not canonical two-decimal money")
        return normalized

    def digest(value: object) -> bool:
        return isinstance(value, str) and HASH_PATTERN.fullmatch(value) is not None

    try:
        if not isinstance(result, Mapping):
            return reject("invoice business result is not an object")
        if result.get("schema") != "ola.business.invoice-verification.v1":
            return reject("unsupported invoice business result schema")
        if result.get("service_id") != "invoice.verify" or result.get("service_version") != "1.0.0":
            return reject("invoice service identity/version is not pinned")
        run_id = result.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            return reject("invoice run_id is missing")
        if not digest(result_sha256):
            return reject("invoice business-result digest is malformed")
        computed_digest = hashlib.sha256(_canonical(dict(result)).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(computed_digest, result_sha256):
            return reject("invoice business-result digest mismatch")

        bindings = result.get("bindings")
        required_binding_keys = {
            "tenant_id", "order_id", "execution_job_id", "requester_id", "request_hash",
        }
        if not isinstance(bindings, dict) or set(bindings) != required_binding_keys:
            return reject("invoice result bindings are incomplete")
        if expected_bindings is not None and dict(bindings) != dict(expected_bindings):
            return reject("invoice result bindings do not match the approved order")
        if not digest(result.get("invoice_text_sha256")):
            return reject("invoice source-text digest is malformed")
        if (
            expected_invoice_text_sha256 is not None
            and result.get("invoice_text_sha256") != expected_invoice_text_sha256
        ):
            return reject("invoice result is not bound to the exact source-text digest")

        model = result.get("model_evidence")
        if not isinstance(model, dict):
            return reject("invoice model evidence is missing")
        if model.get("real_llm_invoked") is not True or model.get("invocation_type") != "real_llm":
            return reject("invoice result does not prove a real LLM invocation")
        if model.get("provider") not in {"openai", "ollama"}:
            return reject("invoice model provider is unsupported")
        for field in ("model", "profile_id", "response_id", "provider_response_id_kind"):
            if not isinstance(model.get(field), str) or not model[field].strip():
                return reject(f"invoice model evidence {field} is missing")
        if any(not digest(model.get(field)) for field in ("profile_sha256", "prompt_sha256", "response_sha256")):
            return reject("invoice model provenance digest is malformed")
        if not isinstance(model.get("response_id_is_provider_native"), bool):
            return reject("invoice provider response-reference type is missing")
        profile = {
            "provider": model["provider"],
            "model": model["model"],
            "invocation_type": "real_llm",
        }
        profile_digest = hashlib.sha256(_canonical(profile).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(profile_digest, model["profile_sha256"]):
            return reject("invoice model profile digest does not match provider/model")

        if result.get("payment_action") != "NONE":
            return reject("invoice verification must never authorize payment")
        invoice = result.get("invoice")
        if not isinstance(invoice, dict):
            return reject("invoice fields are missing")
        missing_identity_fields = []
        for field in ("supplier", "invoice_number", "issue_date"):
            value = invoice.get(field)
            if value is None or (isinstance(value, str) and not value.strip()):
                missing_identity_fields.append(field)
            elif not isinstance(value, str):
                return reject(f"invoice {field} has an invalid type")
        if (
            not isinstance(invoice.get("currency"), str)
            or re.fullmatch(r"[A-Z]{3}", invoice["currency"]) is None
        ):
            return reject("invoice currency is invalid")

        line_items = invoice.get("line_items")
        if not isinstance(line_items, list) or not line_items or len(line_items) > 1000:
            return reject("invoice line-item collection is invalid")
        net_by_rate: dict[Decimal, Decimal] = {}
        for index, item in enumerate(line_items):
            if not isinstance(item, dict):
                return reject("invoice line item is not an object")
            description = item.get("description")
            if not isinstance(description, str) or not description.strip() or len(description) > 500:
                return reject(f"invoice line item {index} description is invalid")
            net = money(item.get("net_amount"), f"line_items[{index}].net_amount")
            rate_value = item.get("vat_rate_percent")
            if not isinstance(rate_value, str) or not rate_value or len(rate_value) > 16:
                return reject(f"line_items[{index}].vat_rate_percent is invalid")
            rate = Decimal(rate_value)
            if not rate.is_finite() or rate < 0 or rate > 100:
                return reject(f"line_items[{index}].vat_rate_percent is outside 0..100")
            net_by_rate[rate] = net_by_rate.get(rate, Decimal("0.00")) + net

        cent = Decimal("0.01")
        net_by_rate = {
            rate: total.quantize(cent, rounding=ROUND_HALF_UP)
            for rate, total in net_by_rate.items()
        }
        vat_by_rate = {
            rate: (base * rate / Decimal("100")).quantize(cent, rounding=ROUND_HALF_UP)
            for rate, base in net_by_rate.items()
        }
        net_total = sum(net_by_rate.values(), Decimal("0.00")).quantize(cent, rounding=ROUND_HALF_UP)
        vat_total = sum(vat_by_rate.values(), Decimal("0.00")).quantize(cent, rounding=ROUND_HALF_UP)
        gross_total = (net_total + vat_total).quantize(cent, rounding=ROUND_HALF_UP)

        calculation = result.get("calculation")
        if not isinstance(calculation, dict):
            return reject("invoice calculation object is missing")
        if calculation.get("rounding_policy") != "per_vat_rate_subtotal_half_up":
            return reject("invoice VAT rounding policy is not the pinned policy")
        if (
            money(calculation.get("net"), "calculation.net") != net_total
            or money(calculation.get("vat"), "calculation.vat") != vat_total
            or money(calculation.get("gross"), "calculation.gross") != gross_total
        ):
            return reject("invoice totals do not match independent Decimal recomputation")
        expected_rate_rows = [
            {
                "vat_rate_percent": format(rate.normalize(), "f"),
                "net": f"{net_by_rate[rate]:.2f}",
                "vat": f"{vat_by_rate[rate]:.2f}",
            }
            for rate in sorted(net_by_rate)
        ]
        actual_rate_rows = calculation.get("vat_by_rate")
        if not isinstance(actual_rate_rows, list) or len(actual_rate_rows) != len(expected_rate_rows):
            return reject("invoice per-rate VAT breakdown is incomplete")
        for expected_row, actual_row in zip(expected_rate_rows, actual_rate_rows):
            if not isinstance(actual_row, dict):
                return reject("invoice per-rate VAT row is malformed")
            try:
                actual_rate = Decimal(actual_row.get("vat_rate_percent"))
                actual_net = money(actual_row.get("net"), "calculation.vat_by_rate.net")
                actual_vat = money(actual_row.get("vat"), "calculation.vat_by_rate.vat")
            except (InvalidOperation, TypeError, ValueError):
                return reject("invoice per-rate VAT row contains invalid values")
            if (
                actual_rate != Decimal(expected_row["vat_rate_percent"])
                or actual_net != Decimal(expected_row["net"])
                or actual_vat != Decimal(expected_row["vat"])
            ):
                return reject("invoice per-rate VAT breakdown does not match independent recomputation")

        stated = result.get("stated_totals")
        if not isinstance(stated, dict) or set(stated) != {"net", "vat", "gross"}:
            return reject("invoice stated totals are incomplete")
        total_mismatches = []
        computed_totals = {"net": net_total, "vat": vat_total, "gross": gross_total}
        for field, computed in computed_totals.items():
            value = stated[field]
            if value is not None and money(value, f"stated_totals.{field}") != computed:
                total_mismatches.append(field)

        discrepancies = result.get("discrepancies")
        unresolved = result.get("unresolved_items")
        if (
            not isinstance(discrepancies, list)
            or any(not isinstance(item, dict) for item in discrepancies)
            or not isinstance(unresolved, list)
            or any(not isinstance(item, str) or not item.strip() for item in unresolved)
        ):
            return reject("invoice discrepancies or unresolved-items collection is malformed")
        if any(f"invoice {field} was not extracted" not in unresolved for field in missing_identity_fields):
            return reject("missing invoice identity fields are not disclosed as unresolved")
        if any(stated[field] is None and f"invoice stated {field} total was not extracted" not in unresolved
               for field in ("net", "vat", "gross")):
            return reject("missing stated invoice totals are not disclosed as unresolved")
        discrepancy_fields = {item.get("field") for item in discrepancies}
        if not set(total_mismatches).issubset(discrepancy_fields):
            return reject("invoice stated-total mismatches are absent from discrepancy evidence")
        if discrepancies:
            expected_status, expected_recommendation = "MISMATCH", "MANUAL_RECONCILIATION_REQUIRED"
        elif unresolved:
            expected_status, expected_recommendation = "REVIEW_REQUIRED", "MANUAL_REVIEW_REQUIRED"
        else:
            expected_status, expected_recommendation = "VERIFIED", "READY_FOR_IGOR_AND_MANUAL_REVIEW"
        if (
            result.get("verification_status") != expected_status
            or result.get("recommendation") != expected_recommendation
        ):
            return reject("invoice verification status/recommendation does not match independent checks")
        return True, "ok"
    except (InvalidOperation, TypeError, ValueError, KeyError, OverflowError, RecursionError):
        return False, "invoice business-result verification failed closed"
