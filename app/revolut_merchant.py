"""Revolut Merchant API adapter for OLA paid-order checkout.

Webhook notifications are only hints: every ORDER_COMPLETED callback is
verified, then the order is re-fetched from the fixed Merchant API host before
OLA records payment evidence. This module never authorises execution.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid
import http.client

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fastapi import HTTPException
from sqlalchemy import select, update

from .database import (
    SessionLocal, append_evidence_atomic, begin_write_transaction,
    lock_tenant_evidence_chain,
)
from .hashchain import canonical_json
from .igor_evidence_verifier import trusted_record
from .models import (
    CheckoutExecutionJob, CheckoutOrder, CheckoutOrderControl,
    EvidenceRecord, RevolutEvent,
)


REVOLUT_API_VERSION = "2026-10-06"
REVOLUT_SIGNATURE_TOLERANCE_MS = 300_000
_REVOLUT_HOSTS = {
    "sandbox": "sandbox-merchant.revolut.com",
    "production": "merchant.revolut.com",
}


def _environment() -> tuple[str, str]:
    environment = os.getenv("REVOLUT_ENVIRONMENT", "sandbox").strip().lower()
    host = _REVOLUT_HOSTS.get(environment)
    if host is None:
        raise RuntimeError("REVOLUT_ENVIRONMENT must be sandbox or production")
    if environment == "production" and os.getenv("REVOLUT_LIVE_PAYMENTS_ENABLED", "").strip().lower() != "true":
        raise RuntimeError("Revolut live payments are disabled; explicit live-payment enablement is required")
    return environment, host


def _merchant_api_key() -> str:
    key = os.getenv("REVOLUT_MERCHANT_API_KEY", "").strip()
    if not key:
        raise RuntimeError("REVOLUT_MERCHANT_API_KEY is not configured")
    return key


def revolut_offer_config() -> tuple[int, str]:
    raw_amount = os.getenv("OLA_REVOLUT_AMOUNT_MINOR", "").strip()
    currency = os.getenv("OLA_REVOLUT_CURRENCY", "EUR").strip().upper()
    if not re.fullmatch(r"[1-9][0-9]{0,11}", raw_amount):
        raise RuntimeError("OLA_REVOLUT_AMOUNT_MINOR must be a positive integer in minor currency units")
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise RuntimeError("OLA_REVOLUT_CURRENCY must be a three-letter ISO currency code")
    return int(raw_amount), currency

def _api_signing_settings(environment: str) -> tuple[bool, str]:
    required_raw = os.getenv("REVOLUT_API_SIGNING_REQUIRED", "").strip().lower()
    pem = os.getenv("REVOLUT_API_SIGNING_PRIVATE_KEY_PEM", "").strip()
    if required_raw not in {"true", "false"}:
        if environment == "production":
            raise RuntimeError("REVOLUT_API_SIGNING_REQUIRED must be explicitly true or false in production")
        required = bool(pem)
    else:
        required = required_raw == "true"
    if required and not pem:
        raise RuntimeError("Revolut API signing is required but REVOLUT_API_SIGNING_PRIVATE_KEY_PEM is missing")
    if not required and pem:
        raise RuntimeError("Revolut API signing key is configured but REVOLUT_API_SIGNING_REQUIRED is false")
    return required, pem


def _load_revolut_signing_key(pem: str) -> Ed25519PrivateKey:
    normalized = pem.replace("\\n", "\n").encode("utf-8")
    try:
        private_key = serialization.load_pem_private_key(normalized, password=None)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Revolut API signing private key PEM is invalid") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise RuntimeError("Revolut API signing key must be Ed25519")
    return private_key


def build_revolut_api_signature(timestamp_ms: str, method: str, path: str,
                                query: str, body: bytes | None, pem: str) -> str:
    """Return Base64 Ed25519 signature over timestamp+METHOD+path+query+minified JSON body."""
    if not re.fullmatch(r"[0-9]{13}", timestamp_ms):
        raise ValueError("Revolut API signing timestamp must be Unix milliseconds")
    if not method or not re.fullmatch(r"[A-Z]+", method):
        raise ValueError("Revolut API signing method must be uppercase")
    if not path.startswith("/api/") or "?" in path or "#" in path:
        raise ValueError("Revolut API signing path must start with /api and exclude query/fragment")
    if "?" in query or "#" in query:
        raise ValueError("Revolut API signing query must not include URL delimiters")
    body_text = "" if body is None else body.decode("utf-8")
    message = (timestamp_ms + method + path + query + body_text).encode("utf-8")
    signature = _load_revolut_signing_key(pem).sign(message)
    return base64.b64encode(signature).decode("ascii")


def validate_revolut_configuration() -> tuple[int, str]:
    """Fail before reserving an OLA order if provider credentials/config are absent."""
    environment, _ = _environment()
    _merchant_api_key()
    signing_required, signing_pem = _api_signing_settings(environment)
    if signing_required:
        _load_revolut_signing_key(signing_pem)
    return revolut_offer_config()


def _api_request(method: str, path: str, payload: dict | None = None) -> dict:
    environment, host = _environment()
    key = _merchant_api_key()
    method = method.upper()
    if method not in {"GET", "POST"} or not path.startswith("/api/") or "?" in path or "#" in path:
        raise ValueError("invalid fixed Revolut Merchant API request")
    body = None if payload is None else json.dumps(
        payload, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {key}",
        "Accept": "application/json",
        "Revolut-Api-Version": REVOLUT_API_VERSION,
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    signing_required, pem = _api_signing_settings(environment)
    if signing_required:
        timestamp = str(int(time.time() * 1000))
        headers["Revolut-Api-Timestamp"] = timestamp
        headers["Revolut-Api-Signature"] = build_revolut_api_signature(
            timestamp, method, path, "", body, pem
        )
    connection = http.client.HTTPSConnection(host, timeout=20)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        if response.status < 200 or response.status >= 300:
            # Do not echo provider response bodies or credentials into logs/API errors.
            raise RuntimeError(f"Revolut Merchant API returned HTTP {response.status}")
        if not raw:
            return {}
        try:
            result = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("Revolut Merchant API returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise RuntimeError("Revolut Merchant API returned a non-object response")
        return result
    finally:
        connection.close()


def create_revolut_order(*, order_id: str, tenant_id: str, request_hash: str,
                         redirect_url: str) -> dict:
    amount, currency = revolut_offer_config()
    if not isinstance(redirect_url, str) or not redirect_url.startswith("https://"):
        raise ValueError("Revolut checkout redirect must use HTTPS")
    payload = {
        "amount": amount,
        "currency": currency,
        "description": "OLA Execution Audit",
        "capture_mode": "automatic",
        "merchant_order_data": {"reference": order_id},
        "metadata": {
            "ola_order_id": order_id,
            "tenant_id": tenant_id,
            "request_hash": request_hash,
            "offer": "ola-execution-audit",
            "product": "OLA Execution Audit",
        },
        "redirect_url": redirect_url,
    }
    result = _api_request("POST", "/api/orders", payload)
    provider_order_id = result.get("id")
    checkout_url = result.get("checkout_url")
    if not isinstance(provider_order_id, str):
        raise RuntimeError("Revolut did not return an order ID")
    try:
        if str(uuid.UUID(provider_order_id)) != provider_order_id.lower():
            raise ValueError("non-canonical order id")
    except (ValueError, AttributeError) as exc:
        raise RuntimeError("Revolut returned an invalid order ID") from exc
    merchant_data = result.get("merchant_order_data")
    if (
        result.get("type") != "payment"
        or result.get("state") != "pending"
        or result.get("capture_mode") != "automatic"
        or result.get("amount") != amount
        or str(result.get("currency", "")).upper() != currency
        or not isinstance(checkout_url, str)
        or not checkout_url.startswith("https://")
        or not isinstance(merchant_data, dict)
        or merchant_data.get("reference") != order_id
    ):
        raise RuntimeError("Revolut returned an order that does not match the OLA checkout request")
    return {
        "provider_order_id": provider_order_id,
        "checkout_url": checkout_url,
        "amount_minor": amount,
        "currency": currency,
    }


def retrieve_revolut_order(provider_order_id: str) -> dict:
    try:
        normalized = str(uuid.UUID(provider_order_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("invalid Revolut order ID") from exc
    return _api_request("GET", f"/api/orders/{normalized}")


def _webhook_secrets() -> list[str]:
    values = [
        os.getenv("REVOLUT_WEBHOOK_SECRET", "").strip(),
        os.getenv("REVOLUT_WEBHOOK_SECRET_PREVIOUS", "").strip(),
    ]
    values.extend(
        value.strip()
        for value in os.getenv("REVOLUT_WEBHOOK_SECRETS", "").split(",")
    )
    secrets = []
    for value in values:
        if value and value not in secrets:
            secrets.append(value)
    return secrets


def verify_revolut_signature(payload: bytes, timestamp_header: str | None,
                             signature_header: str | None, secrets: list[str] | None = None,
                             now_ms: int | None = None) -> bool:
    """Verify exact raw bytes and millisecond timestamp; allow overlapping rotated secrets."""
    if not isinstance(payload, bytes) or not timestamp_header or not signature_header:
        return False
    if not re.fullmatch(r"[0-9]{13}", timestamp_header.strip()):
        return False
    timestamp = int(timestamp_header.strip())
    current = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if abs(current - timestamp) > REVOLUT_SIGNATURE_TOLERANCE_MS:
        return False
    candidates = []
    for item in signature_header.split(","):
        version, sep, value = item.strip().partition("=")
        if sep and version == "v1" and re.fullmatch(r"[0-9a-fA-F]{64}", value):
            candidates.append(value.lower())
    active_secrets = _webhook_secrets() if secrets is None else secrets
    if not candidates or not active_secrets:
        return False
    message = b"v1." + timestamp_header.strip().encode("ascii") + b"." + payload
    matched = False
    for secret in active_secrets:
        expected = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
        for candidate in candidates:
            matched = hmac.compare_digest(expected, candidate) or matched
    return matched


def _validate_authoritative_order(*, order: CheckoutOrder, provider_order_id: str,
                                  ext_ref: str, provider_order: dict,
                                  allow_refunds: bool = False,
                                  minimum_refunded_minor: int = 0) -> None:
    expected_amount = order.provider_amount_minor
    expected_currency = (order.provider_currency or "").upper()
    metadata = provider_order.get("metadata")
    merchant_data = provider_order.get("merchant_order_data")
    if not isinstance(metadata, dict) or not isinstance(merchant_data, dict):
        raise HTTPException(status_code=409, detail="Revolut order is missing OLA order provenance")
    refunded_amount = provider_order.get("refunded_amount", 0)
    refund_amount_valid = (
        type(refunded_amount) is int
        and (refunded_amount >= minimum_refunded_minor if allow_refunds else refunded_amount == 0)
    )
    if (
        provider_order.get("id") != provider_order_id
        or provider_order.get("type") != "payment"
        or provider_order.get("state") != "completed"
        or provider_order.get("capture_mode") != "automatic"
        or isinstance(provider_order.get("amount"), bool)
        or not isinstance(provider_order.get("amount"), int)
        or provider_order.get("amount") != expected_amount
        or str(provider_order.get("currency", "")).upper() != expected_currency
        or provider_order.get("outstanding_amount") != 0
        or not refund_amount_valid
        or merchant_data.get("reference") != order.id
        or ext_ref != order.id
        or metadata.get("ola_order_id") != order.id
        or metadata.get("tenant_id") != order.tenant_id
        or metadata.get("request_hash") != order.request_hash
        or metadata.get("offer") != "ola-execution-audit"
        or metadata.get("product") != "OLA Execution Audit"
    ):
        raise HTTPException(status_code=409, detail="authoritative Revolut order does not match this OLA order")


def process_revolut_event(payload: bytes, timestamp_header: str | None,
                          signature_header: str | None) -> dict:
    if not verify_revolut_signature(payload, timestamp_header, signature_header):
        raise HTTPException(status_code=400, detail="invalid Revolut webhook signature or timestamp")
    try:
        event = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="invalid Revolut webhook JSON") from exc
    if not isinstance(event, dict):
        raise HTTPException(status_code=400, detail="Revolut webhook event must be an object")
    event_type = event.get("event")
    provider_order_id = event.get("order_id")
    if not isinstance(event_type, str) or not isinstance(provider_order_id, str):
        raise HTTPException(status_code=400, detail="Revolut event and order_id are required")
    if event_type != "ORDER_COMPLETED":
        return {"status": "IGNORED", "event_type": event_type}
    try:
        provider_order_id = str(uuid.UUID(provider_order_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail="invalid Revolut order ID") from exc
    raw_ext_ref = event.get("merchant_order_ext_ref")
    ext_ref = None
    invalid_ext_ref = False
    if isinstance(raw_ext_ref, str) and raw_ext_ref.strip():
        try:
            ext_ref = str(uuid.UUID(raw_ext_ref))
        except (ValueError, TypeError, AttributeError):
            invalid_ext_ref = True

    try:
        provider_order = retrieve_revolut_order(provider_order_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="authoritative Revolut order lookup failed") from exc
    if not isinstance(provider_order, dict):
        raise HTTPException(status_code=502, detail="Revolut returned an invalid order")
    if provider_order.get("state") != "completed":
        # The webhook is asynchronous; ask Revolut to retry rather than recording a provisional state.
        raise HTTPException(status_code=503, detail="Revolut order is not yet completed")
    if ext_ref is None and not invalid_ext_ref:
        merchant_data = provider_order.get("merchant_order_data")
        provider_reference = merchant_data.get("reference") if isinstance(merchant_data, dict) else None
        if isinstance(provider_reference, str):
            try:
                ext_ref = str(uuid.UUID(provider_reference))
            except (ValueError, TypeError, AttributeError):
                ext_ref = None

    event_key = f"revolut:{provider_order_id}:ORDER_COMPLETED"
    with SessionLocal() as db:
        existing = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
        if existing is not None and existing.status == "COMPLETED" and existing.result_json:
            try:
                return json.loads(existing.result_json)
            except (ValueError, TypeError):
                raise HTTPException(status_code=503, detail="durable Revolut event result is invalid") from None
        if ext_ref is not None:
            order = db.get(CheckoutOrder, ext_ref)
        else:
            order = None
        if order is None or order.payment_provider != "revolut":
            # Resolve by the provider ID as well, so a signed but mismatched external
            # reference for a known OLA order is rejected instead of silently ignored.
            order = db.scalar(select(CheckoutOrder).where(
                CheckoutOrder.payment_provider == "revolut",
                CheckoutOrder.provider_order_id == provider_order_id,
            ))
        if order is None or order.payment_provider != "revolut":
            # Other Revolut products may share the Merchant account; acknowledge and ignore unrelated orders.
            return {"status": "IGNORED", "event_type": event_type}
        if invalid_ext_ref or (ext_ref is not None and ext_ref != order.id):
            raise HTTPException(status_code=409, detail="Revolut external reference does not match the OLA order")
        ext_ref = order.id
        tenant_id = order.tenant_id
        request_hash = order.request_hash
        _validate_authoritative_order(
            order=order, provider_order_id=provider_order_id,
            ext_ref=ext_ref, provider_order=provider_order,
        )
        if order.provider_order_id not in (None, provider_order_id):
            raise HTTPException(status_code=409, detail="Revolut order is bound to another provider order")
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order.id,
            CheckoutOrderControl.tenant_id == order.tenant_id,
        ))
        if control is None or not isinstance(control.requester_id, str) or not control.requester_id:
            raise HTTPException(status_code=409, detail="Revolut order requester identity is unproven")
        requester_id = control.requester_id
        if order.status == "PAID_PENDING_REVIEW" and order.payment_result_json:
            try:
                return json.loads(order.payment_result_json)
            except (ValueError, TypeError):
                raise HTTPException(status_code=503, detail="durable Revolut payment result is invalid") from None
        if order.status == "CREATING" and order.provider_order_id is None:
            # Recovery for a successful provider create whose response was lost before local persistence.
            order.provider_order_id = provider_order_id
            order.checkout_url = provider_order.get("checkout_url") or order.checkout_url
        if order.status == "CHECKOUT_CREATED":
            claimed = db.execute(
                update(CheckoutOrder)
                .where(
                    CheckoutOrder.id == order.id,
                    CheckoutOrder.payment_provider == "revolut",
                    CheckoutOrder.status == "CHECKOUT_CREATED",
                )
                .values(
                    status="PAYMENT_PROCESSING",
                    payment_event_id=event_key,
                    provider_order_id=provider_order_id,
                )
            )
            if claimed.rowcount != 1:
                db.rollback()
                raise HTTPException(status_code=409, detail="another event owns this Revolut order")
        elif order.status == "CREATING":
            order.status = "PAYMENT_PROCESSING"
            order.payment_event_id = event_key
        elif not (order.status == "PAYMENT_PROCESSING" and order.payment_event_id == event_key):
            raise HTTPException(status_code=409, detail="OLA order is not eligible for Revolut payment recovery")
        existing = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
        if existing is None:
            db.add(RevolutEvent(
                id=str(uuid.uuid4()),
                event_key=event_key,
                provider_order_id=provider_order_id,
                event_type=event_type,
                status="PROCESSING",
            ))
        elif existing.status != "PROCESSING":
            raise HTTPException(status_code=409, detail="Revolut event is not recoverable")
        db.commit()

    checkout_payload = {
        "ola_order_id": ext_ref,
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "provider_order_id": provider_order_id,
        "request_hash": request_hash,
        "amount_minor": provider_order.get("amount"),
        "currency": str(provider_order.get("currency", "")).upper(),
    }
    with SessionLocal() as db:
        checkout_records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "revolut.checkout_created",
        ).order_by(EvidenceRecord.seq.asc())).all()
        checkout_matches = []
        prior_payment_matches = []
        for record in checkout_records:
            try:
                proof_payload = json.loads(record.payload_json)
            except (ValueError, TypeError):
                continue
            if proof_payload.get("ola_order_id") != ext_ref:
                continue
            checkout_matches.append((record, proof_payload))
        payment_records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "revolut.payment_confirmed",
        )).all()
        for record in payment_records:
            try:
                proof_payload = json.loads(record.payload_json)
            except (ValueError, TypeError):
                continue
            if proof_payload.get("ola_order_id") == ext_ref:
                prior_payment_matches.append(record)
    if len(checkout_matches) > 1:
        raise HTTPException(status_code=409, detail="multiple Revolut checkout proofs require manual reconciliation")
    if checkout_matches:
        checkout_record, stored_checkout = checkout_matches[0]
        if (
            not trusted_record({
                "record_type": checkout_record.record_type,
                "payload_json": checkout_record.payload_json,
            })
            or any(stored_checkout.get(key) != value for key, value in checkout_payload.items())
            or any(checkout_record.seq >= payment_record.seq for payment_record in prior_payment_matches)
        ):
            raise HTTPException(status_code=409, detail="existing Revolut checkout proof is untrusted or mismatched")
    else:
        # A provider create response may have been lost after Revolut created the order.
        # Reconstruct the checkout provenance from the authoritative order and the
        # tenant-bound reservation before the payment proof, preserving Human Gate order.
        append_evidence_atomic(
            tenant_id, "revolut.checkout_created", checkout_payload, deduplicate=True
        )

    evidence = append_evidence_atomic(
        tenant_id,
        "revolut.payment_confirmed",
        {
            "ola_order_id": ext_ref,
            "provider": "revolut",
            "revolut_order_id": provider_order_id,
            "revolut_event_key": event_key,
            "event_type": event_type,
            "amount_minor": provider_order.get("amount"),
            "currency": str(provider_order.get("currency", "")).upper(),
            "request_hash": provider_order.get("metadata", {}).get("request_hash"),
            "execution_authorized": False,
            "review_required": True,
        },
        deduplicate=True,
    )
    payment_evidence_id = evidence["id"]
    result = {
        "status": "PAID_PENDING_REVIEW",
        "provider": "revolut",
        "event_id": event_key,
        "provider_event_type": event_type,
        "provider_order_id": provider_order_id,
        "order_id": ext_ref,
        "payment": "CONFIRMED",
        "ola_status": "NOT_STARTED",
        "ola_run_id": None,
        "payment_evidence_id": payment_evidence_id,
        "execution_authorized": False,
        "next_gate": "HUMAN_REVIEW",
    }
    append_evidence_atomic(
        tenant_id,
        "revolut.payment_pending_review",
        {
            "ola_order_id": ext_ref,
            "provider": "revolut",
            "revolut_order_id": provider_order_id,
            "revolut_event_key": event_key,
            "payment_evidence_id": payment_evidence_id,
            "execution_authorized": False,
            "next_gate": "HUMAN_REVIEW",
        },
        deduplicate=True,
    )

    with SessionLocal() as db:
        completed = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
        order = db.get(CheckoutOrder, ext_ref)
        if completed is None or order is None or order.payment_event_id != event_key:
            raise HTTPException(status_code=503, detail="Revolut payment recovery state unavailable")
        completed.status = "COMPLETED"
        completed.result_json = canonical_json(result)
        order.status = "PAID_PENDING_REVIEW"
        order.payment_result_json = canonical_json(result)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ext_ref,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if control is not None:
            control.status = "PAID_PENDING_REVIEW"
            control.payment_evidence_id = payment_evidence_id
        db.commit()
    return result
