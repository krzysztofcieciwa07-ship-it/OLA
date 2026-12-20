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
from urllib.parse import urlencode, urlsplit
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fastapi import HTTPException
from sqlalchemy import select, update, text
from sqlalchemy.exc import IntegrityError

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
from .tenant_context import tenant_context_scope


REVOLUT_API_VERSION = "2026-10-06"
REVOLUT_SIGNATURE_TOLERANCE_MS = 300_000
REFUND_DISCOVERY_LOOKBACK_SECONDS = 7 * 24 * 60 * 60
REFUND_DISCOVERY_PAGE_SIZE = 100
REFUND_DISCOVERY_MAX_REQUESTS = 16
REFUND_DISCOVERY_MIN_WINDOW_MS = 1000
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
    webhook_secrets = _webhook_secrets()
    if not webhook_secrets:
        raise RuntimeError("REVOLUT_WEBHOOK_SECRET must be configured before accepting a checkout")
    _validate_revolut_webhook_registration(webhook_secrets)
    return revolut_offer_config()


def _api_request(
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    query: str = "",
) -> dict:
    environment, host = _environment()
    key = _merchant_api_key()
    method = method.upper()
    if (
        method not in {"GET", "POST"}
        or not path.startswith("/api/")
        or "?" in path
        or "#" in path
        or not isinstance(query, str)
        or "?" in query
        or "#" in query
        or (query and method != "GET")
    ):
        raise ValueError("invalid fixed Revolut Merchant API request")
    request_path = path + ("?" + query if query else "")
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
            timestamp, method, path, query, body, pem
        )
    connection = http.client.HTTPSConnection(host, timeout=20)
    try:
        connection.request(method, request_path, body=body, headers=headers)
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


def _validate_revolut_webhook_registration(active_secrets: list[str] | None = None) -> dict:
    """Verify the registered webhook target, event subscriptions, and active signing secret."""
    webhook_id = os.getenv("REVOLUT_WEBHOOK_ID", "").strip()
    try:
        normalized_webhook_id = str(uuid.UUID(webhook_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise RuntimeError("REVOLUT_WEBHOOK_ID must be a valid registered webhook UUID") from exc
    if normalized_webhook_id != webhook_id.lower():
        raise RuntimeError("REVOLUT_WEBHOOK_ID must use canonical UUID syntax")

    public_base_url = os.getenv("OLA_PUBLIC_BASE_URL", "").strip().rstrip("/")
    try:
        parsed = urlsplit(public_base_url)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError("OLA_PUBLIC_BASE_URL is invalid") from exc
    if (
        not public_base_url
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise RuntimeError("OLA_PUBLIC_BASE_URL must be an HTTPS origin without path, query, or fragment")

    try:
        registration = _api_request("GET", f"/api/webhooks/{normalized_webhook_id}")
    except Exception as exc:
        raise RuntimeError("registered Revolut webhook could not be verified") from exc
    if not isinstance(registration, dict):
        raise RuntimeError("Revolut returned an invalid webhook registration")

    expected_url = public_base_url + "/revolut/webhook"
    # Require the documented payment, cancellation, and expiry lifecycle events.
    # ORDER_PAYMENT_FAILED/DECLINED are retryable attempts; ORDER_FAILED is terminal expiry.
    required_events = {
        "ORDER_COMPLETED",
        "ORDER_AUTHORISED",
        "ORDER_PAYMENT_DECLINED",
        "ORDER_PAYMENT_FAILED",
        "ORDER_CANCELLED",
        "ORDER_FAILED",
    }
    events = registration.get("events")
    if (
        registration.get("id") != normalized_webhook_id
        or registration.get("url") != expected_url
        or not isinstance(events, list)
        or not required_events.issubset({event for event in events if isinstance(event, str)})
    ):
        raise RuntimeError("registered Revolut webhook URL or required event subscriptions do not match OLA")

    provider_secret = registration.get("signing_secret")
    secrets = _webhook_secrets() if active_secrets is None else active_secrets
    if not isinstance(provider_secret, str) or not provider_secret or not any(
        hmac.compare_digest(provider_secret, secret) for secret in secrets
    ):
        raise RuntimeError("configured Revolut webhook secret does not match the registered webhook")
    return {
        "webhook_id": normalized_webhook_id,
        "url": expected_url,
        "events": sorted(required_events),
        "secret_verified": True,
    }


def _validate_revolut_checkout_url(checkout_url: object, *, environment: str) -> str:
    """Accept only the documented hosted-checkout origin for the selected environment."""
    expected_host = {
        "sandbox": "sandbox-checkout.revolut.com",
        "production": "checkout.revolut.com",
    }.get(environment)
    if expected_host is None or not isinstance(checkout_url, str) or not checkout_url:
        raise RuntimeError("Revolut returned an invalid checkout URL")
    try:
        parsed = urlsplit(checkout_url)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError("Revolut returned an invalid checkout URL") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() != expected_host
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or not parsed.path.startswith("/payment-link/")
        or not parsed.path[len("/payment-link/"):]
        or parsed.fragment
    ):
        raise RuntimeError("Revolut checkout URL does not match the selected environment")
    return checkout_url


def create_revolut_order(*, order_id: str, tenant_id: str, request_hash: str,
                         redirect_url: str) -> dict:
    environment, _ = _environment()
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
    checkout_url = _validate_revolut_checkout_url(result.get("checkout_url"), environment=environment)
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
    if type(expected_amount) is not int or expected_amount <= 0:
        raise HTTPException(status_code=409, detail="OLA order has no valid provider amount")
    metadata = provider_order.get("metadata")
    merchant_data = provider_order.get("merchant_order_data")
    if not isinstance(metadata, dict) or not isinstance(merchant_data, dict):
        raise HTTPException(status_code=409, detail="Revolut order is missing OLA order provenance")
    refunded_amount = provider_order.get("refunded_amount", 0)
    refund_amount_valid = (
        type(refunded_amount) is int
        and 0 <= refunded_amount <= expected_amount
        and (allow_refunds or refunded_amount == 0)
        and refunded_amount >= minimum_refunded_minor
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


class RevolutPaymentStateError(RuntimeError):
    """Fail-closed result when an OLA Revolut payment is no longer executable."""

    def __init__(self, code: int, message: str, terminal_status: str | None = None):
        super().__init__(message)
        self.code = code
        self.terminal_status = terminal_status


def assert_no_pending_revolut_refund_inbox(db, order: CheckoutOrder) -> None:
    """Reject an order with a durable pending refund, using only the caller's DB session."""
    provider_order_id = getattr(order, "provider_order_id", None)
    if getattr(order, "payment_provider", None) != "revolut" or not provider_order_id:
        raise RevolutPaymentStateError(409, "Revolut payment binding is missing")

    pending_events = db.scalars(select(RevolutEvent).where(
        RevolutEvent.status.in_(("PENDING", "PROCESSING")),
        RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
    )).all()
    for pending_event in pending_events:
        try:
            pending_payload = json.loads(pending_event.result_json or "")
        except (ValueError, TypeError):
            raise RevolutPaymentStateError(
                503, "a pending Revolut refund record is invalid; payment is blocked",
                "REFUND_PENDING",
            ) from None
        if not isinstance(pending_payload, dict):
            raise RevolutPaymentStateError(
                503, "a pending Revolut refund record is invalid; payment is blocked",
                "REFUND_PENDING",
            )

        pending_provider_order_id = pending_payload.get("provider_order_id")
        pending_ola_order_id = pending_payload.get("order_id")
        if (
            pending_provider_order_id == provider_order_id
            and pending_ola_order_id == order.id
        ):
            raise RevolutPaymentStateError(
                503,
                "a Revolut refund is still processing; payment is temporarily ineligible",
                "REFUND_PENDING",
            )
        if (
            pending_provider_order_id == provider_order_id
            or pending_ola_order_id == order.id
        ):
            raise RevolutPaymentStateError(
                503, "a pending Revolut refund has inconsistent order binding",
                "REFUND_PENDING",
            )


def assert_revolut_payment_current(
    order: CheckoutOrder,
    *,
    discover_missing_refunds: bool = False,
) -> dict:
    """Re-fetch payment status and, outside DB locks, optionally backfill missed refund webhooks."""
    provider_order_id = getattr(order, "provider_order_id", None)
    if getattr(order, "payment_provider", None) != "revolut" or not provider_order_id:
        raise RevolutPaymentStateError(409, "Revolut payment binding is missing")
    try:
        provider_order = retrieve_revolut_order(provider_order_id)
    except Exception as exc:
        raise RevolutPaymentStateError(
            503, "authoritative Revolut payment status is unavailable"
        ) from exc
    if not isinstance(provider_order, dict):
        raise RevolutPaymentStateError(503, "Revolut returned an invalid payment status")
    refunded_amount = provider_order.get("refunded_amount", 0)
    amount = getattr(order, "provider_amount_minor", None)
    terminal_status = None
    if type(refunded_amount) is int and refunded_amount > 0 and type(amount) is int:
        terminal_status = "REFUNDED" if refunded_amount >= amount else "PARTIALLY_REFUNDED"
    try:
        _validate_authoritative_order(
            order=order,
            provider_order_id=provider_order_id,
            ext_ref=order.id,
            provider_order=provider_order,
        )
    except HTTPException as exc:
        message = (
            "Revolut payment has been refunded and is no longer executable"
            if terminal_status else
            "authoritative Revolut payment is no longer eligible"
        )
        raise RevolutPaymentStateError(409, message, terminal_status) from exc

    with SessionLocal() as db:
        assert_no_pending_revolut_refund_inbox(db, order)

    if (
        discover_missing_refunds
        and getattr(order, "status", None) in {"CHECKOUT_CREATED", "PAYMENT_PROCESSING"}
        and provider_order.get("type") == "payment"
        and provider_order.get("state") == "completed"
    ):
        # Recover an old completed payment by exact provider ID even when it is
        # outside the seven-day order-list backfill window. This happens only at
        # the unlocked preflight boundary, never inside the Human Gate transaction.
        try:
            _process_authoritative_revolut_payment(
                event_type="ORDER_COMPLETED",
                provider_order_id=provider_order_id,
                ext_ref=order.id,
                invalid_ext_ref=False,
                provider_order=provider_order,
            )
        except HTTPException as exc:
            raise RevolutPaymentStateError(
                exc.status_code if 400 <= exc.status_code < 600 else 409,
                "completed Revolut payment could not be safely reconciled",
            ) from exc

    if discover_missing_refunds:
        try:
            discovery = _discover_missing_revolut_refunds(
                now=int(time.time()),
                limit=20,
                only_provider_order_id=provider_order_id,
            )
        except Exception as exc:
            raise RevolutPaymentStateError(
                503,
                "Revolut refund discovery is incomplete; execution is fail-closed",
                "REFUND_PENDING",
            ) from exc
        if (
            discovery.get("scan_complete") is not True
            or discovery.get("backlog", 0) > 0
            or any(item.get("status") == "RETRY_REQUIRED" for item in discovery.get("results", []))
        ):
            raise RevolutPaymentStateError(
                503,
                "Revolut refund discovery requires reconciliation; execution is fail-closed",
                "REFUND_PENDING",
            )
        for refund_result in discovery.get("results", []):
            if refund_result.get("order_id") != order.id:
                continue
            if refund_result.get("status") in {
                "REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED",
            }:
                status = refund_result["status"]
                raise RevolutPaymentStateError(
                    503 if status == "REFUND_PENDING" else 409,
                    "a Revolut refund was discovered; payment is not executable",
                    status,
                )
    return provider_order


def _process_revolut_refund_event(
    *,
    event_type: str,
    refund_order_id: str,
    refund_order: dict,
    first_seen_at: int | None = None,
    expected_tenant_id: str | None = None,
) -> dict:
    """Apply a terminal refund notification to the original tenant-bound OLA order."""
    try:
        related_order_id = str(uuid.UUID(refund_order.get("related_order_id", "")))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(409, detail="Revolut refund is missing a valid related_order_id") from exc

    event_key = f"revolut:{refund_order_id}:REFUND_FINAL"
    amount = refund_order.get("amount")
    currency = str(refund_order.get("currency", "")).upper()
    if type(amount) is not int or amount <= 0 or not re.fullmatch(r"[A-Z]{3}", currency):
        raise HTTPException(409, detail="Revolut refund amount or currency is invalid")

    try:
        original_order = retrieve_revolut_order(related_order_id)
    except Exception as exc:
        raise HTTPException(503, detail="original Revolut payment lookup failed") from exc
    if not isinstance(original_order, dict):
        raise HTTPException(502, detail="Revolut returned an invalid original payment")

    original_metadata = original_order.get("metadata")
    original_ola_id = (
        original_metadata.get("ola_order_id")
        if isinstance(original_metadata, dict) else None
    )
    tenant_id = original_metadata.get("tenant_id") if isinstance(original_metadata, dict) else None
    merchant_data = original_order.get("merchant_order_data")
    merchant_reference = merchant_data.get("reference") if isinstance(merchant_data, dict) else None
    try:
        tenant_id = str(uuid.UUID(tenant_id))
        original_ola_id = str(uuid.UUID(original_ola_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(409, detail="original Revolut payment has no valid OLA tenant binding") from exc
    if merchant_reference != original_ola_id:
        raise HTTPException(409, detail="original Revolut payment merchant reference does not match OLA metadata")
    if expected_tenant_id is not None and tenant_id != expected_tenant_id:
        raise HTTPException(409, detail="Revolut refund inbox tenant does not match original payment provenance")

    with tenant_context_scope(tenant_id):
        with SessionLocal() as db:
            order = db.scalar(select(CheckoutOrder).where(
                CheckoutOrder.payment_provider == "revolut",
                CheckoutOrder.provider_order_id == related_order_id,
            ))
            if order is None and isinstance(original_ola_id, str):
                try:
                    candidate_id = str(uuid.UUID(original_ola_id))
                except (ValueError, TypeError, AttributeError):
                    candidate_id = None
                if candidate_id:
                    candidate = db.get(CheckoutOrder, candidate_id)
                    if candidate is not None and candidate.payment_provider == "revolut":
                        order = candidate
            if order is None or order.payment_provider != "revolut":
                # Other Merchant products may share the account; do not mutate unrelated orders.
                return {"status": "IGNORED", "event_type": event_type}
            if order.provider_order_id not in (None, related_order_id):
                raise HTTPException(409, detail="Revolut refund references another provider payment")
            control = db.scalar(select(CheckoutOrderControl).where(
                CheckoutOrderControl.order_id == order.id,
                CheckoutOrderControl.tenant_id == order.tenant_id,
            ))
            job = db.scalar(select(CheckoutExecutionJob).where(
                CheckoutExecutionJob.order_id == order.id,
                CheckoutExecutionJob.tenant_id == order.tenant_id,
            ))
            pending_inbox = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
            pending_snapshot = {}
            if pending_inbox is not None and pending_inbox.result_json:
                try:
                    pending_snapshot = json.loads(pending_inbox.result_json)
                except (ValueError, TypeError):
                    pending_snapshot = {}
            if not isinstance(pending_snapshot, dict):
                pending_snapshot = {}
            # A payment may have more than one partial refund in flight. All refund
            # inbox entries for the same OLA order must share the original pre-refund
            # snapshot, never snapshot REFUND_PENDING as the baseline.
            sibling_pending_snapshot = {}
            sibling_rows = db.scalars(
                select(RevolutEvent)
                .where(
                    RevolutEvent.status.in_(("PENDING", "PROCESSING", "COMPLETED")),
                    RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
                    RevolutEvent.event_key != event_key,
                )
                .order_by(RevolutEvent.created_at.asc())
            ).all()
            for sibling in sibling_rows:
                try:
                    sibling_payload = json.loads(sibling.result_json or "{}")
                except (ValueError, TypeError):
                    continue
                if not isinstance(sibling_payload, dict):
                    continue
                if sibling.status == "COMPLETED" and not (
                    order.status == "REFUND_PENDING"
                    and sibling_payload.get("status") == "REFUND_PENDING"
                ):
                    continue
                if (
                    sibling_payload.get("provider_order_id") == related_order_id
                    and sibling_payload.get("order_id") == order.id
                ):
                    sibling_pending_snapshot = sibling_payload
                    break

            def previous_snapshot_value(name, fallback=None):
                if name in pending_snapshot:
                    return pending_snapshot[name]
                if name in sibling_pending_snapshot:
                    return sibling_pending_snapshot[name]
                return fallback

            prior_order_status = previous_snapshot_value("previous_order_status", order.status)
            prior_control_status = previous_snapshot_value(
                "previous_control_status", control.status if control is not None else None
            )
            prior_job_status = previous_snapshot_value(
                "previous_job_status", job.status if job is not None else "NOT_CREATED"
            )
            try:
                prior_payment_state = json.loads(order.payment_result_json or "{}")
            except (ValueError, TypeError):
                prior_payment_state = {}
            if not isinstance(prior_payment_state, dict):
                prior_payment_state = {}
            known_completed_previous_refunds_minor = 0
            for sibling in sibling_rows:
                if sibling.status != "COMPLETED":
                    continue
                try:
                    sibling_payload = json.loads(sibling.result_json or "{}")
                except (ValueError, TypeError):
                    continue
                if (
                    isinstance(sibling_payload, dict)
                    and sibling_payload.get("provider_order_id") == related_order_id
                    and sibling_payload.get("order_id") == order.id
                    and sibling_payload.get("status") != "REFUND_PENDING"
                    and sibling_payload.get("refund_status") == "COMPLETED"
                ):
                    sibling_amount = sibling_payload.get("refund_amount_minor")
                    if type(sibling_amount) is not int or sibling_amount <= 0:
                        raise HTTPException(503, detail="Revolut completed sibling refund amount is invalid")
                    known_completed_previous_refunds_minor += sibling_amount

            previous_refunded_amount_minor = previous_snapshot_value(
                "previous_refunded_amount_minor",
                known_completed_previous_refunds_minor,
            )
            if (
                type(previous_refunded_amount_minor) is not int
                or previous_refunded_amount_minor < 0
                or type(order.provider_amount_minor) is not int
                or previous_refunded_amount_minor > order.provider_amount_minor
            ):
                raise HTTPException(503, detail="Revolut refund baseline is invalid")
            processing_snapshot = {
                "status": "REFUND_PROCESSING",
                "provider": "revolut",
                "event_id": event_key,
                "refund_order_id": refund_order_id,
                "provider_order_id": related_order_id,
                "order_id": order.id,
                "first_seen_at": previous_snapshot_value("first_seen_at", int(time.time())),
                "refund_state": str(refund_order.get("state", "")).upper(),
                "refund_amount_minor": amount,
                "previous_refunded_amount_minor": previous_refunded_amount_minor,
                "previous_order_status": prior_order_status,
                "previous_control_status": prior_control_status,
                "previous_job_status": prior_job_status,
                "previous_payment_result_json": previous_snapshot_value(
                    "previous_payment_result_json", order.payment_result_json
                ),
                "previous_payment_status": previous_snapshot_value(
                    "previous_payment_status", prior_payment_state.get("status")
                ),
                "previous_payment_value": previous_snapshot_value(
                    "previous_payment_value", prior_payment_state.get("payment")
                ),
                "previous_execution_authorized": previous_snapshot_value(
                    "previous_execution_authorized", prior_payment_state.get("execution_authorized", False)
                ),
                "previous_next_gate": previous_snapshot_value(
                    "previous_next_gate", prior_payment_state.get("next_gate") or "HUMAN_REVIEW"
                ),
                "execution_in_progress": previous_snapshot_value(
                    "execution_in_progress", job is not None and job.status == "RUNNING"
                ),
            }
            try:
                _validate_authoritative_order(
                    order=order,
                    provider_order_id=related_order_id,
                    ext_ref=order.id,
                    provider_order=original_order,
                    allow_refunds=True,
                )
            except HTTPException as exc:
                raise HTTPException(
                    409, detail="Revolut refund is not bound to a valid OLA payment"
                ) from exc
            original_amount = order.provider_amount_minor
            if (
                type(original_amount) is not int
                or amount > original_amount
                or currency != (order.provider_currency or "").upper()
            ):
                raise HTTPException(409, detail="Revolut refund does not match the OLA payment amount or currency")
            refund_metadata = refund_order.get("metadata")
            if isinstance(refund_metadata, dict):
                optional_bindings = {
                    "ola_order_id": order.id,
                    "tenant_id": order.tenant_id,
                    "request_hash": order.request_hash,
                }
                if any(
                    key in refund_metadata and refund_metadata.get(key) != expected
                    for key, expected in optional_bindings.items()
                ):
                    raise HTTPException(409, detail="Revolut refund metadata does not match the OLA payment")

            refund_state = str(refund_order.get("state", "")).lower()
            refunded_amount = original_order.get("refunded_amount", 0)
            if type(refunded_amount) is not int or not 0 <= refunded_amount <= original_amount:
                raise HTTPException(503, detail="Revolut original payment has an invalid refunded_amount")

            # The original payment reports a cumulative refund total, not a per-refund
            # amount. A previous partial refund must not make a new smaller refund look
            # reflected. Reuse the common pre-refund baseline and add all known sibling
            # refund orders that have reached a final completed state.
            completed_sibling_refunds_minor = 0
            for sibling in sibling_rows:
                try:
                    sibling_payload = json.loads(sibling.result_json or "{}")
                except (ValueError, TypeError):
                    continue
                if (
                    not isinstance(sibling_payload, dict)
                    or sibling_payload.get("provider_order_id") != related_order_id
                    or sibling_payload.get("order_id") != order.id
                ):
                    continue
                # A sibling terminal refund that is already represented by the baseline
                # is not added again. A refund still fencing the group (even if its own
                # inbox row reached COMPLETED) contributes to the pending group's total.
                sibling_completed = (
                    sibling.status in {"PENDING", "PROCESSING"}
                    and str(sibling_payload.get("refund_state", "")).upper() == "COMPLETED"
                ) or (
                    sibling.status == "COMPLETED"
                    and sibling_payload.get("status") == "REFUND_PENDING"
                    and sibling_payload.get("refund_status") == "COMPLETED"
                )
                if sibling_completed:
                    sibling_amount = sibling_payload.get("refund_amount_minor")
                    if type(sibling_amount) is not int or sibling_amount <= 0:
                        raise HTTPException(503, detail="Revolut sibling refund amount is invalid")
                    completed_sibling_refunds_minor += sibling_amount

            expected_refunded_amount_minor = (
                previous_refunded_amount_minor
                + completed_sibling_refunds_minor
                + (amount if refund_state == "completed" else 0)
            )
            if expected_refunded_amount_minor > original_amount:
                raise HTTPException(503, detail="Known Revolut refunds exceed the original payment amount")
            refund_reflection_pending = (
                refund_state in {"completed", "declined", "failed"}
                and refunded_amount != (
                    previous_refunded_amount_minor
                    + completed_sibling_refunds_minor
                    + (amount if refund_state == "completed" else 0)
                )
            )
            if refund_state not in {"completed", "declined", "failed", "cancelled"} or refund_reflection_pending:
                # Persist a durable pending inbox item. A scheduled reconciliation
                # worker continues polling it; webhook delivery retries are not our scheduler.
                with SessionLocal() as db:
                    pending = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
                    now = int(time.time())
                    previous = {}
                    if pending is not None and pending.result_json:
                        try:
                            previous = json.loads(pending.result_json)
                        except (ValueError, TypeError):
                            previous = {}
                    stored_first_seen_at = previous.get("first_seen_at")
                    if type(stored_first_seen_at) is int:
                        first_seen_at_value = stored_first_seen_at
                    elif type(first_seen_at) is int and first_seen_at > 0:
                        first_seen_at_value = first_seen_at
                    else:
                        first_seen_at_value = pending.created_at if pending else now
                    pending_result = {
                        "status": "REFUND_PENDING",
                        "provider": "revolut",
                        "event_id": event_key,
                        "provider_event_type": event_type,
                        "refund_order_id": refund_order_id,
                        "provider_order_id": related_order_id,
                        "order_id": order.id,
                        "refund_state": refund_state.upper() or "UNKNOWN",
                        "refund_amount_minor": amount,
                        "refunded_amount_minor": refunded_amount,
                        "provider_reflection_pending": refund_reflection_pending,
                        "expected_refunded_amount_minor": expected_refunded_amount_minor,
                        "currency": currency,
                        "first_seen_at": first_seen_at_value,
                        "last_checked_at": now,
                        "previous_refunded_amount_minor": previous_refunded_amount_minor,
                        "previous_order_status": previous_snapshot_value("previous_order_status", order.status),
                        "previous_control_status": previous_snapshot_value(
                            "previous_control_status", control.status if control is not None else None
                        ),
                        "previous_job_status": previous_snapshot_value(
                            "previous_job_status", job.status if job is not None else "NOT_CREATED"
                        ),
                        "previous_payment_result_json": previous_snapshot_value("previous_payment_result_json"),
                        "previous_payment_status": previous_snapshot_value("previous_payment_status"),
                        "previous_payment_value": previous_snapshot_value("previous_payment_value"),
                        "previous_execution_authorized": previous_snapshot_value("previous_execution_authorized", False),
                        "previous_next_gate": previous_snapshot_value("previous_next_gate"),
                        "execution_in_progress": previous_snapshot_value(
                            "execution_in_progress", job is not None and job.status == "RUNNING"
                        ),
                        "manual_reconciliation_required": now - first_seen_at_value >= 172800,
                    }
                    if pending is None:
                        pending = RevolutEvent(
                            id=str(uuid.uuid4()),
                            tenant_id=tenant_id,
                            event_key=event_key,
                            provider_order_id=refund_order_id,
                            event_type=event_type,
                            status="PENDING",
                            result_json=canonical_json(pending_result),
                        )
                        db.add(pending)
                    elif pending.status in {"PENDING", "PROCESSING"}:
                        pending.event_type = event_type
                        pending.status = "PENDING"
                        pending.result_json = canonical_json(pending_result)
                    elif pending.status != "COMPLETED":
                        raise HTTPException(409, detail="Revolut refund inbox item is not recoverable")
                    if pending.status != "COMPLETED":
                        live_order = db.get(CheckoutOrder, order.id)
                        live_control = db.scalar(select(CheckoutOrderControl).where(
                            CheckoutOrderControl.order_id == order.id,
                            CheckoutOrderControl.tenant_id == order.tenant_id,
                        ))
                        live_job = db.scalar(select(CheckoutExecutionJob).where(
                            CheckoutExecutionJob.order_id == order.id,
                            CheckoutExecutionJob.tenant_id == order.tenant_id,
                        ))
                        if live_order is None:
                            raise HTTPException(503, detail="OLA order disappeared during refund processing")
                        if live_order.status != "REFUND_PENDING":
                            pending_result["previous_order_status"] = live_order.status
                        if live_control is not None and live_control.status != "REFUND_PENDING":
                            pending_result["previous_control_status"] = live_control.status
                        if live_job is not None:
                            if (
                                "previous_job_status" not in pending_snapshot
                                and "previous_job_status" not in sibling_pending_snapshot
                            ):
                                pending_result["previous_job_status"] = live_job.status
                            pending_result["execution_in_progress"] = (
                                pending_result.get("execution_in_progress", False)
                                or live_job.status == "RUNNING"
                            )
                        try:
                            payment_state = json.loads(live_order.payment_result_json or "{}")
                        except (ValueError, TypeError):
                            payment_state = {}
                        if not isinstance(payment_state, dict):
                            payment_state = {}
                        if (
                            "previous_payment_status" not in pending_snapshot
                            and "previous_payment_status" not in sibling_pending_snapshot
                        ):
                            pending_result["previous_payment_result_json"] = live_order.payment_result_json
                            pending_result["previous_payment_status"] = payment_state.get("status")
                            pending_result["previous_payment_value"] = payment_state.get("payment")
                            pending_result["previous_execution_authorized"] = payment_state.get("execution_authorized", False)
                            pending_result["previous_next_gate"] = payment_state.get("next_gate") or "HUMAN_REVIEW"
                        live_order.status = "REFUND_PENDING"
                        if live_control is not None:
                            live_control.status = "REFUND_PENDING"
                        payment_state.update({
                            "status": "REFUND_PENDING",
                            "payment": "REFUND_PENDING",
                            "execution_authorized": False,
                            "next_gate": "REFUND_RECONCILIATION",
                            "refund_pending": {
                                "refund_order_id": refund_order_id,
                                "refund_amount_minor": amount,
                                "currency": currency,
                                "state": refund_state.upper() or "UNKNOWN",
                                "first_seen_at": first_seen_at_value,
                                "manual_reconciliation_required": pending_result["manual_reconciliation_required"],
                            },
                        })
                        live_order.payment_result_json = canonical_json(payment_state)
                        pending.result_json = canonical_json(pending_result)
                    # Snapshot ORM values before commit: SQLAlchemy expires instances on
                    # commit by default, and this session closes at the end of the block.
                    pending_status = pending.status
                    pending_result_json = pending.result_json
                    try:
                        db.commit()
                    except IntegrityError:
                        db.rollback()
                        with SessionLocal() as retry_db:
                            pending = retry_db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
                            if pending is None:
                                raise HTTPException(503, detail="Revolut pending refund inbox claim could not be established")
                            if pending.status == "COMPLETED" and pending.result_json:
                                return json.loads(pending.result_json)
                            try:
                                return json.loads(pending.result_json or "{}")
                            except (ValueError, TypeError):
                                raise HTTPException(503, detail="Revolut pending refund state is invalid") from None
                if pending_status == "COMPLETED" and pending_result_json:
                    return json.loads(pending_result_json)
                return pending_result
            successful = refund_state == "completed"

            payment_status = (
                "REFUNDED" if refunded_amount >= original_amount and refunded_amount > 0
                else "PARTIALLY_REFUNDED" if refunded_amount > 0
                else None
            )
            next_order_status = payment_status or prior_order_status
            previous_order_status = prior_order_status
            tenant_id = order.tenant_id
            ola_order_id = order.id
            job_status = job.status if job is not None else "NOT_CREATED"
            execution_in_progress = (
                previous_snapshot_value("execution_in_progress", job_status == "RUNNING")
            )

        with SessionLocal() as db:
            existing = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
            if existing is not None and existing.status == "COMPLETED" and existing.result_json:
                try:
                    return json.loads(existing.result_json)
                except (ValueError, TypeError):
                    raise HTTPException(503, detail="durable Revolut refund result is invalid") from None
            if existing is None:
                existing = RevolutEvent(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    event_key=event_key,
                    provider_order_id=refund_order_id,
                    event_type=event_type,
                    status="PROCESSING",
                    result_json=canonical_json(processing_snapshot),
                )
                db.add(existing)
            elif existing.status in {"PENDING", "PROCESSING"}:
                existing.status = "PROCESSING"
                existing.event_type = event_type
                if not existing.result_json:
                    existing.result_json = canonical_json(processing_snapshot)
            elif existing.status == "COMPLETED" and existing.result_json:
                try:
                    return json.loads(existing.result_json)
                except (ValueError, TypeError):
                    raise HTTPException(503, detail="durable Revolut refund result is invalid") from None
            else:
                raise HTTPException(409, detail="Revolut refund event is not recoverable")
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                existing = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
                if existing is not None and existing.status == "COMPLETED" and existing.result_json:
                    try:
                        return json.loads(existing.result_json)
                    except (ValueError, TypeError):
                        raise HTTPException(503, detail="durable Revolut refund result is invalid") from None
                if existing is None:
                    raise HTTPException(503, detail="Revolut refund inbox claim could not be established")

        evidence_type = "revolut.refund_completed" if successful else "revolut.refund_failed"
        evidence_payload = {
            "ola_order_id": ola_order_id,
            "tenant_id": tenant_id,
            "provider": "revolut",
            "original_revolut_order_id": related_order_id,
            "refund_revolut_order_id": refund_order_id,
            "refund_event_key": event_key,
            "provider_event_type": event_type,
            "refund_state": refund_state.upper(),
            "refund_amount_minor": amount,
            "refunded_amount_minor": refunded_amount,
            "previous_refunded_amount_minor": previous_refunded_amount_minor,
            "expected_refunded_amount_minor": expected_refunded_amount_minor,
            "original_amount_minor": original_amount,
            "currency": currency,
            "payment_status": payment_status or "CONFIRMED",
            "previous_ola_order_status": previous_order_status,
            "execution_job_status": job_status,
            "execution_in_progress": execution_in_progress,
            "execution_authorized": False,
        }
        evidence = append_evidence_atomic(
            tenant_id, evidence_type, evidence_payload, deduplicate=True
        )

        result = {
            "status": next_order_status,
            "provider": "revolut",
            "event_id": event_key,
            "provider_event_type": event_type,
            "provider_order_id": related_order_id,
            "refund_order_id": refund_order_id,
            "order_id": ola_order_id,
            "refund_status": "COMPLETED" if successful else "FAILED",
            "refund_amount_minor": amount,
            "refunded_amount_minor": refunded_amount,
            "previous_refunded_amount_minor": previous_refunded_amount_minor,
            "expected_refunded_amount_minor": expected_refunded_amount_minor,
            "original_amount_minor": original_amount,
            "currency": currency,
            "payment": payment_status or "CONFIRMED",
            "payment_evidence_id": evidence["id"],
            "execution_authorized": False if payment_status else None,
            "execution_in_progress": execution_in_progress,
            "execution_job_status": job_status,
            "next_gate": "MANUAL_RECONCILIATION" if payment_status or execution_in_progress else "UNCHANGED",
        }

        with SessionLocal() as db:
            # Match the worker's PostgreSQL lock order: execution job -> tenant
            # advisory lock -> checkout order -> control -> refund inbox event.
            # Provider I/O and evidence append have already finished before this phase.
            dialect = db.get_bind().dialect.name
            if dialect == "sqlite":
                begin_write_transaction(db)
            elif dialect == "postgresql":
                db.connection()
            else:
                raise HTTPException(503, detail="no atomic Revolut refund finalization policy for this database")

            # Lock an existing job before the tenant lock, exactly as the worker does.
            # If no job exists yet, never acquire a newly-created job lock later in
            # this transaction; a worker will revalidate the now-locked order.
            execution_job = db.scalar(
                select(CheckoutExecutionJob)
                .where(
                    CheckoutExecutionJob.order_id == ola_order_id,
                    CheckoutExecutionJob.tenant_id == tenant_id,
                )
                .with_for_update()
            )
            job_locked = execution_job is not None

            # On PostgreSQL this is the same transaction-scoped advisory lock used by
            # the worker. On SQLite BEGIN IMMEDIATE already serializes writers.
            lock_tenant_evidence_chain(db, tenant_id)

            order = db.scalar(
                select(CheckoutOrder)
                .where(
                    CheckoutOrder.id == ola_order_id,
                    CheckoutOrder.tenant_id == tenant_id,
                    CheckoutOrder.payment_provider == "revolut",
                )
                .with_for_update()
            )
            control = db.scalar(
                select(CheckoutOrderControl)
                .where(
                    CheckoutOrderControl.order_id == ola_order_id,
                    CheckoutOrderControl.tenant_id == tenant_id,
                )
                .with_for_update()
            )
            event_row = db.scalar(
                select(RevolutEvent)
                .where(RevolutEvent.event_key == event_key)
                .with_for_update()
            )
            if event_row is None or order is None:
                raise HTTPException(503, detail="durable Revolut refund recovery state is unavailable")
            # A duplicate webhook may have passed the earlier inbox read while another
            # worker completed this same refund. Re-check the locked row before applying
            # a provider snapshot that may now be stale.
            if event_row.status == "COMPLETED":
                if not event_row.result_json:
                    raise HTTPException(503, detail="completed Revolut refund event has no durable result")
                try:
                    completed_result = json.loads(event_row.result_json)
                except (ValueError, TypeError):
                    raise HTTPException(503, detail="completed Revolut refund result is invalid") from None
                if not isinstance(completed_result, dict):
                    raise HTTPException(503, detail="completed Revolut refund result is invalid")
                return completed_result
            if event_row.status not in {"PENDING", "PROCESSING"}:
                raise HTTPException(409, detail="Revolut refund inbox item is not in a finalizable state")
            if order.provider_order_id not in (None, related_order_id):
                raise HTTPException(409, detail="OLA order changed provider binding during refund processing")
            order.provider_order_id = related_order_id
            # Reuse the control and execution-job rows locked in worker-compatible order above.
            try:
                payment_result = json.loads(order.payment_result_json or "{}")
            except (ValueError, TypeError):
                payment_result = {}
            if not isinstance(payment_result, dict):
                payment_result = {}

            # Do not release the order while another refund for the same payment
            # is still pending or was interrupted during finalization.
            sibling_rows = db.scalars(
                select(RevolutEvent)
                .where(
                    RevolutEvent.status.in_(("PENDING", "PROCESSING", "COMPLETED")),
                    RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
                    RevolutEvent.event_key != event_key,
                )
                .order_by(RevolutEvent.created_at.asc())
                .with_for_update()
            ).all()

            # Refresh the event's recovery snapshot and sibling group after acquiring
            # the transaction lock. A sibling may have finalized while this worker waited.
            pending_snapshot = {}
            try:
                pending_snapshot = json.loads(event_row.result_json or "{}")
            except (ValueError, TypeError):
                pending_snapshot = {}
            if not isinstance(pending_snapshot, dict):
                pending_snapshot = {}
            sibling_pending_snapshot = {}
            for sibling in sibling_rows:
                try:
                    sibling_payload = json.loads(sibling.result_json or "{}")
                except (ValueError, TypeError):
                    continue
                if not isinstance(sibling_payload, dict):
                    continue
                if sibling.status == "COMPLETED" and not (
                    order.status == "REFUND_PENDING"
                    and sibling_payload.get("status") == "REFUND_PENDING"
                ):
                    continue
                if (
                    sibling_payload.get("provider_order_id") == related_order_id
                    and sibling_payload.get("order_id") == ola_order_id
                ):
                    sibling_pending_snapshot = sibling_payload
                    break

            prior_order_status = previous_snapshot_value("previous_order_status", order.status)
            prior_control_status = previous_snapshot_value(
                "previous_control_status", control.status if control is not None else None
            )
            prior_job_status = previous_snapshot_value(
                "previous_job_status", execution_job.status if execution_job is not None else "NOT_CREATED"
            )
            job_status = execution_job.status if execution_job is not None else "NOT_CREATED"
            previous_order_status = prior_order_status
            next_order_status = payment_status or prior_order_status
            execution_in_progress = previous_snapshot_value(
                "execution_in_progress", job_status == "RUNNING"
            )

            has_other_pending_refund = False
            for sibling in sibling_rows:
                if sibling.status not in {"PENDING", "PROCESSING"}:
                    continue
                try:
                    sibling_payload = json.loads(sibling.result_json or "{}")
                except (ValueError, TypeError):
                    continue
                if (
                    isinstance(sibling_payload, dict)
                    and sibling_payload.get("provider_order_id") == related_order_id
                    and sibling_payload.get("order_id") == ola_order_id
                ):
                    has_other_pending_refund = True
                    break

            if has_other_pending_refund:
                order.status = "REFUND_PENDING"
                payment_result.update({
                    "status": "REFUND_PENDING",
                    "payment": "REFUND_PENDING",
                    "execution_authorized": False,
                    "next_gate": "REFUND_RECONCILIATION",
                })
                order.payment_result_json = canonical_json(payment_result)
                # Reuse the control row locked before the refund state decision.
                if control is not None:
                    control.status = "REFUND_PENDING"
                result["status"] = "REFUND_PENDING"
                result["payment"] = "REFUND_PENDING"
                result["execution_authorized"] = False
                result["next_gate"] = "REFUND_RECONCILIATION"
            elif payment_status:
                order.status = payment_status
                payment_result.pop("refund_pending", None)
                payment_result.update({
                    "status": payment_status,
                    "provider": "revolut",
                    "provider_order_id": related_order_id,
                    "order_id": ola_order_id,
                    "payment": payment_status,
                    "execution_authorized": False,
                    "refund": {
                        "refund_order_id": refund_order_id,
                        "refund_amount_minor": amount,
                        "refunded_amount_minor": refunded_amount,
                        "original_amount_minor": original_amount,
                        "currency": currency,
                        "state": refund_state.upper(),
                    },
                    "next_gate": "MANUAL_RECONCILIATION",
                })
                order.payment_result_json = canonical_json(payment_result)
                # Reuse the control row locked before the refund state decision.
                if control is not None:
                    control.status = payment_status
                # Reuse the execution-job row locked before the tenant advisory lock.
                if job_locked and execution_job is not None and execution_job.status == "QUEUED":
                    execution_job.status = "BLOCKED"
                    execution_job.error_code = "payment_refunded_before_execution"
                    execution_job.finished_at = int(time.time())
                    result["execution_job_status"] = "BLOCKED"
                    result["next_gate"] = "MANUAL_RECONCILIATION"
            elif order.status == "REFUND_PENDING":
                # Reuse the execution-job row locked before the tenant advisory lock.
                manual_execution_reconciliation = (
                    execution_job is not None and (
                        execution_job.attempt_count > 0
                        or execution_job.status in {"RUNNING", "BLOCKED", "EXECUTED_REVIEW_REQUIRED", "EXECUTED_BLOCKED", "FAILED"}
                    )
                )
                restored_order_status = (
                    execution_job.status
                    if execution_job is not None and execution_job.status in {"EXECUTED_REVIEW_REQUIRED", "EXECUTED_BLOCKED"}
                    else prior_order_status
                )
                order.status = restored_order_status
                if manual_execution_reconciliation:
                    try:
                        current_payment = json.loads(order.payment_result_json or "{}")
                    except (ValueError, TypeError):
                        current_payment = {}
                    if not isinstance(current_payment, dict):
                        current_payment = {}
                    current_payment.pop("refund_pending", None)
                    current_payment.update({
                        "status": restored_order_status,
                        "payment": "CONFIRMED",
                        "execution_authorized": False,
                        "next_gate": "MANUAL_RECONCILIATION",
                        "execution": "BLOCKED" if execution_job.status == "BLOCKED" else current_payment.get("execution"),
                    })
                    order.payment_result_json = canonical_json(current_payment)
                elif "previous_payment_result_json" in pending_snapshot:
                    order.payment_result_json = pending_snapshot["previous_payment_result_json"]
                else:
                    payment_result["status"] = pending_snapshot.get(
                        "previous_payment_status"
                    ) or prior_order_status
                    payment_result["payment"] = pending_snapshot.get("previous_payment_value") or "CONFIRMED"
                    payment_result["execution_authorized"] = pending_snapshot.get(
                        "previous_execution_authorized", False
                    )
                    payment_result["next_gate"] = pending_snapshot.get(
                        "previous_next_gate"
                    ) or "HUMAN_REVIEW"
                    payment_result.pop("refund_pending", None)
                    order.payment_result_json = canonical_json(payment_result)
                # Reuse the control row locked before the refund state decision.
                if control is not None:
                    control.status = prior_control_status or prior_order_status
                result["status"] = restored_order_status
                result["next_gate"] = (
                    "MANUAL_RECONCILIATION"
                    if manual_execution_reconciliation else "RESTORED_AFTER_FAILED_REFUND"
                )
            if not has_other_pending_refund:
                # Sibling events can already be terminal at Revolut but kept locally
                # in REFUND_PENDING while another refund was still in flight. Once the
                # group is reconciled, refresh those durable cached results as well.
                sibling_final_rows = db.scalars(
                    select(RevolutEvent)
                    .where(
                        RevolutEvent.status == "COMPLETED",
                        RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
                        RevolutEvent.event_key != event_key,
                    )
                    .with_for_update()
                ).all()
                for sibling_final in sibling_final_rows:
                    try:
                        sibling_result = json.loads(sibling_final.result_json or "{}")
                    except (ValueError, TypeError):
                        continue
                    if (
                        not isinstance(sibling_result, dict)
                        or sibling_result.get("provider_order_id") != related_order_id
                        or sibling_result.get("order_id") != ola_order_id
                        or sibling_result.get("status") != "REFUND_PENDING"
                    ):
                        continue
                    sibling_result["status"] = result["status"]
                    sibling_result["payment"] = result["payment"]
                    sibling_result["next_gate"] = result["next_gate"]
                    if result.get("execution_job_status") is not None:
                        sibling_result["execution_job_status"] = result["execution_job_status"]
                    sibling_result["group_reconciled_by_refund_order_id"] = refund_order_id
                    sibling_final.result_json = canonical_json(sibling_result)

            event_row.event_type = event_type
            event_row.status = "COMPLETED"
            event_row.result_json = canonical_json(result)
            db.commit()
        return result


def _merchant_datetime_from_ms(timestamp_ms: int) -> str:
    return (
        datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _merchant_datetime_to_seconds(value: object) -> int:
    if not isinstance(value, str) or not value:
        raise RuntimeError("refund order is missing provider created_at")
    try:
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise RuntimeError("refund order has invalid provider created_at") from exc
    if parsed.tzinfo is None:
        raise RuntimeError("refund order created_at is missing a timezone")
    return int(parsed.timestamp())


def _mark_order_list_scan_incomplete(budget: dict, error_code: str) -> None:
    budget["scan_complete"] = False
    errors = budget.setdefault("scan_error_codes", [])
    if error_code not in errors:
        errors.append(error_code[:64])


def _list_revolut_orders_window(
    start_ms: int,
    end_ms: int,
    *,
    budget: dict,
    depth: int = 0,
) -> list[dict]:
    """Fetch recent orders with a bounded query budget; preserve partial verified windows."""
    budget.setdefault("scan_complete", True)
    budget.setdefault("scan_error_codes", [])
    if type(start_ms) is not int or type(end_ms) is not int or start_ms < 0 or end_ms <= start_ms:
        raise ValueError("invalid Revolut order discovery time window")
    if budget.get("requests", 0) >= budget.get("max_requests", REFUND_DISCOVERY_MAX_REQUESTS):
        _mark_order_list_scan_incomplete(budget, "REQUEST_BUDGET_EXHAUSTED")
        return []

    query = urlencode({
        "limit": REFUND_DISCOVERY_PAGE_SIZE,
        "from": _merchant_datetime_from_ms(start_ms),
        "to": _merchant_datetime_from_ms(end_ms),
        # Include all payment/refund states that can affect checkout eligibility;
        # the list endpoint accepts a JSON array in its state query parameter.
        "state": json.dumps(
            ["pending", "processing", "authorised", "completed", "declined", "cancelled", "failed"],
            separators=(",", ":"),
        ),
    })
    budget["requests"] = budget.get("requests", 0) + 1
    try:
        response = _api_request("GET", "/api/orders", query=query)
    except Exception as exc:
        _mark_order_list_scan_incomplete(budget, type(exc).__name__)
        return []

    orders = response.get("orders") if isinstance(response, dict) else None
    if not isinstance(orders, list) or len(orders) > REFUND_DISCOVERY_PAGE_SIZE:
        _mark_order_list_scan_incomplete(budget, "INVALID_ORDER_LIST_RESPONSE")
        return []
    if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in orders):
        _mark_order_list_scan_incomplete(budget, "INVALID_ORDER_LIST_ENTRY")
        return []

    if len(orders) < REFUND_DISCOVERY_PAGE_SIZE:
        return orders

    if depth >= 24 or end_ms - start_ms < (2 * REFUND_DISCOVERY_MIN_WINDOW_MS - 1):
        # The full page is useful evidence, but the interval may contain further
        # records. Preserve the observed entries and refuse to claim full coverage.
        _mark_order_list_scan_incomplete(budget, "SATURATED_MINIMUM_TIME_WINDOW")
        return orders

    midpoint = start_ms + (end_ms - start_ms) // 2
    if midpoint <= start_ms or midpoint >= end_ms:
        _mark_order_list_scan_incomplete(budget, "UNSPLITTABLE_TIME_WINDOW")
        return orders

    # Process the recent half first. A bounded scan on a high-volume merchant must
    # not spend its entire budget on the oldest part of the lookback window.
    right = _list_revolut_orders_window(
        midpoint, end_ms, budget=budget, depth=depth + 1,
    )
    left = _list_revolut_orders_window(
        start_ms, midpoint + 1, budget=budget, depth=depth + 1,
    )
    merged = {}
    for item in right + left:
        merged[item["id"]] = item
    return list(merged.values())


def _discover_missing_revolut_refunds(
    *,
    now: int,
    limit: int,
    max_requests: int = REFUND_DISCOVERY_MAX_REQUESTS,
    only_provider_order_id: str | None = None,
) -> dict:
    """Discover completed payments and refunds whose webhook never created a durable inbox row."""
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("payment/refund discovery limit must be between 1 and 20")
    if type(max_requests) is not int or not 1 <= max_requests <= 64:
        raise ValueError("refund discovery request budget must be between 1 and 64")

    with SessionLocal() as db:
        if db.get_bind().dialect.name == "postgresql":
            known_rows = db.execute(
                text(
                    "SELECT provider_order_id, order_id, order_status "
                    "FROM ola_worker.revolut_order_candidates(:only_provider_order_id, :limit)"
                ),
                {
                    "only_provider_order_id": only_provider_order_id,
                    "limit": 5000,
                },
            ).all()
        else:
            known_rows = db.execute(select(
                CheckoutOrder.provider_order_id,
                CheckoutOrder.id,
                CheckoutOrder.status,
            ).where(
                CheckoutOrder.payment_provider == "revolut",
                CheckoutOrder.provider_order_id.is_not(None),
            )).all()
        all_known_orders = {
            provider_order_id: {"order_id": order_id, "status": status}
            for provider_order_id, order_id, status in known_rows
            if isinstance(provider_order_id, str)
        }
        known_orders = all_known_orders
        if only_provider_order_id is not None:
            known_orders = {
                only_provider_order_id: all_known_orders[only_provider_order_id]
            } if only_provider_order_id in all_known_orders else {}
        if not known_orders:
            return {
                "scan_complete": True,
                "scan_error_codes": [],
                "scan_requests": 0,
                "listed_orders": 0,
                "refund_candidates": 0,
                "payment_candidates": 0,
                "terminal_candidates": 0,
                "discovered": 0,
                "discovered_refunds": 0,
                "discovered_payments": 0,
                "discovered_terminal_payments": 0,
                "backlog": 0,
                "results": [],
            }

    end_ms = now * 1000
    start_ms = max(0, now - REFUND_DISCOVERY_LOOKBACK_SECONDS) * 1000
    budget = {"requests": 0, "max_requests": max_requests, "scan_complete": True, "scan_error_codes": []}
    orders = _list_revolut_orders_window(start_ms, end_ms, budget=budget)

    refund_candidates = {}
    payment_candidates = {}
    terminal_candidates = {}
    for item in orders:
        if not isinstance(item, dict):
            raise RuntimeError("Revolut order-list contains an invalid entry")
        provider_order_id = item.get("id")
        if not isinstance(provider_order_id, str):
            raise RuntimeError("Revolut order-list contains an order without an ID")
        try:
            provider_order_id = str(uuid.UUID(provider_order_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise RuntimeError("Revolut order-list contains an invalid order ID") from exc

        order_type = item.get("type")
        if order_type == "refund":
            related_order_id = item.get("related_order_id")
            if related_order_id is not None:
                try:
                    related_order_id = str(uuid.UUID(related_order_id))
                except (ValueError, TypeError, AttributeError) as exc:
                    raise RuntimeError("Revolut order-list contains a refund with invalid correlation") from exc
                if related_order_id not in all_known_orders or related_order_id not in known_orders:
                    continue
            # The Merchant API returns a simplified Order object from GET /api/orders.
            # related_order_id is optional in that response; retrieve the full refund
            # object below before deciding which OLA order (if any) owns the refund.
            created_at = _merchant_datetime_to_seconds(item.get("created_at"))
            refund_candidates[provider_order_id] = {
                "related_order_id": related_order_id,
                "created_at": created_at,
            }
        elif (
            order_type == "payment"
            and provider_order_id in known_orders
            and known_orders[provider_order_id]["status"] in {
                "CREATING", "CHECKOUT_CREATED", "PAYMENT_PROCESSING",
            }
        ):
            provider_state = item.get("state")
            if provider_state == "completed":
                created_at = _merchant_datetime_to_seconds(item.get("created_at"))
                payment_candidates[provider_order_id] = {
                    "ola_order_id": known_orders[provider_order_id]["order_id"],
                    "created_at": created_at,
                }
            elif provider_state in {"cancelled", "failed"}:
                created_at = _merchant_datetime_to_seconds(item.get("created_at"))
                terminal_candidates[provider_order_id] = {
                    "ola_order_id": known_orders[provider_order_id]["order_id"],
                    "created_at": created_at,
                    "event_type": (
                        "ORDER_CANCELLED" if provider_state == "cancelled" else "ORDER_FAILED"
                    ),
                    "provider_state": provider_state,
                }

    with SessionLocal() as db:
        known_refund_keys = set(db.scalars(select(RevolutEvent.event_key).where(
            RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
            RevolutEvent.created_at >= now - REFUND_DISCOVERY_LOOKBACK_SECONDS - 60,
        )).all())
        completed_payment_keys = set(db.scalars(select(RevolutEvent.event_key).where(
            RevolutEvent.status == "COMPLETED",
            RevolutEvent.event_key.like("revolut:%:ORDER_COMPLETED"),
        )).all())
        completed_terminal_keys = set(db.scalars(select(RevolutEvent.event_key).where(
            RevolutEvent.status == "COMPLETED",
            RevolutEvent.event_key.like("revolut:%:ORDER_CANCELLED"),
        ).union_all(select(RevolutEvent.event_key).where(
            RevolutEvent.status == "COMPLETED",
            RevolutEvent.event_key.like("revolut:%:ORDER_FAILED"),
        ))).all())

    missing = []
    for refund_order_id, details in refund_candidates.items():
        if f"revolut:{refund_order_id}:REFUND_FINAL" not in known_refund_keys:
            missing.append({
                "kind": "refund",
                "provider_order_id": refund_order_id,
                "related_order_id": details["related_order_id"],
                "created_at": details["created_at"],
            })
    for provider_order_id, details in payment_candidates.items():
        if f"revolut:{provider_order_id}:ORDER_COMPLETED" not in completed_payment_keys:
            missing.append({
                "kind": "payment",
                "provider_order_id": provider_order_id,
                "ola_order_id": details["ola_order_id"],
                "created_at": details["created_at"],
            })
    for provider_order_id, details in terminal_candidates.items():
        event_key = f"revolut:{provider_order_id}:{details['event_type']}"
        if event_key not in completed_terminal_keys:
            missing.append({
                "kind": "terminal",
                "provider_order_id": provider_order_id,
                "ola_order_id": details["ola_order_id"],
                "event_type": details["event_type"],
                "provider_state": details["provider_state"],
                "created_at": details["created_at"],
            })
    # At equal provider timestamps, reconcile payment and terminal outcomes before refunds.
    missing.sort(key=lambda item: (
        item["created_at"],
        0 if item["kind"] in {"payment", "terminal"} else 1,
        item["provider_order_id"],
    ))

    results = []
    discovered_refunds = 0
    discovered_payments = 0
    discovered_terminal_payments = 0
    for candidate in missing[:limit]:
        provider_order_id = candidate["provider_order_id"]
        try:
            provider_order = retrieve_revolut_order(provider_order_id)
            expected_provider_type = "refund" if candidate["kind"] == "refund" else "payment"
            if (
                not isinstance(provider_order, dict)
                or provider_order.get("id") != provider_order_id
                or provider_order.get("type") != expected_provider_type
            ):
                raise RuntimeError("Revolut order detail does not match order-list candidate")

            if candidate["kind"] == "refund":
                raw_related_order_id = provider_order.get("related_order_id")
                try:
                    related_order_id = str(uuid.UUID(raw_related_order_id))
                except (ValueError, TypeError, AttributeError) as exc:
                    raise RuntimeError("Revolut refund detail is missing a valid related_order_id") from exc
                listed_related_order_id = candidate.get("related_order_id")
                if listed_related_order_id is not None and related_order_id != listed_related_order_id:
                    raise RuntimeError("Revolut refund detail does not match order-list correlation")

                # A merchant account can contain non-OLA refunds. Do not write
                # those provider-global events into a tenant-owned inbox.
                if related_order_id not in all_known_orders:
                    results.append({
                        "status": "IGNORED",
                        "provider_order_id": provider_order_id,
                        "source": "ORDER_LIST_RECONCILIATION",
                    })
                    continue

                # A targeted payment revalidation may encounter another OLA payment's
                # refund while scanning the merchant-wide list. Leave it for the next
                # unfiltered worker pass instead of permanently classifying it as foreign.
                if related_order_id not in known_orders:
                    results.append({
                        "status": "IGNORED",
                        "provider_order_id": provider_order_id,
                        "source": "ORDER_LIST_RECONCILIATION",
                    })
                    continue

                result = _process_revolut_refund_event(
                    event_type="ORDER_LIST_RECONCILIATION",
                    refund_order_id=provider_order_id,
                    refund_order=provider_order,
                    first_seen_at=candidate["created_at"],
                )
                discovered_refunds += 1
            elif candidate["kind"] == "payment":
                if provider_order.get("state") != "completed":
                    raise RuntimeError("Revolut payment changed state during order-list reconciliation")
                result = _process_authoritative_revolut_payment(
                    event_type="ORDER_COMPLETED",
                    provider_order_id=provider_order_id,
                    ext_ref=candidate["ola_order_id"],
                    invalid_ext_ref=False,
                    provider_order=provider_order,
                )
                result["reconciliation_source"] = "ORDER_LIST_RECONCILIATION"
                discovered_payments += 1
            else:
                event_type = candidate["event_type"]
                if provider_order.get("state") != candidate["provider_state"]:
                    raise RuntimeError("Revolut terminal payment changed state during order-list reconciliation")
                result = _process_revolut_terminal_payment_event(
                    event_type=event_type,
                    provider_order_id=provider_order_id,
                    ext_ref=candidate["ola_order_id"],
                    invalid_ext_ref=False,
                    provider_order=provider_order,
                )
                result["reconciliation_source"] = "ORDER_LIST_RECONCILIATION"
                discovered_terminal_payments += 1
            results.append(result)
        except Exception as exc:
            results.append({
                "status": "RETRY_REQUIRED",
                "provider_order_id": provider_order_id,
                "error_code": type(exc).__name__[:64],
                "source": "ORDER_LIST_RECONCILIATION",
                "order_type": candidate["kind"],
            })

    discovered = discovered_refunds + discovered_payments + discovered_terminal_payments
    return {
        "scan_complete": budget["scan_complete"],
        "scan_error_codes": budget["scan_error_codes"],
        "scan_requests": budget["requests"],
        "listed_orders": len(orders),
        "refund_candidates": len(refund_candidates),
        "payment_candidates": len(payment_candidates),
        "terminal_candidates": len(terminal_candidates),
        "discovered": discovered,
        "discovered_refunds": discovered_refunds,
        "discovered_payments": discovered_payments,
        "discovered_terminal_payments": discovered_terminal_payments,
        "backlog": max(0, len(missing) - len(results)),
        "results": results,
    }


def reconcile_pending_revolut_refunds(*, limit: int = 10, now: int | None = None) -> dict:
    """Reconcile pending refund inbox rows and backfill missed payment/refund webhooks."""
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("refund reconciliation limit must be between 1 and 20")
    checked_at = int(time.time()) if now is None else int(now)
    # Reserve part of each bounded pass for new/missed webhook discovery so a
    # large pending inbox cannot starve completed payments or newly created refunds.
    inbox_limit = min(limit, max(1, limit // 2))
    with SessionLocal() as db:
        if db.get_bind().dialect.name == "postgresql":
            pending_rows = db.execute(
                text(
                    "SELECT event_key, provider_order_id, event_type, tenant_id "
                    "FROM ola_worker.pending_revolut_refund_events(:limit)"
                ),
                {"limit": inbox_limit},
            ).all()
            candidates = [
                (row[1], row[2], row[0], row[3])
                for row in pending_rows
            ]
        else:
            pending_rows = db.scalars(
                select(RevolutEvent)
                .where(
                    RevolutEvent.status.in_(("PENDING", "PROCESSING")),
                    RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
                )
                .order_by(RevolutEvent.created_at.asc())
                .limit(inbox_limit)
            ).all()
            candidates = [
                (row.provider_order_id, row.event_type, row.event_key, row.tenant_id)
                for row in pending_rows
            ]

    results = []
    for refund_order_id, event_type, event_key, tenant_id in candidates:
        try:
            refund_order = retrieve_revolut_order(refund_order_id)
            if not isinstance(refund_order, dict) or refund_order.get("type") != "refund":
                raise RuntimeError("Revolut refund order lookup returned an invalid object")
            result = _process_revolut_refund_event(
                event_type=event_type,
                refund_order_id=refund_order_id,
                refund_order=refund_order,
                expected_tenant_id=tenant_id,
            )
            results.append(result)
        except Exception as exc:
            with tenant_context_scope(tenant_id):
                with SessionLocal() as db:
                    row = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
                    if row is not None and row.status in {"PENDING", "PROCESSING"}:
                        try:
                            stored = json.loads(row.result_json or "{}")
                        except (ValueError, TypeError):
                            stored = {}
                        if not isinstance(stored, dict):
                            stored = {}
                        stored["last_checked_at"] = checked_at
                        first_seen = stored.get("first_seen_at", row.created_at)
                        stored["manual_reconciliation_required"] = (
                            type(first_seen) is int and checked_at - first_seen >= 172800
                        )
                        stored["last_error_code"] = type(exc).__name__[:64]
                        row.result_json = canonical_json(stored)
                        db.commit()
            results.append({
                "status": "RETRY_REQUIRED",
                "refund_order_id": refund_order_id,
                "event_id": event_key,
                "error_code": type(exc).__name__[:64],
            })

    discovery = {
        "scan_complete": True,
        "scan_deferred": False,
        "scan_requests": 0,
        "scan_error_codes": [],
        "listed_orders": 0,
        "refund_candidates": 0,
        "payment_candidates": 0,
        "terminal_candidates": 0,
        "discovered": 0,
        "discovered_refunds": 0,
        "discovered_payments": 0,
        "discovered_terminal_payments": 0,
        "backlog": 0,
        "results": [],
    }
    remaining_discovery_limit = max(0, limit - len(candidates))
    if remaining_discovery_limit == 0:
        discovery["scan_complete"] = None
        discovery["scan_deferred"] = True
    else:
        try:
            discovery = _discover_missing_revolut_refunds(
                now=checked_at,
                limit=remaining_discovery_limit,
            )
            discovery["scan_deferred"] = False
            results.extend(discovery["results"])
            if discovery.get("scan_complete") is not True:
                results.append({
                    "status": "RETRY_REQUIRED",
                    "source": "ORDER_LIST_RECONCILIATION",
                    "error_code": "INCOMPLETE_ORDER_LIST_SCAN",
                })
        except Exception as exc:
            discovery.update({
                "scan_complete": False,
                "scan_deferred": False,
                "scan_error_codes": [type(exc).__name__[:64]],
                "scan_error_code": type(exc).__name__[:64],
            })
            results.append({
                "status": "RETRY_REQUIRED",
                "source": "ORDER_LIST_RECONCILIATION",
                "error_code": type(exc).__name__[:64],
            })

    # The discovery adapter can be replaced by a test/provider adapter. Keep the
    # public result schema stable even when an adapter omits optional diagnostics.
    scan_error_codes = discovery.get("scan_error_codes")
    if not isinstance(scan_error_codes, list):
        scan_error_codes = []
    discovery["scan_error_codes"] = scan_error_codes

    retry_required_count = sum(item.get("status") == "RETRY_REQUIRED" for item in results)
    discovery_backlog = discovery["backlog"]
    scan_is_complete = discovery["scan_complete"] is True
    pass_complete = (
        scan_is_complete
        and discovery_backlog == 0
        and retry_required_count == 0
    )
    return {
        "status": "COMPLETED" if pass_complete else "PARTIAL",
        "checked": len(candidates) + discovery["discovered"],
        "pending": sum(item.get("status") == "REFUND_PENDING" for item in results),
        "finalized": sum(item.get("status") not in {"REFUND_PENDING", "RETRY_REQUIRED"} for item in results),
        "retry_required": retry_required_count,
        "scan_complete": discovery["scan_complete"],
        "scan_deferred": discovery["scan_deferred"],
        "scan_requests": discovery["scan_requests"],
        "scan_error_codes": scan_error_codes,
        "listed_orders": discovery["listed_orders"],
        "refund_candidates": discovery["refund_candidates"],
        "payment_candidates": discovery["payment_candidates"],
        "discovered": discovery["discovered"],
        "discovered_refunds": discovery["discovered_refunds"],
        "discovered_payments": discovery["discovered_payments"],
        "discovered_terminal_payments": discovery.get("discovered_terminal_payments", 0),
        "discovery_backlog": discovery_backlog,
        "results": results,
    }


def _process_revolut_terminal_payment_event(
    *,
    event_type: str,
    provider_order_id: str,
    ext_ref: str | None,
    invalid_ext_ref: bool,
    provider_order: dict,
) -> dict:
    """Persist authoritative final cancellation/failure states; failed attempts remain retryable."""
    expected_state = {
        "ORDER_CANCELLED": "cancelled",
        "ORDER_FAILED": "failed",
    }.get(event_type)
    if expected_state is None:
        raise ValueError("unsupported terminal Revolut payment event")
    if (
        provider_order.get("id") != provider_order_id
        or provider_order.get("type") != "payment"
        or provider_order.get("state") != expected_state
        or provider_order.get("capture_mode") != "automatic"
        or type(provider_order.get("amount")) is not int
        or type(provider_order.get("amount")) is bool
        or type(provider_order.get("refunded_amount", 0)) is not int
        or provider_order.get("refunded_amount", 0) != 0
    ):
        raise HTTPException(409, detail="Revolut terminal order does not match the expected payment state")

    metadata = provider_order.get("metadata")
    merchant_data = provider_order.get("merchant_order_data")
    merchant_reference = merchant_data.get("reference") if isinstance(merchant_data, dict) else None
    if ext_ref is None and not invalid_ext_ref and isinstance(merchant_reference, str):
        try:
            ext_ref = str(uuid.UUID(merchant_reference))
        except (ValueError, TypeError, AttributeError):
            ext_ref = None

    # Resolve OLA ownership before requiring OLA-specific metadata. A shared
    # Merchant account may deliver terminal events for unrelated products.
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, ext_ref) if ext_ref else None
        if order is None or order.payment_provider != "revolut":
            order = db.scalar(select(CheckoutOrder).where(
                CheckoutOrder.payment_provider == "revolut",
                CheckoutOrder.provider_order_id == provider_order_id,
            ))
        if order is None or order.payment_provider != "revolut":
            return {"status": "IGNORED", "event_type": event_type}
        if invalid_ext_ref or (ext_ref is not None and ext_ref != order.id):
            raise HTTPException(409, detail="Revolut terminal event external reference does not match the OLA order")
        if not isinstance(metadata, dict) or not isinstance(merchant_data, dict):
            raise HTTPException(409, detail="Revolut terminal order provenance is missing")
        if (
            provider_order.get("amount") != order.provider_amount_minor
            or str(provider_order.get("currency", "")).upper() != (order.provider_currency or "").upper()
            or merchant_reference != order.id
            or metadata.get("ola_order_id") != order.id
            or metadata.get("tenant_id") != order.tenant_id
            or metadata.get("request_hash") != order.request_hash
            or metadata.get("offer") != "ola-execution-audit"
            or metadata.get("product") != "OLA Execution Audit"
        ):
            raise HTTPException(409, detail="Revolut terminal order provenance does not match the OLA checkout")
        if order.provider_order_id not in (None, provider_order_id):
            raise HTTPException(409, detail="Revolut order is bound to another provider order")
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order.id,
            CheckoutOrderControl.tenant_id == order.tenant_id,
        ))
        if control is None or not isinstance(control.requester_id, str) or not control.requester_id:
            raise HTTPException(409, detail="Revolut terminal order requester identity is unproven")
        tenant_id = order.tenant_id
        ola_order_id = order.id

    event_key = f"revolut:{provider_order_id}:{event_type}"
    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.id == ola_order_id,
            CheckoutOrder.tenant_id == tenant_id,
            CheckoutOrder.payment_provider == "revolut",
        ).with_for_update())
        if order is None:
            raise HTTPException(503, detail="Revolut terminal event order binding disappeared")
        existing = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == event_key
        ).with_for_update())
        if existing is not None and existing.status == "COMPLETED" and existing.result_json:
            try:
                return json.loads(existing.result_json)
            except (ValueError, TypeError):
                raise HTTPException(503, detail="durable Revolut terminal event result is invalid") from None
        if (
            order.status not in {"CREATING", "CHECKOUT_CREATED", "PAYMENT_PROCESSING"}
            or (
                order.status == "PAYMENT_PROCESSING"
                and order.payment_event_id not in (None, event_key)
            )
        ):
            raise HTTPException(409, detail="OLA order is not eligible for a terminal Revolut payment event")
        if existing is None:
            db.add(RevolutEvent(
                id=str(uuid.uuid4()),
                tenant_id=order.tenant_id,
                event_key=event_key,
                provider_order_id=provider_order_id,
                event_type=event_type,
                status="PROCESSING",
            ))
        else:
            existing.status = "PROCESSING"
            existing.event_type = event_type
        # Claim the OLA order before committing so a racing ORDER_COMPLETED event
        # cannot pass its CHECKOUT_CREATED/PAYMENT_PROCESSING guard concurrently.
        order.provider_order_id = provider_order_id
        order.payment_event_id = event_key
        order.status = "PAYMENT_PROCESSING"
        db.commit()

    terminal_status = "CHECKOUT_CANCELLED" if expected_state == "cancelled" else "CHECKOUT_FAILED"
    evidence = append_evidence_atomic(
        tenant_id,
        "revolut.payment_terminal",
        {
            "ola_order_id": ola_order_id,
            "tenant_id": tenant_id,
            "provider": "revolut",
            "provider_order_id": provider_order_id,
            "event_key": event_key,
            "event_type": event_type,
            "provider_state": expected_state.upper(),
            "amount_minor": provider_order.get("amount"),
            "currency": str(provider_order.get("currency", "")).upper(),
            "execution_authorized": False,
            "next_gate": "NEW_CHECKOUT_REQUIRED",
        },
        deduplicate=True,
    )
    result = {
        "status": terminal_status,
        "provider": "revolut",
        "event_id": event_key,
        "provider_event_type": event_type,
        "provider_order_id": provider_order_id,
        "order_id": ola_order_id,
        "payment": "CANCELLED" if expected_state == "cancelled" else "FAILED",
        "execution_authorized": False,
        "payment_evidence_id": evidence["id"],
        "next_gate": "NEW_CHECKOUT_REQUIRED",
    }
    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        event_row = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == event_key
        ).with_for_update())
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.id == ola_order_id,
            CheckoutOrder.tenant_id == tenant_id,
        ).with_for_update())
        if (
            event_row is None
            or order is None
            or order.provider_order_id != provider_order_id
            or order.payment_event_id != event_key
            or order.status != "PAYMENT_PROCESSING"
        ):
            raise HTTPException(503, detail="durable Revolut terminal event recovery state is unavailable")
        order.status = terminal_status
        order.payment_result_json = canonical_json(result)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ola_order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if control is not None:
            control.status = terminal_status
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ola_order_id,
            CheckoutExecutionJob.tenant_id == tenant_id,
        ))
        if job is not None and job.status == "QUEUED":
            job.status = "BLOCKED"
            job.error_code = "payment_order_terminal_before_execution"
            job.finished_at = int(time.time())
        event_row.status = "COMPLETED"
        event_row.result_json = canonical_json(result)
        db.commit()
    return result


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
    # Automatic capture may emit ORDER_AUTHORISED before ORDER_COMPLETED.
    # It is informational only: acknowledge it without a provider lookup or OLA state change.
    if event_type == "ORDER_AUTHORISED":
        return {"status": "IGNORED", "event_type": event_type}
    supported_events = {
        "ORDER_COMPLETED", "ORDER_PAYMENT_DECLINED", "ORDER_PAYMENT_FAILED",
        "ORDER_CANCELLED", "ORDER_FAILED",
    }
    if event_type not in supported_events:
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
    if provider_order.get("type") == "refund":
        return _process_revolut_refund_event(
            event_type=event_type,
            refund_order_id=provider_order_id,
            refund_order=provider_order,
        )
    if event_type in {"ORDER_PAYMENT_DECLINED", "ORDER_PAYMENT_FAILED"}:
        return {"status": "IGNORED", "event_type": event_type}

    metadata = provider_order.get("metadata")
    merchant_data = provider_order.get("merchant_order_data")
    has_ola_metadata = isinstance(metadata, dict) and any(
        key in metadata for key in ("tenant_id", "ola_order_id")
    )
    has_merchant_reference = (
        isinstance(merchant_data, dict)
        and isinstance(merchant_data.get("reference"), str)
        and bool(merchant_data["reference"].strip())
    )
    has_webhook_reference = (
        isinstance(raw_ext_ref, str) and bool(raw_ext_ref.strip())
    )
    # This Merchant account can serve other products. A fully unbound provider
    # order is unrelated and must not be written to an OLA tenant inbox. Partial
    # or malformed OLA binding still falls through to strict validation below.
    if not has_ola_metadata and not has_merchant_reference and not has_webhook_reference:
        return {"status": "IGNORED", "event_type": event_type}
    tenant_id = metadata.get("tenant_id") if isinstance(metadata, dict) else None
    ola_order_id = metadata.get("ola_order_id") if isinstance(metadata, dict) else None
    merchant_reference = merchant_data.get("reference") if isinstance(merchant_data, dict) else None
    try:
        tenant_id = str(uuid.UUID(tenant_id))
        ola_order_id = str(uuid.UUID(ola_order_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(409, detail="authoritative Revolut order has no valid OLA tenant binding") from exc
    if merchant_reference != ola_order_id:
        raise HTTPException(409, detail="Revolut merchant reference does not match OLA metadata")

    with tenant_context_scope(tenant_id):
        if event_type in {"ORDER_CANCELLED", "ORDER_FAILED"}:
            return _process_revolut_terminal_payment_event(
                event_type=event_type,
                provider_order_id=provider_order_id,
                ext_ref=ext_ref,
                invalid_ext_ref=invalid_ext_ref,
                provider_order=provider_order,
            )
        return _process_authoritative_revolut_payment(
            event_type=event_type,
            provider_order_id=provider_order_id,
            ext_ref=ext_ref,
            invalid_ext_ref=invalid_ext_ref,
            provider_order=provider_order,
        )


def reconcile_revolut_payment_order(
    provider_order_id: str,
    *,
    expected_ola_order_id: str | None = None,
) -> dict:
    """Reconcile a bound OLA payment from a fresh Merchant API order read, without a webhook."""
    try:
        normalized_provider_id = str(uuid.UUID(provider_order_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("invalid Revolut order ID") from exc
    provider_order = retrieve_revolut_order(normalized_provider_id)
    if not isinstance(provider_order, dict):
        raise RuntimeError("Revolut returned an invalid order during payment reconciliation")
    if provider_order.get("type") != "payment":
        return {"status": "IGNORED", "provider_order_id": normalized_provider_id}
    metadata = provider_order.get("metadata")
    merchant_data = provider_order.get("merchant_order_data")
    tenant_id = metadata.get("tenant_id") if isinstance(metadata, dict) else None
    ola_order_id = metadata.get("ola_order_id") if isinstance(metadata, dict) else None
    merchant_reference = merchant_data.get("reference") if isinstance(merchant_data, dict) else None
    try:
        tenant_id = str(uuid.UUID(tenant_id))
        ola_order_id = str(uuid.UUID(ola_order_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise RuntimeError("Revolut order has no valid OLA tenant binding") from exc
    if merchant_reference != ola_order_id:
        raise RuntimeError("Revolut merchant reference does not match OLA metadata")
    with tenant_context_scope(tenant_id):
        provider_state = provider_order.get("state")
        if provider_state in {"cancelled", "failed"}:
            with SessionLocal() as db:
                order = db.scalar(select(CheckoutOrder).where(
                    CheckoutOrder.payment_provider == "revolut",
                    CheckoutOrder.provider_order_id == normalized_provider_id,
                ))
                if order is None:
                    return {"status": "IGNORED", "provider_order_id": normalized_provider_id}
                if expected_ola_order_id is not None and order.id != expected_ola_order_id:
                    raise RuntimeError("Revolut provider order does not match the expected OLA checkout")
                ola_order_id = order.id
            return _process_revolut_terminal_payment_event(
                event_type="ORDER_CANCELLED" if provider_state == "cancelled" else "ORDER_FAILED",
                provider_order_id=normalized_provider_id,
                ext_ref=ola_order_id,
                invalid_ext_ref=False,
                provider_order=provider_order,
            )
        if provider_state != "completed":
            return {
                "status": "PAYMENT_NOT_COMPLETED",
                "provider_order_id": normalized_provider_id,
                "provider_state": provider_state,
            }

        with SessionLocal() as db:
            order = db.scalar(select(CheckoutOrder).where(
                CheckoutOrder.payment_provider == "revolut",
                CheckoutOrder.provider_order_id == normalized_provider_id,
            ))
            if order is None:
                return {"status": "IGNORED", "provider_order_id": normalized_provider_id}
            if expected_ola_order_id is not None and order.id != expected_ola_order_id:
                raise RuntimeError("Revolut provider order does not match the expected OLA checkout")
            ola_order_id = order.id

            # Validate the current original payment before consulting a cached webhook result.
            # A previous COMPLETED inbox row must never hide a partial/full refund that is
            # reflected in the provider's cumulative refunded_amount, including refunds
            # created outside the seven-day order-list backfill window.
            _validate_authoritative_order(
                order=order,
                provider_order_id=normalized_provider_id,
                ext_ref=order.id,
                provider_order=provider_order,
            )

        return _process_authoritative_revolut_payment(
            event_type="ORDER_COMPLETED",
            provider_order_id=normalized_provider_id,
            ext_ref=ola_order_id,
            invalid_ext_ref=False,
            provider_order=provider_order,
        )


def _process_authoritative_revolut_payment(
    *,
    event_type: str,
    provider_order_id: str,
    ext_ref: str | None,
    invalid_ext_ref: bool,
    provider_order: dict,
) -> dict:
    if event_type != "ORDER_COMPLETED":
        return {"status": "IGNORED", "event_type": event_type}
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

    # Validate today's provider state before returning any cached payment result.
    # A webhook retry can arrive after an older payment proof has been cached but
    # after Revolut has already reflected a later partial/full refund.
    with SessionLocal() as db:
        current_order = None
        if ext_ref is not None:
            current_order = db.get(CheckoutOrder, ext_ref)
        if current_order is None or current_order.payment_provider != "revolut":
            current_order = db.scalar(select(CheckoutOrder).where(
                CheckoutOrder.payment_provider == "revolut",
                CheckoutOrder.provider_order_id == provider_order_id,
            ))
        if current_order is not None and current_order.payment_provider == "revolut":
            if invalid_ext_ref or (ext_ref is not None and ext_ref != current_order.id):
                raise HTTPException(status_code=409, detail="Revolut external reference does not match the OLA order")
            _validate_authoritative_order(
                order=current_order,
                provider_order_id=provider_order_id,
                ext_ref=current_order.id,
                provider_order=provider_order,
            )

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
                tenant_id=tenant_id,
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
