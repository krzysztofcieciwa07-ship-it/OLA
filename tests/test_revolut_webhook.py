import hashlib
import hmac
import json
import time
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app import revolut_merchant
from app.database import SessionLocal
from app.models import (
    ApiKey, CheckoutOrder, CheckoutOrderControl, EvidenceRecord,
    RevolutEvent, Tenant,
)


SECRET = "wsk_test_revolut_ola_current"
OLD_SECRET = "wsk_test_revolut_ola_previous"


def _signed(payload: bytes, timestamp: str | None = None, secret: str = SECRET) -> tuple[str, str]:
    timestamp = timestamp or str(int(time.time() * 1000))
    message = b"v1." + timestamp.encode("ascii") + b"." + payload
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return timestamp, "v1=" + digest


def _seed_order(*, state: str = "CHECKOUT_CREATED") -> dict:
    tenant_id = str(uuid.uuid4())
    order_id = str(uuid.uuid4())
    provider_order_id = str(uuid.uuid4())
    task = "Test OLA paid order through Revolut Merchant API."
    request_hash = hashlib.sha256(task.encode("utf-8")).hexdigest()
    requester_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="revolut-webhook-test"))
        db.add(ApiKey(
            id=requester_id,
            tenant_id=tenant_id,
            key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            role="tenant",
        ))
        db.add(CheckoutOrder(
            id=order_id,
            tenant_id=tenant_id,
            idempotency_key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            request_hash=request_hash,
            task=task,
            status=state,
            payment_provider="revolut",
            provider_order_id=provider_order_id,
            provider_amount_minor=9900,
            provider_currency="EUR",
            checkout_url="https://checkout.revolut.com/test",
        ))
        db.add(CheckoutOrderControl(
            id=str(uuid.uuid4()),
            order_id=order_id,
            tenant_id=tenant_id,
            requester_id=requester_id,
            status="CHECKOUT_CREATED" if state == "CHECKOUT_CREATED" else state,
        ))
        db.commit()
    return {
        "tenant_id": tenant_id,
        "order_id": order_id,
        "provider_order_id": provider_order_id,
        "task": task,
        "request_hash": request_hash,
        "requester_id": requester_id,
    }


def _authoritative_order(seed: dict, **overrides) -> dict:
    order = {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": "completed",
        "capture_mode": "automatic",
        "amount": 9900,
        "currency": "EUR",
        "outstanding_amount": 0,
        "refunded_amount": 0,
        "checkout_url": "https://checkout.revolut.com/test",
        "merchant_order_data": {"reference": seed["order_id"]},
        "metadata": {
            "ola_order_id": seed["order_id"],
            "tenant_id": seed["tenant_id"],
            "request_hash": seed["request_hash"],
            "offer": "ola-execution-audit",
            "product": "OLA Execution Audit",
        },
    }
    order.update(overrides)
    return order


def _payload(seed: dict, *, event_type: str = "ORDER_COMPLETED", ext_ref: str | None = None) -> bytes:
    event = {
        "event": event_type,
        "order_id": seed["provider_order_id"],
        "merchant_order_ext_ref": ext_ref if ext_ref is not None else seed["order_id"],
    }
    return json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _enable_webhook_secrets(monkeypatch):
    monkeypatch.setenv("REVOLUT_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRET_PREVIOUS", raising=False)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRETS", raising=False)


def test_revolut_signature_accepts_valid_exact_raw_payload():
    payload = b'{ "event": "ORDER_COMPLETED", "order_id": "id" }'
    timestamp, signature = _signed(payload)
    assert revolut_merchant.verify_revolut_signature(
        payload, timestamp, signature, secrets=[SECRET]
    )


def test_revolut_signature_rejects_body_whitespace_change():
    payload = b'{"event":"ORDER_COMPLETED","order_id":"id"}'
    timestamp, signature = _signed(payload)
    changed = b'{ "event":"ORDER_COMPLETED","order_id":"id"}'
    assert not revolut_merchant.verify_revolut_signature(
        changed, timestamp, signature, secrets=[SECRET]
    )


@pytest.mark.parametrize("offset_ms", [-300_001, 300_001, -900_000, 900_000])
def test_revolut_signature_rejects_stale_or_future_timestamp(offset_ms):
    payload = b'{"event":"ORDER_COMPLETED"}'
    timestamp = str(int(time.time() * 1000) + offset_ms)
    _, signature = _signed(payload, timestamp)
    assert not revolut_merchant.verify_revolut_signature(
        payload, timestamp, signature, secrets=[SECRET]
    )


def test_revolut_signature_accepts_overlapping_rotation_signatures():
    payload = b'{"event":"ORDER_COMPLETED"}'
    timestamp = str(int(time.time() * 1000))
    _, current_sig = _signed(payload, timestamp, SECRET)
    _, old_sig = _signed(payload, timestamp, OLD_SECRET)
    assert revolut_merchant.verify_revolut_signature(
        payload,
        timestamp,
        current_sig + "," + old_sig,
        secrets=[SECRET, OLD_SECRET],
    )


def test_revolut_signature_rejects_unknown_or_missing_secret():
    payload = b'{"event":"ORDER_COMPLETED"}'
    timestamp, signature = _signed(payload)
    assert not revolut_merchant.verify_revolut_signature(
        payload, timestamp, signature, secrets=[]
    )
    assert not revolut_merchant.verify_revolut_signature(
        payload, timestamp, "v2=" + signature[3:], secrets=[SECRET]
    )


def test_revolut_webhook_ignores_non_completion_events_without_api_lookup(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    payload = _payload(seed, event_type="ORDER_AUTHORISED")
    timestamp, signature = _signed(payload)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _order_id: pytest.fail("ORDER_AUTHORISED must not be treated as paid"),
    )
    assert revolut_merchant.process_revolut_event(payload, timestamp, signature) == {
        "status": "IGNORED",
        "event_type": "ORDER_AUTHORISED",
    }


def test_revolut_webhook_requires_valid_signature_before_any_api_call(monkeypatch):
    seed = _seed_order()
    payload = _payload(seed)
    timestamp, _ = _signed(payload)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _order_id: pytest.fail("invalid webhook must not call Merchant API"),
    )
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, "v1=" + ("0" * 64))
    assert exc.value.status_code == 400


def test_revolut_webhook_re_fetches_authoritative_order_and_queues_human_review(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    calls = []
    authoritative = _authoritative_order(seed)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: calls.append(provider_id) or authoritative,
    )

    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert calls == [seed["provider_order_id"]]
    assert result["status"] == "PAID_PENDING_REVIEW"
    assert result["provider"] == "revolut"
    assert result["payment"] == "CONFIRMED"
    assert result["ola_status"] == "NOT_STARTED"
    assert result["execution_authorized"] is False
    assert result["next_gate"] == "HUMAN_REVIEW"

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == result["event_id"]
        ))
        evidence = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_confirmed",
        )).all()

    assert order.status == "PAID_PENDING_REVIEW"
    assert order.payment_provider == "revolut"
    assert order.payment_event_id == result["event_id"]
    assert control.status == "PAID_PENDING_REVIEW"
    assert control.payment_evidence_id == result["payment_evidence_id"]
    assert event.status == "COMPLETED"
    assert len(evidence) == 1
    payment_proof = json.loads(evidence[0].payload_json)
    assert payment_proof["execution_authorized"] is False
    assert payment_proof["revolut_order_id"] == seed["provider_order_id"]


def test_revolut_duplicate_delivery_is_idempotent_after_payment_and_execution_state_changes(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed),
    )
    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    first = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    # Model a later legitimate state transition after Human Gate/execution.
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.status = "EXECUTED_REVIEW_REQUIRED"
        db.commit()

    second = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert second == first
    with SessionLocal() as db:
        proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_confirmed",
        )).all()
    assert len(proofs) == 1


def test_revolut_webhook_rejects_order_amount_mismatch(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, amount=9800),
    )
    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert exc.value.status_code == 409


def test_revolut_webhook_rejects_authorised_but_not_completed_order(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, state="authorised"),
    )
    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert exc.value.status_code == 503


def test_revolut_webhook_rejects_wrong_external_reference(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed),
    )
    payload = _payload(seed, ext_ref=str(uuid.uuid4()))
    timestamp, signature = _signed(payload)
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert exc.value.status_code == 409


def test_revolut_webhook_rejects_wrong_tenant_or_request_hash_binding(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    bad_metadata = dict(_authoritative_order(seed)["metadata"])
    bad_metadata["tenant_id"] = str(uuid.uuid4())
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, metadata=bad_metadata),
    )
    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert exc.value.status_code == 409


def test_revolut_webhook_recovers_provider_create_response_lost_before_local_persist(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="CREATING")
    # Simulate the provider returning a valid completed order while OLA did not persist its ID.
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.provider_order_id = None
        order.checkout_url = None
        db.commit()
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed),
    )
    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
    assert result["status"] == "PAID_PENDING_REVIEW"
    assert order.provider_order_id == seed["provider_order_id"]
    assert order.status == "PAID_PENDING_REVIEW"


def test_revolut_webhook_does_not_accept_refunds_as_original_paid_checkout(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, refunded_amount=500),
    )
    payload = _payload(seed)
    timestamp, signature = _signed(payload)
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert exc.value.status_code == 409
