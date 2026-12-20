import hashlib
import hmac
import json
import time
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, select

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


def _enable_webhook_secrets(monkeypatch, *, stub_discovery: bool = True):
    # This module uses one SQLite database across tests. The production reconciler
    # is intentionally global per DB, so clear prior test inbox work before each
    # scenario and let that scenario create only the rows it expects to reconcile.
    with SessionLocal() as db:
        db.execute(delete(RevolutEvent).where(
            RevolutEvent.status.in_(("PENDING", "PROCESSING"))
        ))
        db.commit()

    monkeypatch.setenv("REVOLUT_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRET_PREVIOUS", raising=False)
    monkeypatch.delenv("REVOLUT_WEBHOOK_SECRETS", raising=False)
    if stub_discovery:
        # Inbox state tests stay independent of the order-list discovery integration.
        monkeypatch.setattr(
            revolut_merchant,
            "_discover_missing_revolut_refunds",
            lambda **kwargs: {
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
            },
        )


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


def test_revolut_declined_payment_attempt_keeps_order_retryable(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    # Revolut's order lifecycle returns a failed payment attempt to the pending
    # order state so the customer can start another payment session on the same order.
    pending_order = _authoritative_order(
        seed,
        state="pending",
        outstanding_amount=9900,
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: pending_order,
    )

    payload = _payload(seed, event_type="ORDER_PAYMENT_DECLINED")
    timestamp, signature = _signed(payload)
    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert result == {"status": "IGNORED", "event_type": "ORDER_PAYMENT_DECLINED"}
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        terminal_evidence = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_terminal",
        )).all()
    assert order.status == "CHECKOUT_CREATED"
    assert control.status == "CHECKOUT_CREATED"
    assert terminal_evidence == []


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



def _refund_payload(refund_order_id: str, *, event_type: str = "ORDER_COMPLETED") -> bytes:
    return json.dumps({
        "event": event_type,
        "order_id": refund_order_id,
    }, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@pytest.mark.parametrize(
    ("refund_amount", "provider_refunded_amount", "expected_status"),
    [
        (500, 500, "PARTIALLY_REFUNDED"),
        (9900, 9900, "REFUNDED"),
    ],
)
def test_revolut_completed_refund_updates_original_order_and_is_idempotent(
    monkeypatch, refund_amount, provider_refunded_amount, expected_status,
):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    refund_order_id = str(uuid.uuid4())
    original = _authoritative_order(seed, refunded_amount=provider_refunded_amount)
    refund_order = {
        "id": refund_order_id,
        "type": "refund",
        "state": "completed",
        "related_order_id": seed["provider_order_id"],
        "amount": refund_amount,
        "currency": "EUR",
        "metadata": {
            "ola_order_id": seed["order_id"],
            "tenant_id": seed["tenant_id"],
            "request_hash": seed["request_hash"],
        },
    }

    def retrieve(order_id):
        if order_id == refund_order_id:
            return refund_order
        if order_id == seed["provider_order_id"]:
            return original
        pytest.fail(f"unexpected Revolut order lookup: {order_id}")

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    payload = _refund_payload(refund_order_id)
    timestamp, signature = _signed(payload)

    first = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    second = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert first == second
    assert first["status"] == expected_status
    assert first["payment"] == expected_status
    assert first["execution_authorized"] is False
    assert first["refund_amount_minor"] == refund_amount
    assert first["refunded_amount_minor"] == provider_refunded_amount

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        refund_event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == first["event_id"]
        ))
        evidence = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.refund_completed",
        )).all()

    assert order.status == expected_status
    assert control.status == expected_status
    assert refund_event.status == "COMPLETED"
    assert len(evidence) == 1
    proof = json.loads(evidence[0].payload_json)
    assert proof["refund_revolut_order_id"] == refund_order_id
    assert proof["original_revolut_order_id"] == seed["provider_order_id"]
    assert proof["execution_authorized"] is False


def test_duplicate_refund_finalizer_does_not_overwrite_newer_locked_result(monkeypatch):
    from app.models import CheckoutOrderControl

    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    event_key = f"revolut:{refund_order_id}:REFUND_FINAL"
    refund_order = {
        "id": refund_order_id,
        "type": "refund",
        "state": "completed",
        "related_order_id": seed["provider_order_id"],
        "amount": 500,
        "currency": "EUR",
    }
    # This worker performs its provider read before another duplicate delivery wins
    # the final DB transaction. Its provider snapshot is deliberately older.
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, refunded_amount=500),
    )
    cached_result = {
        "status": "REFUNDED",
        "provider": "revolut",
        "event_id": event_key,
        "refund_order_id": refund_order_id,
        "provider_order_id": seed["provider_order_id"],
        "order_id": seed["order_id"],
        "refund_status": "COMPLETED",
        "refund_amount_minor": 500,
        "refunded_amount_minor": 9900,
        "payment": "REFUNDED",
        "execution_authorized": False,
        "next_gate": "MANUAL_RECONCILIATION",
    }
    original_begin = revolut_merchant.begin_write_transaction
    raced = {"done": False}

    def simulate_other_finalizer(db, *, tenant_id=None):
        if not raced["done"]:
            raced["done"] = True
            with SessionLocal() as concurrent_db:
                event_row = concurrent_db.scalar(select(RevolutEvent).where(
                    RevolutEvent.event_key == event_key
                ))
                order = concurrent_db.get(CheckoutOrder, seed["order_id"])
                control = concurrent_db.scalar(select(CheckoutOrderControl).where(
                    CheckoutOrderControl.order_id == seed["order_id"]
                ))
                assert event_row is not None and order is not None
                event_row.status = "COMPLETED"
                event_row.result_json = json.dumps(cached_result, sort_keys=True)
                order.status = "REFUNDED"
                order.payment_result_json = json.dumps(cached_result, sort_keys=True)
                if control is not None:
                    control.status = "REFUNDED"
                concurrent_db.commit()
        return original_begin(db, tenant_id=tenant_id)

    monkeypatch.setattr(
        revolut_merchant,
        "begin_write_transaction",
        simulate_other_finalizer,
    )
    result = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_COMPLETED",
        refund_order_id=refund_order_id,
        refund_order=refund_order,
    )

    assert raced["done"] is True
    assert result == cached_result
    with SessionLocal() as db:
        event_row = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == event_key
        ))
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert event_row.status == "COMPLETED"
    assert json.loads(event_row.result_json) == cached_result
    assert order.status == "REFUNDED"
    assert control.status == "REFUNDED"


def test_revolut_failed_refund_does_not_mark_original_payment_refunded(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    refund_order_id = str(uuid.uuid4())
    original = _authoritative_order(seed, refunded_amount=0)
    refund_order = {
        "id": refund_order_id,
        "type": "refund",
        "state": "failed",
        "related_order_id": seed["provider_order_id"],
        "amount": 500,
        "currency": "EUR",
        "payments": [{"decline_reason": "technical_error"}],
    }

    def retrieve(order_id):
        return refund_order if order_id == refund_order_id else original

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    payload = _refund_payload(refund_order_id, event_type="ORDER_PAYMENT_FAILED")
    timestamp, signature = _signed(payload)
    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert result["refund_status"] == "FAILED"
    assert result["status"] == "CHECKOUT_CREATED"
    assert result["payment"] == "CONFIRMED"
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        evidence = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.refund_failed",
        )).all()
    assert order.status == "CHECKOUT_CREATED"
    assert control.status == "CHECKOUT_CREATED"
    assert len(evidence) == 1


def test_revolut_refund_uses_authoritative_final_state_not_webhook_arrival_order(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    refund_order_id = str(uuid.uuid4())
    original = _authoritative_order(seed, refunded_amount=9900)
    # The failure notification is delayed, but the canonical refund order is already completed.
    refund_order = {
        "id": refund_order_id,
        "type": "refund",
        "state": "completed",
        "related_order_id": seed["provider_order_id"],
        "amount": 9900,
        "currency": "EUR",
    }
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: refund_order if order_id == refund_order_id else original,
    )
    payload = _refund_payload(refund_order_id, event_type="ORDER_PAYMENT_FAILED")
    timestamp, signature = _signed(payload)

    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert result["refund_status"] == "COMPLETED"
    assert result["status"] == "REFUNDED"


def test_revolut_payment_revalidation_rejects_partial_or_full_refund(monkeypatch):
    from app.revolut_merchant import RevolutPaymentStateError

    seed = _seed_order()
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _order_id: _authoritative_order(seed, refunded_amount=250),
    )

    with pytest.raises(RevolutPaymentStateError) as exc:
        revolut_merchant.assert_revolut_payment_current(order)
    assert exc.value.code == 409
    assert exc.value.terminal_status == "PARTIALLY_REFUNDED"


def test_revolut_payment_revalidation_requires_live_authoritative_order(monkeypatch):
    seed = _seed_order()
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
    calls = []
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: calls.append(order_id) or _authoritative_order(seed),
    )

    actual = revolut_merchant.assert_revolut_payment_current(order)
    assert calls == [seed["provider_order_id"]]
    assert actual["refunded_amount"] == 0



def test_revolut_pending_refund_is_persisted_and_reconciled_to_final_state(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    refund_order_id = str(uuid.uuid4())
    current = {
        "refund": {
            "id": refund_order_id,
            "type": "refund",
            "state": "completed",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative_order(seed),
    }

    def retrieve(order_id):
        if order_id == refund_order_id:
            return current["refund"]
        if order_id == seed["provider_order_id"]:
            return current["original"]
        pytest.fail(f"unexpected Revolut order lookup: {order_id}")

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    payload = _refund_payload(refund_order_id)
    timestamp, signature = _signed(payload)
    pending = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert pending["status"] == "REFUND_PENDING"
    assert pending["manual_reconciliation_required"] is False
    assert pending["provider_reflection_pending"] is True
    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == pending["event_id"]))
        order = db.get(CheckoutOrder, seed["order_id"])
    assert inbox.status == "PENDING"
    assert order.status == "REFUND_PENDING"
    assert order.payment_result_json is not None
    assert json.loads(order.payment_result_json)["execution_authorized"] is False

    current["refund"] = {
        **current["refund"],
        "state": "completed",
    }
    current["original"] = _authoritative_order(seed, refunded_amount=500)
    reconciled = revolut_merchant.reconcile_pending_revolut_refunds(limit=10)
    assert reconciled["checked"] == 1
    assert reconciled["pending"] == 0
    assert reconciled["finalized"] == 1
    assert reconciled["retry_required"] == 0
    result = reconciled["results"][0]
    assert result["status"] == "PARTIALLY_REFUNDED"
    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == pending["event_id"]))
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert inbox.status == "COMPLETED"
    assert order.status == "PARTIALLY_REFUNDED"
    assert control.status == "PARTIALLY_REFUNDED"


def test_revolut_pending_refund_is_flagged_after_48_hour_window(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    refund_order_id = str(uuid.uuid4())
    refund_order = {
        "id": refund_order_id,
        "type": "refund",
        "state": "processing",
        "related_order_id": seed["provider_order_id"],
        "amount": 500,
        "currency": "EUR",
    }
    original = _authoritative_order(seed)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: refund_order if order_id == refund_order_id else original,
    )
    payload = _refund_payload(refund_order_id)
    timestamp, signature = _signed(payload)
    pending = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == pending["event_id"]))
        stored = json.loads(inbox.result_json)
        stored["first_seen_at"] = int(time.time()) - 172801
        inbox.result_json = json.dumps(stored)
        db.commit()

    checked = revolut_merchant.reconcile_pending_revolut_refunds(now=int(time.time()))
    assert checked["pending"] >= 1
    pending_result = next(
        item for item in checked["results"]
        if item.get("event_id") == pending["event_id"]
    )
    assert pending_result["manual_reconciliation_required"] is True



def test_revolut_failed_pending_refund_restores_previous_payment_state(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    with SessionLocal() as db:
        initial_order = db.get(CheckoutOrder, seed["order_id"])
        previous_payment_json = initial_order.payment_result_json
    refund_order_id = str(uuid.uuid4())
    current = {
        "refund": {
            "id": refund_order_id,
            "type": "refund",
            "state": "processing",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative_order(seed),
    }

    def retrieve(order_id):
        return current["refund"] if order_id == refund_order_id else current["original"]

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    payload = _refund_payload(refund_order_id)
    timestamp, signature = _signed(payload)
    pending = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert pending["status"] == "REFUND_PENDING"

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        assert order.status == "REFUND_PENDING"
        assert control.status == "REFUND_PENDING"

    current["refund"] = {**current["refund"], "state": "failed"}
    reconciled = revolut_merchant.reconcile_pending_revolut_refunds()
    assert reconciled["finalized"] >= 1
    refund_result = next(
        item for item in reconciled["results"]
        if item.get("event_id") == pending["event_id"]
    )
    assert refund_result["refund_status"] == "FAILED"
    assert refund_result["status"] == "CHECKOUT_CREATED"

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert order.status == "CHECKOUT_CREATED"
    assert control.status == "CHECKOUT_CREATED"
    assert order.payment_result_json == previous_payment_json






def test_terminal_refund_processing_claim_is_durable_and_recoverable(monkeypatch):
    from app.revolut_merchant import RevolutPaymentStateError

    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    current = {
        "refund": {
            "id": refund_order_id,
            "type": "refund",
            "state": "failed",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative_order(seed),
    }
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: current["refund"] if order_id == refund_order_id else current["original"],
    )
    real_append = revolut_merchant.append_evidence_atomic

    def simulate_interrupted_finalization(*args, **kwargs):
        raise RuntimeError("simulated failure after durable PROCESSING claim")

    monkeypatch.setattr(
        revolut_merchant, "append_evidence_atomic", simulate_interrupted_finalization
    )
    payload = _refund_payload(refund_order_id, event_type="ORDER_PAYMENT_FAILED")
    timestamp, signature = _signed(payload)
    with pytest.raises(RuntimeError, match="simulated failure"):
        revolut_merchant.process_revolut_event(payload, timestamp, signature)

    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_order_id}:REFUND_FINAL"
        ))
        order = db.get(CheckoutOrder, seed["order_id"])
        processing = json.loads(inbox.result_json)
    assert inbox.status == "PROCESSING"
    assert processing["provider_order_id"] == seed["provider_order_id"]
    assert processing["order_id"] == seed["order_id"]

    with pytest.raises(RevolutPaymentStateError) as exc:
        revolut_merchant.assert_revolut_payment_current(order)
    assert exc.value.terminal_status == "REFUND_PENDING"

    monkeypatch.setattr(revolut_merchant, "append_evidence_atomic", real_append)
    reconciled = revolut_merchant.reconcile_pending_revolut_refunds()
    refund_result = next(
        item for item in reconciled["results"]
        if item.get("event_id") == f"revolut:{refund_order_id}:REFUND_FINAL"
    )
    assert refund_result["refund_status"] == "FAILED"
    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_order_id}:REFUND_FINAL"
        ))
        restored = db.get(CheckoutOrder, seed["order_id"])
    assert inbox.status == "COMPLETED"
    assert restored.status == "PAID_PENDING_REVIEW"


def test_terminal_refund_claim_stores_correlation_before_evidence_append(monkeypatch):
    from app.revolut_merchant import RevolutPaymentStateError

    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    current = {
        "refund": {
            "id": refund_order_id,
            "type": "refund",
            "state": "failed",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative_order(seed),
    }
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: current["refund"] if order_id == refund_order_id else current["original"],
    )
    real_append = revolut_merchant.append_evidence_atomic

    def simulate_interrupted_finalization(*args, **kwargs):
        raise RuntimeError("simulated failure after PROCESSING claim")

    monkeypatch.setattr(
        revolut_merchant, "append_evidence_atomic", simulate_interrupted_finalization
    )
    payload = _refund_payload(refund_order_id, event_type="ORDER_PAYMENT_FAILED")
    timestamp, signature = _signed(payload)
    with pytest.raises(RuntimeError, match="PROCESSING claim"):
        revolut_merchant.process_revolut_event(payload, timestamp, signature)

    event_key = f"revolut:{refund_order_id}:REFUND_FINAL"
    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
        order = db.get(CheckoutOrder, seed["order_id"])
        processing = json.loads(inbox.result_json)
    assert inbox.status == "PROCESSING"
    assert processing["provider_order_id"] == seed["provider_order_id"]
    assert processing["order_id"] == seed["order_id"]

    with pytest.raises(RevolutPaymentStateError) as exc:
        revolut_merchant.assert_revolut_payment_current(order)
    assert exc.value.terminal_status == "REFUND_PENDING"

    monkeypatch.setattr(revolut_merchant, "append_evidence_atomic", real_append)
    reconciled = revolut_merchant.reconcile_pending_revolut_refunds()
    refund_result = next(
        item for item in reconciled["results"] if item.get("event_id") == event_key
    )
    assert refund_result["refund_status"] == "FAILED"
    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(RevolutEvent.event_key == event_key))
        restored = db.get(CheckoutOrder, seed["order_id"])
    assert inbox.status == "COMPLETED"
    assert restored.status == "PAID_PENDING_REVIEW"


def test_reconciliation_recovers_refund_in_processing_state(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    current = {
        "refund": {
            "id": refund_order_id,
            "type": "refund",
            "state": "processing",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative_order(seed),
    }

    def retrieve(order_id):
        return current["refund"] if order_id == refund_order_id else current["original"]

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    payload = _refund_payload(refund_order_id)
    timestamp, signature = _signed(payload)
    pending = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert pending["status"] == "REFUND_PENDING"

    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == pending["event_id"]
        ))
        inbox.status = "PROCESSING"
        db.commit()

    current["refund"] = {**current["refund"], "state": "failed"}
    reconciled = revolut_merchant.reconcile_pending_revolut_refunds()
    refund_result = next(
        item for item in reconciled["results"]
        if item.get("event_id") == pending["event_id"]
    )
    assert refund_result["refund_status"] == "FAILED"
    assert reconciled["finalized"] >= 1
    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == pending["event_id"]
        ))
        order = db.get(CheckoutOrder, seed["order_id"])
    assert inbox.status == "COMPLETED"
    assert order.status == "PAID_PENDING_REVIEW"


def test_multiple_pending_refunds_keep_order_fenced_until_all_finalize(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    # This module uses one SQLite database per pytest process; remove leftover
    # non-terminal refund inbox fixtures so this test exercises only its own pair.
    with SessionLocal() as db:
        db.execute(delete(RevolutEvent).where(
            RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
            RevolutEvent.status.in_(("PENDING", "PROCESSING")),
        ))
        db.commit()
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_ids = [str(uuid.uuid4()), str(uuid.uuid4())]
    current = {
        "refunds": {
            refund_id: {
                "id": refund_id,
                "type": "refund",
                "state": "processing",
                "related_order_id": seed["provider_order_id"],
                "amount": 500,
                "currency": "EUR",
            }
            for refund_id in refund_ids
        },
        "original": _authoritative_order(seed),
    }

    def retrieve(order_id):
        if order_id in current["refunds"]:
            return current["refunds"][order_id]
        if order_id == seed["provider_order_id"]:
            return current["original"]
        pytest.fail(f"unexpected Revolut order lookup: {order_id}")

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    pending_events = {}
    for refund_id in refund_ids:
        payload = _refund_payload(refund_id)
        timestamp, signature = _signed(payload)
        pending = revolut_merchant.process_revolut_event(payload, timestamp, signature)
        assert pending["status"] == "REFUND_PENDING"
        pending_events[refund_id] = pending["event_id"]

    with SessionLocal() as db:
        second_event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == pending_events[refund_ids[1]]
        ))
        second_snapshot = json.loads(second_event.result_json)
    assert second_snapshot["previous_order_status"] == "PAID_PENDING_REVIEW"

    current["refunds"][refund_ids[0]] = {
        **current["refunds"][refund_ids[0]], "state": "failed"
    }
    first_reconciliation = revolut_merchant.reconcile_pending_revolut_refunds()
    first_result = next(
        item for item in first_reconciliation["results"]
        if item.get("event_id") == pending_events[refund_ids[0]]
    )
    assert first_result["refund_status"] == "FAILED"
    assert first_result["status"] == "REFUND_PENDING"
    with SessionLocal() as db:
        still_pending = db.get(CheckoutOrder, seed["order_id"])
    assert still_pending.status == "REFUND_PENDING"

    current["refunds"][refund_ids[1]] = {
        **current["refunds"][refund_ids[1]], "state": "failed"
    }
    final_reconciliation = revolut_merchant.reconcile_pending_revolut_refunds()
    second_result = next(
        item for item in final_reconciliation["results"]
        if item.get("event_id") == pending_events[refund_ids[1]]
    )
    assert second_result["refund_status"] == "FAILED"
    assert second_result["status"] == "PAID_PENDING_REVIEW"
    with SessionLocal() as db:
        restored = db.get(CheckoutOrder, seed["order_id"])
        restored_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert restored.status == "PAID_PENDING_REVIEW"
    assert restored_control.status == "PAID_PENDING_REVIEW"


@pytest.mark.parametrize("inbox_status", ["PENDING", "PROCESSING"])
def test_revolut_pending_refund_blocks_payment_revalidation_even_before_refunded_amount_changes(
    monkeypatch, inbox_status
):
    from app.revolut_merchant import RevolutPaymentStateError

    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order()
    refund_order_id = str(uuid.uuid4())
    current = {
        "refund": {
            "id": refund_order_id,
            "type": "refund",
            "state": "processing",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative_order(seed, refunded_amount=0),
    }
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: current["refund"] if order_id == refund_order_id else current["original"],
    )
    payload = _refund_payload(refund_order_id)
    timestamp, signature = _signed(payload)
    pending = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert pending["status"] == "REFUND_PENDING"

    with SessionLocal() as db:
        inbox = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == pending["event_id"]
        ))
        inbox.status = inbox_status
        db.commit()
    # Read the order after the commit so its ORM attributes are not expired.
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
    with pytest.raises(RevolutPaymentStateError) as exc:
        revolut_merchant.assert_revolut_payment_current(order)
    assert exc.value.code == 503
    assert exc.value.terminal_status == "REFUND_PENDING"


def test_revolut_payment_success_reports_pending_refund_and_blocks_execution(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app

    seed = _seed_order(state="REFUND_PENDING")
    response = TestClient(app).get(
        "/revolut/payment-success",
        params={"order_id": seed["order_id"]},
    )

    assert response.status_code == 200, response.text
    assert response.json() == {
        "status": "REFUND_PENDING",
        "payment": "REFUND_PENDING",
        "execution": "BLOCKED",
        "execution_authorized": False,
        "next_gate": "REFUND_RECONCILIATION",
    }


@pytest.mark.parametrize(
    ("refund_state", "expected_payment"),
    [
        ("REFUND_PENDING", "REFUND_PENDING"),
        ("PARTIALLY_REFUNDED", "PARTIALLY_REFUNDED"),
        ("REFUNDED", "REFUNDED"),
    ],
)
def test_revolut_checkout_idempotent_retry_preserves_refund_state(
    monkeypatch, refund_state, expected_payment
):
    from fastapi.testclient import TestClient
    from app import main as main_module

    seed = _seed_order(state=refund_state)
    idempotency_key = "refund-retry-12345"
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.idempotency_key_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        order.payment_result_json = json.dumps({
            "status": refund_state,
            "payment": refund_state,
            "execution_authorized": False,
        })
        db.commit()

    monkeypatch.setattr(
        main_module, "identity_from_key",
        lambda _api_key, **kwargs: (seed["tenant_id"], seed["requester_id"]),
    )
    monkeypatch.setattr(main_module, "validate_revolut_configuration", lambda: (9900, "EUR"))
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")

    response = TestClient(main_module.app).post(
        "/revolut/checkout",
        headers={"X-API-Key": "test-key", "Idempotency-Key": idempotency_key},
        json={"task": seed["task"]},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == refund_state
    assert body["payment"] == expected_payment
    expected_gate = (
        "REFUND_RECONCILIATION" if refund_state == "REFUND_PENDING"
        else "MANUAL_RECONCILIATION"
    )
    assert body["next_gate"] == expected_gate
    assert body["execution_authorized"] is False
    assert body["payment_result"]["execution_authorized"] is False


def test_revolut_order_list_discovery_splits_saturated_time_windows(monkeypatch):
    from datetime import datetime, timezone
    from urllib.parse import parse_qs
    from app.revolut_merchant import _list_revolut_orders_window

    calls = []

    def fake_api_request(method, path, payload=None, *, query=""):
        assert method == "GET"
        assert path == "/api/orders"
        params = parse_qs(query)
        assert json.loads(params["state"][0]) == [
            "pending", "processing", "authorised", "completed",
            "declined", "cancelled", "failed",
        ]
        start = datetime.fromisoformat(params["from"][0].replace("Z", "+00:00"))
        end = datetime.fromisoformat(params["to"][0].replace("Z", "+00:00"))
        width_ms = int((end - start).total_seconds() * 1000)
        calls.append((start, end))
        if width_ms > 10_001:
            # A full page means the time window must be split, never truncated.
            return {"orders": [{"id": str(uuid.uuid4())} for _ in range(100)]}
        order_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{start.isoformat()}:{end.isoformat()}"))
        return {"orders": [{"id": order_id, "type": "refund"}]}

    monkeypatch.setattr(revolut_merchant, "_api_request", fake_api_request)
    budget = {"requests": 0, "max_requests": 16}
    orders = _list_revolut_orders_window(0, 40_000, budget=budget)

    assert len(orders) == 4
    assert len({item["id"] for item in orders}) == 4
    assert budget["requests"] == 7
    assert len(calls) == 7


def test_revolut_order_list_discovery_preserves_recent_results_when_budget_exhausts(monkeypatch):
    from app.revolut_merchant import _list_revolut_orders_window

    calls = []

    def fake_api_request(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            return {"orders": [{"id": str(uuid.uuid4())} for _ in range(100)]}
        return {"orders": [{"id": str(uuid.uuid4()), "state": "completed"}]}

    monkeypatch.setattr(revolut_merchant, "_api_request", fake_api_request)
    budget = {"requests": 0, "max_requests": 2}

    orders = _list_revolut_orders_window(1_000, 40_000, budget=budget)

    assert len(orders) == 1
    assert len(calls) == 2
    assert budget["scan_complete"] is False
    assert "REQUEST_BUDGET_EXHAUSTED" in budget["scan_error_codes"]


def test_revolut_order_list_discovery_backfills_refund_without_webhook(monkeypatch):
    _enable_webhook_secrets(monkeypatch, stub_discovery=False)
    now = int(time.time())
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 3600))
    refund_summary = {
        "id": refund_order_id,
        "type": "refund",
        "state": "completed",
        "created_at": created_at,
        "related_order_id": seed["provider_order_id"],
    }
    refund_detail = {
        **refund_summary,
        "amount": 400,
        "currency": "EUR",
    }
    original = _authoritative_order(seed, refunded_amount=400)

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [refund_summary]},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: refund_detail if order_id == refund_order_id else original,
    )

    discovery = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )

    assert discovery["scan_complete"] is True
    assert discovery["refund_candidates"] == 1
    assert discovery["discovered"] == 1
    assert discovery["results"][0]["refund_status"] == "COMPLETED"
    assert discovery["results"][0]["status"] == "PARTIALLY_REFUNDED"
    with SessionLocal() as db:
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_order_id}:REFUND_FINAL"
        ))
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert event is not None and event.status == "COMPLETED"
    assert order.status == "PARTIALLY_REFUNDED"
    assert control.status == "PARTIALLY_REFUNDED"
    payment = json.loads(order.payment_result_json)
    assert payment["execution_authorized"] is False
    assert payment["payment"] == "PARTIALLY_REFUNDED"


def test_revolut_order_list_discovery_uses_provider_created_at_for_overdue_pending_refund(monkeypatch):
    _enable_webhook_secrets(monkeypatch, stub_discovery=False)
    now = int(time.time())
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 49 * 3600))
    refund_summary = {
        "id": refund_order_id,
        "type": "refund",
        "state": "processing",
        "created_at": created_at,
        "related_order_id": seed["provider_order_id"],
    }
    refund_detail = {**refund_summary, "amount": 400, "currency": "EUR"}
    original = _authoritative_order(seed, refunded_amount=0)

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [refund_summary]},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: refund_detail if order_id == refund_order_id else original,
    )

    discovery = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )

    assert discovery["discovered"] == 1
    pending_result = discovery["results"][0]
    assert pending_result["status"] == "REFUND_PENDING"
    assert pending_result["manual_reconciliation_required"] is True
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == pending_result["event_id"]
        ))
    assert order.status == "REFUND_PENDING"
    assert event.status == "PENDING"
    stored = json.loads(event.result_json)
    assert stored["first_seen_at"] == now - 49 * 3600
    assert stored["manual_reconciliation_required"] is True



def test_revolut_order_list_discovery_fails_closed_when_minimum_window_is_saturated(monkeypatch):
    from app.revolut_merchant import _list_revolut_orders_window

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda *args, **kwargs: {"orders": [{"id": str(uuid.uuid4())} for _ in range(100)]},
    )
    budget = {"requests": 0, "max_requests": 16}

    orders = _list_revolut_orders_window(1_000, 2_000, budget=budget)

    assert len(orders) == 100
    assert budget["requests"] == 1
    assert budget["scan_complete"] is False
    assert "SATURATED_MINIMUM_TIME_WINDOW" in budget["scan_error_codes"]


def test_revolut_checkout_does_not_regress_paid_state_when_webhook_wins_create_race(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main as main_module

    seed = _seed_order(state="CREATING")
    # Keep the tenant and API identity fixture, but let the checkout endpoint
    # create the reservation so this exercises the created_now=True path.
    with SessionLocal() as db:
        old_order = db.get(CheckoutOrder, seed["order_id"])
        old_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        db.delete(old_control)
        db.delete(old_order)
        db.commit()

    created = {
        "provider_order_id": seed["provider_order_id"],
        "checkout_url": "https://checkout.revolut.com/test",
        "amount_minor": 9900,
        "currency": "EUR",
    }

    monkeypatch.setattr(
        main_module,
        "identity_from_key",
        lambda _api_key, **kwargs: (seed["tenant_id"], seed["requester_id"]),
    )
    monkeypatch.setattr(main_module, "validate_revolut_configuration", lambda: (9900, "EUR"))

    def create_order(**kwargs):
        # Simulate the signed ORDER_COMPLETED webhook completing while the
        # checkout handler is still returning from the Merchant create request.
        provider_order = _authoritative_order(seed)
        provider_order["merchant_order_data"] = {"reference": kwargs["order_id"]}
        provider_order["metadata"].update({
            "ola_order_id": kwargs["order_id"],
            "tenant_id": kwargs["tenant_id"],
            "request_hash": kwargs["request_hash"],
        })
        result = revolut_merchant._process_authoritative_revolut_payment(
            event_type="ORDER_COMPLETED",
            provider_order_id=seed["provider_order_id"],
            ext_ref=kwargs["order_id"],
            invalid_ext_ref=False,
            provider_order=provider_order,
        )
        assert result["status"] == "PAID_PENDING_REVIEW"
        return created

    monkeypatch.setattr(main_module, "create_revolut_order", create_order)
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")

    response = TestClient(main_module.app).post(
        "/revolut/checkout",
        headers={
            "X-API-Key": "test-key",
            "Idempotency-Key": "webhook-race-12345",
        },
        json={"task": seed["task"]},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "PAID_PENDING_REVIEW"
    assert body["payment"] == "CONFIRMED"
    assert body["execution_authorized"] is False
    assert "checkout_url" not in body
    order_id = body["order_id"]
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, order_id)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id
        ))
        checkout_proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.checkout_created",
        )).all()
        payment_proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_confirmed",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert control.status == "PAID_PENDING_REVIEW"
    assert len(checkout_proofs) == 1
    assert len(payment_proofs) == 1
    assert checkout_proofs[0].seq < payment_proofs[0].seq


def test_revolut_order_list_discovery_backfills_completed_payment_without_webhook(monkeypatch):
    now = int(time.time())
    seed = _seed_order(state="CHECKOUT_CREATED")
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 300))
    payment_summary = {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": "completed",
        "created_at": created_at,
    }
    payment_detail = _authoritative_order(seed)

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [payment_summary]},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: payment_detail if order_id == seed["provider_order_id"] else pytest.fail(
            f"unexpected provider order lookup: {order_id}"
        ),
    )

    discovery = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )

    assert discovery["scan_complete"] is True
    assert discovery["payment_candidates"] == 1
    assert discovery["refund_candidates"] == 0
    assert discovery["discovered_payments"] == 1
    assert discovery["discovered_refunds"] == 0
    payment_result = discovery["results"][0]
    assert payment_result["status"] == "PAID_PENDING_REVIEW"
    assert payment_result["payment"] == "CONFIRMED"
    assert payment_result["execution_authorized"] is False
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        inbox = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{seed['provider_order_id']}:ORDER_COMPLETED"
        ))
        payment_proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_confirmed",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert control.status == "PAID_PENDING_REVIEW"
    assert inbox is not None and inbox.status == "COMPLETED"
    assert len(payment_proofs) == 1
    assert json.loads(order.payment_result_json)["execution_authorized"] is False


def test_revolut_order_list_discovery_skips_already_confirmed_payment(monkeypatch):
    now = int(time.time())
    seed = _seed_order(state="CHECKOUT_CREATED")
    summary = {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": "completed",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 60)),
    }
    detail = _authoritative_order(seed)
    lookups = []

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [summary]},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: lookups.append(order_id) or detail,
    )

    first = revolut_merchant._discover_missing_revolut_refunds(now=now, limit=5)
    second = revolut_merchant._discover_missing_revolut_refunds(now=now, limit=5)

    assert first["discovered_payments"] == 1
    assert second["discovered_payments"] == 0
    assert lookups == [seed["provider_order_id"]]
    with SessionLocal() as db:
        proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_confirmed",
        )).all()
    assert len(proofs) == 1


def test_idempotent_revolut_checkout_reconciles_paid_order_before_returning_link(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main as main_module

    now = int(time.time())
    seed = _seed_order(state="CHECKOUT_CREATED")
    idempotency_key = "payment-retry-12345"
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.idempotency_key_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        db.commit()

    payment_summary = {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": "completed",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 300)),
    }
    payment_detail = _authoritative_order(seed)
    monkeypatch.setattr(
        main_module, "identity_from_key",
        lambda _api_key, **kwargs: (seed["tenant_id"], seed["requester_id"]),
    )
    monkeypatch.setattr(main_module, "validate_revolut_configuration", lambda: (9900, "EUR"))
    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [payment_summary]},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: payment_detail if provider_id == seed["provider_order_id"] else pytest.fail(
            f"unexpected provider order lookup: {provider_id}"
        ),
    )
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")

    response = TestClient(main_module.app).post(
        "/revolut/checkout",
        headers={"X-API-Key": "test-key", "Idempotency-Key": idempotency_key},
        json={"task": seed["task"]},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "PAID_PENDING_REVIEW"
    assert body["payment"] == "CONFIRMED"
    assert body["execution_authorized"] is False
    assert "checkout_url" not in body
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
    assert order.status == "PAID_PENDING_REVIEW"


def test_idempotent_revolut_checkout_fails_closed_when_payment_scan_is_incomplete(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main as main_module

    seed = _seed_order(state="CHECKOUT_CREATED")
    idempotency_key = "payment-scan-retry-123"
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.idempotency_key_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        db.commit()

    monkeypatch.setattr(
        main_module, "identity_from_key",
        lambda _api_key, **kwargs: (seed["tenant_id"], seed["requester_id"]),
    )
    monkeypatch.setattr(main_module, "validate_revolut_configuration", lambda: (9900, "EUR"))
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: {
            "id": seed["provider_order_id"],
            "type": "payment",
            "state": "pending",
        },
    )
    monkeypatch.setattr(
        main_module,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: {
            "scan_complete": False,
            "backlog": 0,
            "results": [],
        },
    )
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")

    response = TestClient(main_module.app).post(
        "/revolut/checkout",
        headers={"X-API-Key": "test-key", "Idempotency-Key": idempotency_key},
        json={"task": seed["task"]},
    )

    assert response.status_code == 503
    assert "payment link reuse is blocked" in response.text
    assert "checkout_url" not in response.json()


def test_revolut_order_discovery_returns_complete_empty_result_without_bound_orders(monkeypatch):
    seed = _seed_order(state="CREATING")
    with SessionLocal() as db:
        # This test specifically exercises a database with no provider-bound OLA
        # orders. Other cases share the local SQLite database, so isolate them.
        for bound_order in db.scalars(select(CheckoutOrder).where(
            CheckoutOrder.payment_provider == "revolut"
        )).all():
            bound_order.provider_order_id = None
            bound_order.checkout_url = None
        db.execute(delete(RevolutEvent).where(
            RevolutEvent.status.in_(("PENDING", "PROCESSING"))
        ))
        order = db.get(CheckoutOrder, seed["order_id"])
        order.provider_order_id = None
        order.checkout_url = None
        db.commit()

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda *args, **kwargs: pytest.fail("order list must not be queried without bound OLA orders"),
    )

    discovery = revolut_merchant._discover_missing_revolut_refunds(
        now=int(time.time()), limit=5,
    )

    assert discovery == {
        "scan_complete": True,
        "scan_error_codes": [],
        "scan_requests": 0,
        "listed_orders": 0,
        "refund_candidates": 0,
        "payment_candidates": 0,
        "discovered": 0,
        "discovered_refunds": 0,
        "discovered_payments": 0,
        "discovered_terminal_payments": 0,
        "terminal_candidates": 0,
        "backlog": 0,
        "results": [],
    }


def test_revolut_reconciler_returns_completed_empty_result_without_bound_orders(monkeypatch):
    seed = _seed_order(state="CREATING")
    with SessionLocal() as db:
        # This test specifically exercises a database with no provider-bound OLA
        # orders. Other cases share the local SQLite database, so isolate them.
        for bound_order in db.scalars(select(CheckoutOrder).where(
            CheckoutOrder.payment_provider == "revolut"
        )).all():
            bound_order.provider_order_id = None
            bound_order.checkout_url = None
        db.execute(delete(RevolutEvent).where(
            RevolutEvent.status.in_(("PENDING", "PROCESSING"))
        ))
        order = db.get(CheckoutOrder, seed["order_id"])
        order.provider_order_id = None
        order.checkout_url = None
        db.commit()

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda *args, **kwargs: pytest.fail("order list must not be queried without bound OLA orders"),
    )

    result = revolut_merchant.reconcile_pending_revolut_refunds(limit=5)

    assert result["status"] == "COMPLETED"
    assert result["scan_complete"] is True
    assert result["scan_error_codes"] == []
    assert result["checked"] == 0
    assert result["retry_required"] == 0
    assert result["discovered_payments"] == 0
    assert result["discovered_refunds"] == 0


def test_revolut_order_list_discovery_fetches_full_refund_when_summary_omits_parent(monkeypatch):
    _enable_webhook_secrets(monkeypatch, stub_discovery=False)
    now = int(time.time())
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 3600))
    # Merchant API's simplified order-list response does not always include
    # related_order_id; the full Retrieve an order response is authoritative.
    refund_summary = {
        "id": refund_order_id,
        "type": "refund",
        "state": "completed",
        "created_at": created_at,
    }
    refund_detail = {
        **refund_summary,
        "related_order_id": seed["provider_order_id"],
        "amount": 400,
        "currency": "EUR",
    }
    original = _authoritative_order(seed, refunded_amount=400)

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [refund_summary]},
    )
    detail_calls = []

    def retrieve(order_id):
        detail_calls.append(order_id)
        return refund_detail if order_id == refund_order_id else original

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)

    discovery = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )

    assert discovery["scan_complete"] is True
    assert discovery["refund_candidates"] == 1
    assert discovery["discovered_refunds"] == 1
    assert discovery["results"][0]["refund_status"] == "COMPLETED"
    assert discovery["results"][0]["status"] == "PARTIALLY_REFUNDED"
    assert detail_calls == [refund_order_id, seed["provider_order_id"]]


def test_revolut_order_list_discovery_ignores_unbound_foreign_refund_without_tenant_write(monkeypatch):
    _enable_webhook_secrets(monkeypatch, stub_discovery=False)
    now = int(time.time())
    _seed_order(state="PAID_PENDING_REVIEW")
    refund_order_id = str(uuid.uuid4())
    foreign_parent_id = str(uuid.uuid4())
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 1800))
    refund_summary = {
        "id": refund_order_id,
        "type": "refund",
        "state": "completed",
        "created_at": created_at,
    }
    refund_detail = {
        **refund_summary,
        "related_order_id": foreign_parent_id,
        "amount": 400,
        "currency": "EUR",
    }
    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [refund_summary]},
    )
    detail_calls = []
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: detail_calls.append(order_id) or refund_detail,
    )

    first = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )
    assert first["results"] == [{
        "status": "IGNORED",
        "provider_order_id": refund_order_id,
        "source": "ORDER_LIST_RECONCILIATION",
    }]
    with SessionLocal() as db:
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_order_id}:REFUND_FINAL"
        ))
    # The provider order has no OLA tenant binding. Persisting it in the
    # tenant-owned inbox would invent ownership and violate tenant isolation.
    assert event is None

    second = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )
    assert second["results"] == [{
        "status": "IGNORED",
        "provider_order_id": refund_order_id,
        "source": "ORDER_LIST_RECONCILIATION",
    }]
    assert detail_calls == [refund_order_id, refund_order_id]


@pytest.mark.parametrize("provider_state", ["processing", "authorised"])
def test_idempotent_revolut_checkout_does_not_reuse_link_while_payment_is_active(
    monkeypatch, provider_state
):
    from fastapi.testclient import TestClient
    from app import main as main_module

    seed = _seed_order(state="CHECKOUT_CREATED")
    idempotency_key = "payment-active-" + provider_state
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.idempotency_key_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        db.commit()

    monkeypatch.setattr(
        main_module, "identity_from_key",
        lambda _api_key, **kwargs: (seed["tenant_id"], seed["requester_id"]),
    )
    monkeypatch.setattr(main_module, "validate_revolut_configuration", lambda: (9900, "EUR"))
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, state=provider_state),
    )
    monkeypatch.setattr(
        main_module,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: pytest.fail("active provider state must block before list reconciliation"),
    )
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")

    response = TestClient(main_module.app).post(
        "/revolut/checkout",
        headers={"X-API-Key": "test-key", "Idempotency-Key": idempotency_key},
        json={"task": seed["task"]},
    )

    assert response.status_code == 409, response.text
    assert "processing or authorised" in response.text
    assert "checkout_url" not in response.json()


@pytest.mark.parametrize("refunded_amount", [1, 9900])
def test_revolut_reused_checkout_rejects_cached_payment_after_old_partial_refund(
    monkeypatch, refunded_amount,
):
    from app.models import RevolutEvent
    from app.revolut_merchant import reconcile_revolut_payment_order

    seed = _seed_order(state="PAID_PENDING_REVIEW")
    event_key = f"revolut:{seed['provider_order_id']}:ORDER_COMPLETED"
    cached_paid_result = {
        "status": "PAID_PENDING_REVIEW",
        "provider": "revolut",
        "event_id": event_key,
        "provider_order_id": seed["provider_order_id"],
        "order_id": seed["order_id"],
        "payment": "CONFIRMED",
        "execution_authorized": False,
    }
    with SessionLocal() as db:
        db.add(RevolutEvent(
            id=str(uuid.uuid4()),
            tenant_id=seed["tenant_id"],
            event_key=event_key,
            provider_order_id=seed["provider_order_id"],
            event_type="ORDER_COMPLETED",
            status="COMPLETED",
            result_json=json.dumps(cached_paid_result, sort_keys=True),
        ))
        db.commit()

    current_provider_order = _authoritative_order(
        seed, refunded_amount=refunded_amount,
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_order_id: current_provider_order,
    )

    with pytest.raises(HTTPException) as exc:
        reconcile_revolut_payment_order(
            seed["provider_order_id"],
            expected_ola_order_id=seed["order_id"],
        )

    assert exc.value.status_code == 409


def test_duplicate_payment_webhook_rejects_cached_success_after_refund(monkeypatch):
    _enable_webhook_secrets(monkeypatch, stub_discovery=False)
    seed = _seed_order(state="PAID_PENDING_REVIEW")
    event_key = f"revolut:{seed['provider_order_id']}:ORDER_COMPLETED"
    cached_paid_result = {
        "status": "PAID_PENDING_REVIEW",
        "provider": "revolut",
        "event_id": event_key,
        "provider_order_id": seed["provider_order_id"],
        "order_id": seed["order_id"],
        "payment": "CONFIRMED",
        "execution_authorized": False,
    }
    with SessionLocal() as db:
        db.add(RevolutEvent(
            id=str(uuid.uuid4()),
            tenant_id=seed["tenant_id"],
            event_key=event_key,
            provider_order_id=seed["provider_order_id"],
            event_type="ORDER_COMPLETED",
            status="COMPLETED",
            result_json=json.dumps(cached_paid_result, sort_keys=True),
        ))
        db.commit()

    current_provider_order = _authoritative_order(seed, refunded_amount=500)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_order_id: current_provider_order,
    )
    payload = _payload(seed)

    timestamp, signature = _signed(payload)
    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert exc.value.status_code == 409


@pytest.mark.parametrize("provider_state", ["cancelled", "failed"])
def test_idempotent_revolut_checkout_requires_new_key_for_terminal_provider_order(
    monkeypatch, provider_state
):
    from fastapi.testclient import TestClient
    from app import main as main_module

    seed = _seed_order(state="CHECKOUT_CREATED")
    idempotency_key = "payment-terminal-" + provider_state
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.idempotency_key_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        db.commit()

    monkeypatch.setattr(
        main_module, "identity_from_key",
        lambda _api_key, **kwargs: (seed["tenant_id"], seed["requester_id"]),
    )
    monkeypatch.setattr(main_module, "validate_revolut_configuration", lambda: (9900, "EUR"))
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: _authoritative_order(seed, state=provider_state),
    )
    monkeypatch.setattr(
        main_module,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: pytest.fail("terminal provider state must block before list reconciliation"),
    )
    monkeypatch.setenv("OLA_PUBLIC_BASE_URL", "https://ola.example")

    response = TestClient(main_module.app).post(
        "/revolut/checkout",
        headers={"X-API-Key": "test-key", "Idempotency-Key": idempotency_key},
        json={"task": seed["task"]},
    )

    assert response.status_code == 409, response.text
    assert "new Idempotency-Key" in response.text
    assert "checkout_url" not in response.json()


def test_multiple_completed_partial_refunds_require_cumulative_reflection(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    with SessionLocal() as db:
        db.execute(delete(RevolutEvent).where(
            RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
            RevolutEvent.status.in_(("PENDING", "PROCESSING")),
        ))
        db.commit()

    seed = _seed_order(state="PAID_PENDING_REVIEW")
    refund_ids = [str(uuid.uuid4()), str(uuid.uuid4())]
    refund_amounts = [400, 300]
    current = {
        "refunds": {
            refund_id: {
                "id": refund_id,
                "type": "refund",
                "state": "processing",
                "related_order_id": seed["provider_order_id"],
                "amount": amount,
                "currency": "EUR",
            }
            for refund_id, amount in zip(refund_ids, refund_amounts)
        },
        "original": _authoritative_order(seed, refunded_amount=0),
    }

    def retrieve(order_id):
        if order_id in current["refunds"]:
            return current["refunds"][order_id]
        if order_id == seed["provider_order_id"]:
            return current["original"]
        pytest.fail(f"unexpected Revolut order lookup: {order_id}")

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)

    pending_results = {}
    for refund_id in refund_ids:
        pending_results[refund_id] = revolut_merchant._process_revolut_refund_event(
            event_type="ORDER_COMPLETED",
            refund_order_id=refund_id,
            refund_order=current["refunds"][refund_id],
        )
        assert pending_results[refund_id]["status"] == "REFUND_PENDING"

    # The first partial refund is reflected, but the second completed refund is not.
    current["refunds"][refund_ids[0]] = {
        **current["refunds"][refund_ids[0]], "state": "completed",
    }
    current["original"] = _authoritative_order(seed, refunded_amount=400)
    first_final = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_COMPLETED",
        refund_order_id=refund_ids[0],
        refund_order=current["refunds"][refund_ids[0]],
    )
    assert first_final["refund_status"] == "COMPLETED"
    assert first_final["status"] == "REFUND_PENDING"

    # The second refund's amount (300) is smaller than the already-reflected 400.
    # It must not be mistaken for a reflected refund until the cumulative total is 700.
    current["refunds"][refund_ids[1]] = {
        **current["refunds"][refund_ids[1]], "state": "completed",
    }
    second_still_pending = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_COMPLETED",
        refund_order_id=refund_ids[1],
        refund_order=current["refunds"][refund_ids[1]],
    )
    assert second_still_pending["status"] == "REFUND_PENDING"
    with SessionLocal() as db:
        second_event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_ids[1]}:REFUND_FINAL"
        ))
        stored_pending = json.loads(second_event.result_json)
    assert second_event.status == "PENDING"
    assert stored_pending["previous_refunded_amount_minor"] == 0
    assert stored_pending["expected_refunded_amount_minor"] == 700

    current["original"] = _authoritative_order(seed, refunded_amount=700)
    second_final = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_COMPLETED",
        refund_order_id=refund_ids[1],
        refund_order=current["refunds"][refund_ids[1]],
    )
    assert second_final["refund_status"] == "COMPLETED"
    assert second_final["status"] == "PARTIALLY_REFUNDED"

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        first_event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_ids[0]}:REFUND_FINAL"
        ))
        second_event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_ids[1]}:REFUND_FINAL"
        ))
    assert order.status == "PARTIALLY_REFUNDED"
    assert control.status == "PARTIALLY_REFUNDED"
    assert first_event.status == "COMPLETED"
    assert second_event.status == "COMPLETED"
    assert json.loads(first_event.result_json)["status"] == "PARTIALLY_REFUNDED"
    assert json.loads(second_event.result_json)["status"] == "PARTIALLY_REFUNDED"


@pytest.mark.parametrize(
    ("event_type", "provider_state", "terminal_status", "payment_status"),
    [
        ("ORDER_CANCELLED", "cancelled", "CHECKOUT_CANCELLED", "CANCELLED"),
        ("ORDER_FAILED", "failed", "CHECKOUT_FAILED", "FAILED"),
    ],
)
def test_revolut_terminal_payment_events_close_checkout_with_trusted_evidence(
    monkeypatch, event_type, provider_state, terminal_status, payment_status
):
    from app.igor_evidence_verifier import trusted_record

    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="CHECKOUT_CREATED")
    provider_order = _authoritative_order(seed, state=provider_state)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: provider_order,
    )

    payload = _payload(seed, event_type=event_type)
    timestamp, signature = _signed(payload)
    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert result["status"] == terminal_status
    assert result["payment"] == payment_status
    assert result["execution_authorized"] is False
    assert result["next_gate"] == "NEW_CHECKOUT_REQUIRED"
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{seed['provider_order_id']}:{event_type}"
        ))
        evidence = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_terminal",
        )).all()
    assert order.status == terminal_status
    assert control.status == terminal_status
    assert event is not None and event.status == "COMPLETED"
    assert len(evidence) == 1
    assert trusted_record({
        "record_type": evidence[0].record_type,
        "payload_json": evidence[0].payload_json,
    })
    state = json.loads(order.payment_result_json)
    assert state["execution_authorized"] is False
    assert state["next_gate"] == "NEW_CHECKOUT_REQUIRED"


def test_revolut_payment_attempt_failure_is_not_terminal_and_remains_retryable(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="CHECKOUT_CREATED")
    provider_order = _authoritative_order(seed, state="pending")
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: provider_order,
    )

    payload = _payload(seed, event_type="ORDER_PAYMENT_FAILED")
    timestamp, signature = _signed(payload)
    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert result["status"] == "IGNORED"
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert order.status == "CHECKOUT_CREATED"
    assert control.status == "CHECKOUT_CREATED"


def test_revolut_terminal_payment_event_rejects_mismatched_metadata(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="CHECKOUT_CREATED")
    provider_order = _authoritative_order(
        seed, state="cancelled",
        metadata={"ola_order_id": seed["order_id"], "tenant_id": seed["tenant_id"],
                  "request_hash": "0" * 64, "offer": "ola-execution-audit",
                  "product": "OLA Execution Audit"},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: provider_order,
    )

    payload = _payload(seed, event_type="ORDER_CANCELLED")
    timestamp, signature = _signed(payload)

    with pytest.raises(HTTPException) as exc:
        revolut_merchant.process_revolut_event(payload, timestamp, signature)
    assert exc.value.status_code == 409


@pytest.mark.parametrize(
    ("provider_state", "event_type", "terminal_status"),
    [
        ("cancelled", "ORDER_CANCELLED", "CHECKOUT_CANCELLED"),
        ("failed", "ORDER_FAILED", "CHECKOUT_FAILED"),
    ],
)
def test_revolut_order_discovery_recovers_missing_terminal_payment_webhook(
    monkeypatch, provider_state, event_type, terminal_status,
):
    _enable_webhook_secrets(monkeypatch, stub_discovery=False)
    now = int(time.time())
    seed = _seed_order(state="CHECKOUT_CREATED")
    created_at = time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 900),
    )
    summary = {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": provider_state,
        "created_at": created_at,
    }
    detail = _authoritative_order(seed, state=provider_state)
    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [summary]},
    )
    detail_calls = []
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: detail_calls.append(provider_id) or detail,
    )

    first = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )
    assert first["scan_complete"] is True
    assert first["terminal_candidates"] == 1
    assert first["discovered_terminal_payments"] == 1
    assert first["results"][0]["status"] == terminal_status
    assert first["results"][0]["provider_event_type"] == event_type

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        terminal_event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{seed['provider_order_id']}:{event_type}"
        ))
    assert order.status == terminal_status
    assert control.status == terminal_status
    assert terminal_event is not None
    assert terminal_event.status == "COMPLETED"

    second = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5, max_requests=16,
    )
    assert second["discovered_terminal_payments"] == 0
    assert second["results"] == []
    assert detail_calls == [seed["provider_order_id"]]


@pytest.mark.parametrize(
    ("provider_state", "terminal_status", "event_type"),
    [
        ("cancelled", "CHECKOUT_CANCELLED", "ORDER_CANCELLED"),
        ("failed", "CHECKOUT_FAILED", "ORDER_FAILED"),
    ],
)
def test_revolut_order_list_discovery_backfills_terminal_payment_without_webhook(
    monkeypatch, provider_state, terminal_status, event_type
):
    now = int(time.time())
    seed = _seed_order(state="CHECKOUT_CREATED")
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 300))
    summary = {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": provider_state,
        "created_at": created_at,
    }
    detail = _authoritative_order(seed, state=provider_state)

    monkeypatch.setattr(
        revolut_merchant,
        "_api_request",
        lambda method, path, payload=None, *, query="": {"orders": [summary]},
    )
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: detail if provider_id == seed["provider_order_id"] else pytest.fail(
            f"unexpected provider order lookup: {provider_id}"
        ),
    )

    discovery = revolut_merchant._discover_missing_revolut_refunds(
        now=now, limit=5,
    )

    assert discovery["scan_complete"] is True
    assert discovery["terminal_candidates"] == 1
    assert discovery["discovered_terminal_payments"] == 1
    result = discovery["results"][0]
    assert result["status"] == terminal_status
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{seed['provider_order_id']}:{event_type}"
        ))
        proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_terminal",
        )).all()
    assert order.status == terminal_status
    assert control.status == terminal_status
    assert event is not None and event.status == "COMPLETED"
    assert len(proofs) == 1


@pytest.mark.parametrize(
    ("checkout_status", "expected_payment"),
    [
        ("CHECKOUT_CANCELLED", "CANCELLED"),
        ("CHECKOUT_FAILED", "FAILED"),
    ],
)
def test_revolut_payment_success_reports_terminal_checkout_state(
    monkeypatch, checkout_status, expected_payment
):
    from fastapi.testclient import TestClient
    from app.main import app

    seed = _seed_order(state=checkout_status)
    response = TestClient(app).get(
        "/revolut/payment-success",
        params={"order_id": seed["order_id"]},
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": checkout_status,
        "payment": expected_payment,
        "execution": "NOT_STARTED",
        "execution_authorized": False,
        "next_gate": "NEW_CHECKOUT_REQUIRED",
    }


def test_revolut_terminal_event_for_unrelated_merchant_order_is_ignored(monkeypatch):
    _enable_webhook_secrets(monkeypatch)
    provider_order_id = str(uuid.uuid4())
    unrelated_order = {
        "id": provider_order_id,
        "type": "payment",
        "state": "cancelled",
        "capture_mode": "automatic",
        "amount": 9900,
        "currency": "EUR",
        "refunded_amount": 0,
    }
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda order_id: unrelated_order,
    )
    payload = json.dumps({
        "event": "ORDER_CANCELLED",
        "order_id": provider_order_id,
    }, separators=(",", ":")).encode("utf-8")
    timestamp, signature = _signed(payload)

    result = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert result == {"status": "IGNORED", "event_type": "ORDER_CANCELLED"}
    with SessionLocal() as db:
        event = db.scalar(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{provider_order_id}:ORDER_CANCELLED"
        ))
    assert event is None


@pytest.mark.parametrize(
    ("event_type", "provider_state", "terminal_status"),
    [
        ("ORDER_CANCELLED", "cancelled", "CHECKOUT_CANCELLED"),
        ("ORDER_FAILED", "failed", "CHECKOUT_FAILED"),
    ],
)
def test_revolut_terminal_payment_webhook_redelivery_is_idempotent(
    monkeypatch, event_type, provider_state, terminal_status
):
    from app.models import RevolutEvent

    _enable_webhook_secrets(monkeypatch)
    seed = _seed_order(state="CHECKOUT_CREATED")
    provider_order = _authoritative_order(seed, state=provider_state)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: provider_order,
    )

    payload = _payload(seed, event_type=event_type)
    timestamp, signature = _signed(payload)
    first = revolut_merchant.process_revolut_event(payload, timestamp, signature)
    second = revolut_merchant.process_revolut_event(payload, timestamp, signature)

    assert first["status"] == terminal_status
    assert second == first
    with SessionLocal() as db:
        events = db.scalars(select(RevolutEvent).where(
            RevolutEvent.provider_order_id == seed["provider_order_id"],
            RevolutEvent.event_type == event_type,
        )).all()
        proofs = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revolut.payment_terminal",
        )).all()
    assert len(events) == 1
    assert events[0].status == "COMPLETED"
    assert len(proofs) == 1
