import hashlib
import json
import time
import uuid

import pytest
from sqlalchemy import delete, select

from app.database import SessionLocal, append_evidence_atomic
from app.models import CheckoutOrder, CheckoutOrderControl, CheckoutExecutionJob, EvidenceRecord, RevolutEvent
from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
from app import revolut_merchant

from test_paid_order_approval import _seed_paid_order, _approve, _approve_signed


def _seed_revolut_paid_order(monkeypatch):
    # These tests cover the approval/worker state transitions independently of
    # the Merchant order-list backfill; dedicated webhook tests exercise the real scanner.
    monkeypatch.setattr(
        revolut_merchant,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: {
            "scan_complete": True,
            "scan_requests": 0,
            "listed_orders": 0,
            "refund_candidates": 0,
            "discovered": 0,
            "backlog": 0,
            "results": [],
        },
    )
    ctx = _seed_paid_order(monkeypatch)
    provider_order_id = str(uuid.uuid4())
    event_id = f"revolut:{provider_order_id}:ORDER_COMPLETED"
    request_hash = hashlib.sha256(ctx["task"].encode("utf-8")).hexdigest()

    checkout = append_evidence_atomic(ctx["tenant_id"], "revolut.checkout_created", {
        "ola_order_id": ctx["order_id"],
        "tenant_id": ctx["tenant_id"],
        "requester_id": ctx["requester_id"],
        "provider_order_id": provider_order_id,
        "request_hash": request_hash,
        "amount_minor": 9900,
        "currency": "EUR",
    })
    proof = append_evidence_atomic(ctx["tenant_id"], "revolut.payment_confirmed", {
        "ola_order_id": ctx["order_id"],
        "provider": "revolut",
        "revolut_order_id": provider_order_id,
        "revolut_event_key": event_id,
        "event_type": "ORDER_COMPLETED",
        "amount_minor": 9900,
        "currency": "EUR",
        "request_hash": request_hash,
        "execution_authorized": False,
        "review_required": True,
    })
    payment_result = {
        "status": "PAID_PENDING_REVIEW",
        "provider": "revolut",
        "event_id": event_id,
        "provider_order_id": provider_order_id,
        "order_id": ctx["order_id"],
        "payment": "CONFIRMED",
        "payment_evidence_id": proof["id"],
        "execution_authorized": False,
        "next_gate": "HUMAN_REVIEW",
    }
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, ctx["order_id"])
        order.payment_provider = "revolut"
        order.provider_order_id = provider_order_id
        order.provider_amount_minor = 9900
        order.provider_currency = "EUR"
        order.payment_event_id = event_id
        order.payment_result_json = json.dumps(payment_result, sort_keys=True)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ctx["order_id"]
        ))
        control.payment_evidence_id = proof["id"]
        tip_hash = db.scalar(
            select(EvidenceRecord.record_hash)
            .where(EvidenceRecord.tenant_id == ctx["tenant_id"])
            .order_by(EvidenceRecord.seq.desc())
        )
        db.commit()

    ctx.update({
        "provider_order_id": provider_order_id,
        "payment_evidence_id": proof["id"],
        "checkout_evidence_id": checkout["id"],
        "tip_hash": tip_hash,
    })
    return ctx


def _authoritative(seed, refunded_amount=0):
    return {
        "id": seed["provider_order_id"],
        "type": "payment",
        "state": "completed",
        "capture_mode": "automatic",
        "amount": 9900,
        "currency": "EUR",
        "outstanding_amount": 0,
        "refunded_amount": refunded_amount,
        "merchant_order_data": {"reference": seed["order_id"]},
        "metadata": {
            "ola_order_id": seed["order_id"],
            "tenant_id": seed["tenant_id"],
            "request_hash": hashlib.sha256(seed["task"].encode("utf-8")).hexdigest(),
            "offer": "ola-execution-audit",
            "product": "OLA Execution Audit",
        },
    }


def test_human_gate_rejects_revolut_payment_refunded_before_approval(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    calls = []
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: calls.append(provider_id) or _authoritative(seed, refunded_amount=250),
    )

    response = _approve(seed)
    assert response.status_code == 409, response.text
    assert calls == [seed["provider_order_id"]]
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == seed["order_id"]
        ))
        approval = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert job is None
    assert approval == []


def test_human_gate_blocks_durable_pending_revolut_refund_inbox(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    refund_order_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(RevolutEvent(
            id=str(uuid.uuid4()),
            event_key=f"revolut:{refund_order_id}:REFUND_FINAL",
            provider_order_id=refund_order_id,
            event_type="ORDER_COMPLETED",
            status="PENDING",
            result_json=json.dumps({
                "status": "REFUND_PENDING",
                "provider_order_id": seed["provider_order_id"],
                "order_id": seed["order_id"],
            }),
        ))
        db.commit()

    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    response = _approve(seed)
    assert response.status_code == 503, response.text
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == seed["order_id"]
        ))
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert job is None
    assert approvals == []
    # Tests share the local SQLite database. Remove this synthetic orphan inbox
    # row so later reconciliation tests only see the events they create themselves.
    with SessionLocal() as db:
        db.execute(delete(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{refund_order_id}:REFUND_FINAL"
        ))
        db.commit()


def test_execution_revalidates_revolut_again_after_claim_before_nina(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    calls = []

    def retrieve(provider_id):
        calls.append(provider_id)
        # 1: initial Human Gate discovery; 2: final provider revalidation before approval lock.
        # 3: worker preflight before claim; 4: provider revalidation after claim, immediately before NINA.
        refunded = 250 if len(calls) >= 2 else 0
        return _authoritative(seed, refunded_amount=refunded)

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    approved = _approve_signed(seed, monkeypatch)
    assert approved.status_code == 200, approved.text
    job_id = approved.json()["execution_job_id"]
    runner_calls = []

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(
            job_id,
            runner=lambda *args, **kwargs: runner_calls.append((args, kwargs)) or {},
        )

    assert exc.value.code == 409
    assert exc.value.order_status == "PARTIALLY_REFUNDED"
    assert len(calls) == 2
    assert runner_calls == []
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        job = db.get(CheckoutExecutionJob, job_id)
        blocked = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "revenue.execution_blocked",
        )).all()
    assert order.status == "PARTIALLY_REFUNDED"
    assert control.status == "PARTIALLY_REFUNDED"
    assert job.status == "BLOCKED"
    assert job.attempt_count == 1
    assert len(blocked) == 1
    state = json.loads(order.payment_result_json)
    assert state["payment"] == "PARTIALLY_REFUNDED"
    assert state["execution_authorized"] is False



def test_pending_refund_pauses_queued_execution_and_failed_refund_restores_approval(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    current = {
        "refund": {
            "id": str(uuid.uuid4()),
            "type": "refund",
            "state": "processing",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative(seed, refunded_amount=0),
    }

    def retrieve(provider_id):
        return current["refund"] if provider_id == current["refund"]["id"] else current["original"]

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    approved = _approve_signed(seed, monkeypatch)
    assert approved.status_code == 200, approved.text
    job_id = approved.json()["execution_job_id"]
    refund_order_id = current["refund"]["id"]

    pending = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_COMPLETED",
        refund_order_id=refund_order_id,
        refund_order=current["refund"],
    )
    assert pending["status"] == "REFUND_PENDING"
    runner_calls = []
    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(
            job_id,
            runner=lambda *args, **kwargs: runner_calls.append((args, kwargs)) or {},
        )
    assert exc.value.code == 503
    assert runner_calls == []
    with SessionLocal() as db:
        paused = db.get(CheckoutExecutionJob, job_id)
        paused_order = db.get(CheckoutOrder, seed["order_id"])
        paused_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert paused.status == "QUEUED"
    assert paused.attempt_count == 0
    assert paused_order.status == "REFUND_PENDING"
    assert paused_control.status == "REFUND_PENDING"

    current["refund"] = {**current["refund"], "state": "failed"}
    failed = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_PAYMENT_FAILED",
        refund_order_id=refund_order_id,
        refund_order=current["refund"],
    )
    assert failed["refund_status"] == "FAILED"
    with SessionLocal() as db:
        restored = db.get(CheckoutOrder, seed["order_id"])
        restored_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        restored_job = db.get(CheckoutExecutionJob, job_id)
    assert restored.status == "PAID_PENDING_REVIEW"
    assert restored_control.status == "APPROVED_FOR_EXECUTION"
    assert restored_job.status == "QUEUED"
    assert restored_job.attempt_count == 0



def test_refund_arriving_during_nina_execution_is_preserved_and_failed_refund_does_not_erase_run(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    current = {
        "refund": {
            "id": str(uuid.uuid4()),
            "type": "refund",
            "state": "processing",
            "related_order_id": seed["provider_order_id"],
            "amount": 500,
            "currency": "EUR",
        },
        "original": _authoritative(seed, refunded_amount=0),
    }

    def retrieve(provider_id):
        return current["refund"] if provider_id == current["refund"]["id"] else current["original"]

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", retrieve)
    approved = _approve_signed(seed, monkeypatch)
    assert approved.status_code == 200, approved.text
    job_id = approved.json()["execution_job_id"]

    def runner(*args, **kwargs):
        pending = revolut_merchant._process_revolut_refund_event(
            event_type="ORDER_COMPLETED",
            refund_order_id=current["refund"]["id"],
            refund_order=current["refund"],
        )
        assert pending["status"] == "REFUND_PENDING"
        return {
            "run_id": "run-refund-race-001",
            "nina": {"status": "VERIFIED"},
            "igor": {"status": "VERIFIED"},
            "provenance": {"status": "VERIFIED"},
            "replay_verification": {"status": "VERIFIED"},
            "decision_report": {"report_sha256": "e" * 64},
            "status": "REVIEW",
        }

    from app.paid_order_execution import execute_paid_order_job
    executed = execute_paid_order_job(job_id, runner=runner)
    assert executed["status"] == "EXECUTED_REVIEW_REQUIRED"
    with SessionLocal() as db:
        order_during_refund = db.get(CheckoutOrder, seed["order_id"])
        job_during_refund = db.get(CheckoutExecutionJob, job_id)
    assert order_during_refund.status == "REFUND_PENDING"
    assert job_during_refund.status == "EXECUTED_REVIEW_REQUIRED"

    current["refund"] = {**current["refund"], "state": "failed"}
    failed = revolut_merchant._process_revolut_refund_event(
        event_type="ORDER_PAYMENT_FAILED",
        refund_order_id=current["refund"]["id"],
        refund_order=current["refund"],
    )
    assert failed["refund_status"] == "FAILED"
    assert failed["status"] == "EXECUTED_REVIEW_REQUIRED"
    assert failed["next_gate"] == "MANUAL_RECONCILIATION"

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        job = db.get(CheckoutExecutionJob, job_id)
    assert order.status == "EXECUTED_REVIEW_REQUIRED"
    assert job.status == "EXECUTED_REVIEW_REQUIRED"
    state = json.loads(order.payment_result_json)
    assert state["payment"] == "CONFIRMED"
    assert state["next_gate"] == "MANUAL_RECONCILIATION"
    assert "refund_pending" not in state
    assert state["ola_run_id"] == "run-refund-race-001"


def test_human_gate_rejects_refund_discovered_without_webhook(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    monkeypatch.setattr(
        revolut_merchant,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: {
            "scan_complete": True,
            "backlog": 0,
            "results": [{
                "order_id": seed["order_id"],
                "provider_order_id": seed["provider_order_id"],
                "status": "REFUND_PENDING",
            }],
        },
    )

    response = _approve(seed)

    assert response.status_code == 503, response.text
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == seed["order_id"]
        ))
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert job is None
    assert approvals == []


def test_worker_preflight_rejects_refund_discovered_without_webhook(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    approved = _approve_signed(seed, monkeypatch)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == seed["order_id"]
        ))
        job_id = job.id

    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    monkeypatch.setattr(
        revolut_merchant,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: {
            "scan_complete": True,
            "backlog": 0,
            "results": [{
                "order_id": seed["order_id"],
                "provider_order_id": seed["provider_order_id"],
                "status": "PARTIALLY_REFUNDED",
            }],
        },
    )
    calls = []

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(
            job_id,
            runner=lambda *args, **kwargs: calls.append(True) or {},
        )

    assert exc.value.code == 409
    assert exc.value.order_status == "PARTIALLY_REFUNDED"
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, seed["order_id"])
    # The pre-claim provider discovery blocks before the durable job attempt begins.
    assert job.status == "QUEUED"
    assert job.attempt_count == 0
    assert order.status == "PAID_PENDING_REVIEW"


def test_worker_post_claim_rechecks_missed_refunds_before_nina(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    approved = _approve_signed(seed, monkeypatch)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == seed["order_id"]
        ))
        job_id = job.id

    discovery_calls = []

    def discover(**kwargs):
        discovery_calls.append(kwargs)
        if len(discovery_calls) == 1:
            return {
                "scan_complete": True, "backlog": 0, "results": [],
            }
        return {
            "scan_complete": True,
            "backlog": 0,
            "results": [{
                "order_id": seed["order_id"],
                "provider_order_id": seed["provider_order_id"],
                "status": "REFUND_PENDING",
            }],
        }

    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    monkeypatch.setattr(revolut_merchant, "_discover_missing_revolut_refunds", discover)
    calls = []

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(
            job_id,
            runner=lambda *args, **kwargs: calls.append(True) or {},
        )

    assert exc.value.code == 503
    assert exc.value.order_status == "REFUND_PENDING"
    assert len(discovery_calls) == 2
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
    assert job.status == "BLOCKED"
    assert job.attempt_count == 1
    assert order.status == "REFUND_PENDING"
    assert control.status == "REFUND_PENDING"


def test_human_gate_fails_closed_when_refund_discovery_is_incomplete(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    monkeypatch.setattr(
        revolut_merchant,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: {
            "scan_complete": False,
            "backlog": 0,
            "results": [],
        },
    )

    response = _approve(seed)

    assert response.status_code == 503, response.text
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == seed["order_id"]
        ))
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert job is None
    assert approvals == []


def test_worker_fails_closed_when_refund_discovery_is_incomplete(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    approved = _approve_signed(seed, monkeypatch)
    assert approved.status_code == 200, approved.text
    job_id = approved.json()["execution_job_id"]
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: _authoritative(seed, refunded_amount=0),
    )
    monkeypatch.setattr(
        revolut_merchant,
        "_discover_missing_revolut_refunds",
        lambda **kwargs: {
            "scan_complete": False,
            "backlog": 0,
            "results": [],
        },
    )
    calls = []

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(
            job_id,
            runner=lambda *args, **kwargs: calls.append(True) or {},
        )

    assert exc.value.code == 503
    assert exc.value.order_status == "REFUND_PENDING"
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, seed["order_id"])
    assert job.status == "QUEUED"
    assert job.attempt_count == 0
    assert order.status == "PAID_PENDING_REVIEW"


def test_human_gate_recovers_old_completed_payment_by_exact_provider_id(monkeypatch):
    seed = _seed_revolut_paid_order(monkeypatch)
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        order.status = "CHECKOUT_CREATED"
        order.created_at = int(time.time()) - (8 * 24 * 60 * 60)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        control.status = "CHECKOUT_CREATED"
        db.commit()

    provider_calls = []
    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda provider_id: provider_calls.append(provider_id) or _authoritative(seed),
    )

    stale_tip_response = _approve(seed)

    # The recovery writes trusted payment evidence, so the pre-recovery evidence tip
    # must be rejected. A fresh tip is required before Human Gate can authorize work.
    assert stale_tip_response.status_code == 409, stale_tip_response.text
    assert "evidence tip is stale" in stale_tip_response.text

    with SessionLocal() as db:
        fresh_tip = db.scalar(
            select(EvidenceRecord.record_hash)
            .where(EvidenceRecord.tenant_id == seed["tenant_id"])
            .order_by(EvidenceRecord.seq.desc())
        )
    response = _approve(seed, tip_hash=fresh_tip)

    assert response.status_code == 200, response.text
    assert provider_calls == [seed["provider_order_id"]] * 3
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, seed["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == seed["order_id"]
        ))
        payment_events = db.scalars(select(RevolutEvent).where(
            RevolutEvent.event_key == f"revolut:{seed['provider_order_id']}:ORDER_COMPLETED"
        )).all()
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == seed["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()
    assert order.status == "PAID_PENDING_REVIEW"
    assert control.status == "APPROVED_FOR_EXECUTION"
    assert len(payment_events) == 1 and payment_events[0].status == "COMPLETED"
    assert len(approvals) == 1
