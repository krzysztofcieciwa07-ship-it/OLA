"""Order-bound Human Gate for paid, sandbox-only OLA execution requests."""
import hashlib
import json
import re
import time
import uuid

from sqlalchemy import select

from .database import SessionLocal, begin_write_transaction
from .evidence_writer import append_evidence_v4_locked
from .igor_evidence_verifier import verify_chain, trusted_record
from .models import ApiKey, CheckoutOrder, CheckoutOrderControl, CheckoutExecutionJob, EvidenceRecord
from .approval_membership import ResolvedMembership
from .runtime_provenance import runtime_source_commit
from .human_gate import HumanGateUnavailable, require_human_gate_v1
from .revolut_merchant import (
    RevolutPaymentStateError,
    assert_revolut_payment_current,
    assert_no_pending_revolut_refund_inbox,
)


class PaidOrderApprovalRejected(ValueError):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _records_for_tenant(db, tenant_id: str):
    rows = db.scalars(
        select(EvidenceRecord)
        .where(EvidenceRecord.tenant_id == tenant_id)
        .order_by(EvidenceRecord.seq.asc())
    ).all()
    records = [{
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
        "record_type": row.record_type,
        "payload_json": row.payload_json,
    } for row in rows]
    return rows, records


def _validate_paid_order(db, *, tenant_id, order_id, approver_id, tip_hash, lock_rows=False, verified_approver_membership: ResolvedMembership | None = None):
    order_query = select(CheckoutOrder).where(CheckoutOrder.id == order_id)
    if lock_rows:
        order_query = order_query.with_for_update()
    order = db.scalar(order_query)
    if order is None or order.tenant_id != tenant_id:
        raise PaidOrderApprovalRejected(404, "paid order not found")

    provider = getattr(order, "payment_provider", "stripe") or "stripe"
    if provider not in {"stripe", "revolut"}:
        raise PaidOrderApprovalRejected(409, "unsupported payment provider for this order")
    provider_order_id = order.provider_order_id if provider == "revolut" else order.stripe_session_id
    checkout_record_type = f"{provider}.checkout_created"
    payment_record_type = f"{provider}.payment_confirmed"
    checkout_reference_field = "provider_order_id" if provider == "revolut" else "checkout_session_id"
    payment_reference_field = "revolut_order_id" if provider == "revolut" else "checkout_session_id"
    payment_event_field = "revolut_event_key" if provider == "revolut" else "stripe_event_id"

    if verified_approver_membership is None:
        approver = db.get(ApiKey, approver_id)
        if approver is None or approver.tenant_id != tenant_id or approver.role != "execution_approver":
            raise PaidOrderApprovalRejected(403, "a tenant-scoped execution_approver API identity is required")
    elif (
        not isinstance(verified_approver_membership, ResolvedMembership)
        or verified_approver_membership.principal_id != approver_id
        or verified_approver_membership.tenant_id != tenant_id
        or verified_approver_membership.role != "execution_approver"
    ):
        raise PaidOrderApprovalRejected(403, "a current verified OIDC execution_approver membership is required")

    control_query = select(CheckoutOrderControl).where(
        CheckoutOrderControl.order_id == order_id,
        CheckoutOrderControl.tenant_id == tenant_id,
    )
    if lock_rows:
        control_query = control_query.with_for_update()
    control = db.scalar(control_query)
    if control is None or not control.requester_id:
        raise PaidOrderApprovalRejected(409, "order requester identity is not proven; manual reconciliation required")
    requester = db.get(ApiKey, control.requester_id)
    if requester is None or requester.tenant_id != tenant_id or requester.role != "tenant":
        raise PaidOrderApprovalRejected(403, "checkout requester must be a tenant API identity")
    if control.requester_id == approver_id:
        raise PaidOrderApprovalRejected(403, "checkout requester cannot approve their own order")
    if order.status != "PAID_PENDING_REVIEW" or control.status != "PAID_PENDING_REVIEW":
        raise PaidOrderApprovalRejected(409, "order is not awaiting Human Gate approval")

    try:
        payment = json.loads(order.payment_result_json or "")
    except (ValueError, TypeError):
        raise PaidOrderApprovalRejected(409, "durable payment proof is missing or invalid") from None
    if (
        not isinstance(payment, dict)
        or payment.get("status") != "PAID_PENDING_REVIEW"
        or payment.get("payment") != "CONFIRMED"
        or payment.get("execution_authorized") is not False
        or payment.get("provider", "stripe") != provider
        or (payment.get("provider_order_id") if provider == "revolut" else payment.get("checkout_session_id")) != provider_order_id
        or payment.get("order_id") != order_id
        or not isinstance(payment.get("event_id"), str)
        or not payment.get("event_id")
        or order.payment_event_id != payment.get("event_id")
    ):
        raise PaidOrderApprovalRejected(409, "durable payment proof does not match this order")

    evidence_id = payment.get("payment_evidence_id")
    if not isinstance(evidence_id, str) or not evidence_id:
        raise PaidOrderApprovalRejected(409, "payment evidence identifier is missing")
    rows, records = _records_for_tenant(db, tenant_id)
    chain_ok, chain_reason = verify_chain(records)
    if not chain_ok:
        raise PaidOrderApprovalRejected(409, f"tenant evidence chain is invalid: {chain_reason}")
    if not records or records[-1]["record_hash"] != tip_hash:
        raise PaidOrderApprovalRejected(409, "evidence tip is stale or unknown")

    checkout_matches = []
    for record in records:
        if record["record_type"] != checkout_record_type:
            continue
        try:
            checkout_payload = json.loads(record["payload_json"])
        except (ValueError, TypeError):
            raise PaidOrderApprovalRejected(409, "checkout provenance record is invalid") from None
        if isinstance(checkout_payload, dict) and checkout_payload.get("ola_order_id") == order_id:
            checkout_matches.append((record, checkout_payload))
    if len(checkout_matches) != 1:
        raise PaidOrderApprovalRejected(409, "unique trusted checkout provenance is required")
    checkout_proof, checkout_payload = checkout_matches[0]
    if (
        not trusted_record(checkout_proof)
        or checkout_payload.get("tenant_id") != tenant_id
        or checkout_payload.get("requester_id") != control.requester_id
        or checkout_payload.get(checkout_reference_field) != provider_order_id
        or checkout_payload.get("request_hash") != order.request_hash
    ):
        raise PaidOrderApprovalRejected(409, "trusted checkout provenance does not match this order")

    matches = [record for record in records if record["id"] == evidence_id]
    if len(matches) != 1:
        raise PaidOrderApprovalRejected(409, "unique payment evidence record is required")
    proof = matches[0]
    if checkout_proof["seq"] >= proof["seq"]:
        raise PaidOrderApprovalRejected(409, "checkout provenance must precede payment confirmation")
    if proof["record_type"] != payment_record_type or not trusted_record(proof):
        raise PaidOrderApprovalRejected(409, "payment evidence is not trusted server evidence")
    try:
        proof_payload = json.loads(proof["payload_json"])
    except (ValueError, TypeError):
        raise PaidOrderApprovalRejected(409, "payment evidence payload is invalid") from None
    private_task = order.task if isinstance(order.task, str) else None
    private_task_hash = (
        hashlib.sha256(private_task.encode("utf-8")).hexdigest()
        if private_task and private_task.strip() else None
    )
    if (
        not isinstance(proof_payload, dict)
        or proof_payload.get("ola_order_id") != order_id
        or proof_payload.get(payment_reference_field) != provider_order_id
        or proof_payload.get(payment_event_field) != payment.get("event_id")
        or private_task_hash != order.request_hash
        or control.payment_evidence_id != evidence_id
    ):
        raise PaidOrderApprovalRejected(409, "payment evidence is bound to a different order or session")

    if provider == "revolut":
        try:
            assert_no_pending_revolut_refund_inbox(db, order)
        except RevolutPaymentStateError as exc:
            raise PaidOrderApprovalRejected(
                exc.code, "a pending or invalid Revolut refund blocks Human Gate approval"
            ) from exc

    existing_approval = []
    for record in records:
        if record["record_type"] != "human.revenue_execution_approval":
            continue
        payload = json.loads(record["payload_json"])
        if payload.get("order_id") == order_id:
            existing_approval.append(record)
    if existing_approval or control.status == "APPROVED_FOR_EXECUTION":
        raise PaidOrderApprovalRejected(409, "order has already been approved")

    return order, control, payment, checkout_proof, proof, private_task, rows, records


def approve_paid_order(*, tenant_id: str, approver_id: str, order_id: str,
                       tip_hash: str, reason: str) -> dict:
    try:
        require_human_gate_v1()
    except HumanGateUnavailable as exc:
        raise PaidOrderApprovalRejected(503, str(exc)) from exc
    if not all(isinstance(value, str) and value.strip() for value in (
        tenant_id, approver_id, order_id, tip_hash, reason
    )):
        raise PaidOrderApprovalRejected(400, "order, evidence tip and nonempty reason are required")
    if re.fullmatch(r"[0-9a-f]{64}", tip_hash) is None:
        raise PaidOrderApprovalRejected(400, "tip_hash must be a lowercase SHA-256 digest")
    if len(reason.strip()) > 1000:
        raise PaidOrderApprovalRejected(400, "approval reason exceeds 1000 characters")

    source_commit = runtime_source_commit()
    if not isinstance(source_commit, str) or re.fullmatch(r"[0-9a-f]{40}", source_commit) is None:
        raise PaidOrderApprovalRejected(409, "runtime source commit is unknown; approval is blocked")

    # Discover missed refund webhooks before taking any order/evidence row locks.
    # This can persist a discovered refund and must not run inside the approval transaction.
    with SessionLocal() as db:
        order_snapshot = db.get(CheckoutOrder, order_id)
    if order_snapshot is not None and getattr(order_snapshot, "payment_provider", None) == "revolut":
        try:
            assert_revolut_payment_current(
                order_snapshot,
                discover_missing_refunds=True,
            )
        except RevolutPaymentStateError as exc:
            raise PaidOrderApprovalRejected(
                exc.code,
                "Revolut payment or refund status is not eligible for Human Gate approval",
            ) from exc

    # Read-only business/provenance preflight, followed by locked revalidation before writing.
    with SessionLocal() as db:
        _validate_paid_order(
            db, tenant_id=tenant_id, order_id=order_id,
            approver_id=approver_id, tip_hash=tip_hash,
        )

    # Re-check the provider immediately before the short locked Human Gate transaction.
    # This includes bounded refund discovery and must never run while DB locks are held.
    with SessionLocal() as db:
        latest_order = db.get(CheckoutOrder, order_id)
    if latest_order is not None and getattr(latest_order, "payment_provider", None) == "revolut":
        try:
            assert_revolut_payment_current(
                latest_order,
                discover_missing_refunds=True,
            )
        except RevolutPaymentStateError as exc:
            raise PaidOrderApprovalRejected(
                exc.code,
                "Revolut payment or refund status changed before Human Gate approval",
            ) from exc

    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        order, control, payment, checkout_proof, proof, proof_task, rows, records = _validate_paid_order(
            db, tenant_id=tenant_id, order_id=order_id,
            approver_id=approver_id, tip_hash=tip_hash, lock_rows=True,
        )
        provider = getattr(order, "payment_provider", "stripe") or "stripe"
        provider_order_id = order.provider_order_id if provider == "revolut" else order.stripe_session_id
        approved_at = int(time.time())
        approval_payload = {
            "event": "human.revenue_execution_approval",
            "order_id": order_id,
            "tenant_id": tenant_id,
            "requester_id": control.requester_id,
            "approver_id": approver_id,
            "approver_role": "execution_approver",
            "reason": reason.strip(),
            "payment_provider": provider,
            "provider_order_id": provider_order_id,
            "provider_event_id": payment["event_id"],
            "checkout_session_id": order.stripe_session_id if provider == "stripe" else None,
            "stripe_event_id": payment["event_id"] if provider == "stripe" else None,
            "checkout_evidence_id": checkout_proof["id"],
            "checkout_evidence_hash": checkout_proof["record_hash"],
            "payment_evidence_id": proof["id"],
            "payment_evidence_hash": proof["record_hash"],
            "request_hash": order.request_hash,
            "approved_tip_hash": tip_hash,
            "source_commit": source_commit,
            "approved_at": approved_at,
            "decision": "APPROVED_FOR_EXECUTION",
            "execution_authorized": True,
            "deployment_authorized": False,
            "production_authorized": False,
        }
        approval_record = append_evidence_v4_locked(
            db, tenant_id, "human.revenue_execution_approval", approval_payload,
            producer_id="ola_runtime",
        )
        record_hash = approval_record["record_hash"]
        record_id = approval_record["id"]
        control.status = "APPROVED_FOR_EXECUTION"
        control.approver_id = approver_id
        control.approval_reason = reason.strip()
        control.approved_tip_hash = tip_hash
        control.approval_record_hash = record_hash
        control.approved_at = approved_at
        execution_job_id = str(uuid.uuid4())
        db.add(CheckoutExecutionJob(
            id=execution_job_id,
            tenant_id=tenant_id,
            order_id=order_id,
            approval_record_hash=record_hash,
            task=proof_task,
            status="QUEUED",
            attempt_count=0,
        ))
        db.commit()

    return {
        "status": "APPROVED_FOR_EXECUTION",
        "order_id": order_id,
        "approver_id": approver_id,
        "approved_tip_hash": tip_hash,
        "approval_record_hash": record_hash,
        "approval_record_id": record_id,
        "execution_job_id": execution_job_id,
        "checkout_evidence_id": checkout_proof["id"],
        "execution": "QUEUED",
        "execution_job_status": "QUEUED",
        "next_gate": "EXECUTION_DISPATCH",
        "deployment_authorized": False,
        "production_authorized": False,
    }
