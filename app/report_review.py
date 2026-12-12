"""Independent report review and authenticated customer delivery for paid OLA orders."""
import hashlib
import json
import re
import time
import uuid

from sqlalchemy import select

from .database import SessionLocal, begin_write_transaction, lock_tenant_human_gate_memberships
from .hashchain import canonical_json
from .evidence_writer import append_evidence_v4_locked
from .igor_evidence_verifier import verify_chain, trusted_record
from .human_gate import HumanGateUnavailable, require_human_gate_v1
from .models import (
    CheckoutExecutionJob,
    CheckoutOrder,
    CheckoutOrderControl,
    CheckoutReportReview,
    EvidenceRecord,
    ApiKey,
)


class PaidReportReviewRejected(ValueError):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _tenant_records(db, tenant_id):
    rows = db.scalars(
        select(EvidenceRecord)
        .where(EvidenceRecord.tenant_id == tenant_id)
        .order_by(EvidenceRecord.seq.asc())
    ).all()
    records = [{
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "record_type": row.record_type,
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
        "payload_json": row.payload_json,
    } for row in rows]
    return rows, records


def _append_locked(db, tenant_id, record_type, payload):
    return append_evidence_v4_locked(
        db, tenant_id, record_type, payload, producer_id="ola_runtime",
    )


def _verified_report_digest(report):
    """Verify the nested decision-report sub-digest."""
    if not isinstance(report, dict):
        return None
    decision_report = report.get("decision_report")
    if not isinstance(decision_report, dict):
        return None
    material = dict(decision_report)
    supplied = material.pop("report_sha256", None)
    computed = hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()
    return computed if supplied == computed else None


def _verified_customer_report_digest(report):
    """Hash the exact full customer-deliverable package, including business output."""
    if not isinstance(report, dict):
        return None
    if report.get("customer_report_schema") != "ola.customer-report-package.v1":
        return None
    try:
        canonical = canonical_json(report)
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _require_runtime_result_evidence(records, report, order, job, requester_id):
    """Prove the customer result is the exact result in the trusted run Evidence."""
    evidence_id = report.get("runtime_result_evidence_id") if isinstance(report, dict) else None
    if not isinstance(evidence_id, str) or not evidence_id:
        raise PaidReportReviewRejected(409, "customer report has no runtime-result Evidence reference")
    matches = [row for row in records if row["id"] == evidence_id]
    if len(matches) != 1:
        raise PaidReportReviewRejected(409, "runtime-result Evidence reference is missing or ambiguous")
    row = matches[0]
    if row["record_type"] != "provenance.runtime" or not trusted_record(row):
        raise PaidReportReviewRejected(409, "runtime-result Evidence is not a trusted provenance.runtime record")
    try:
        payload = json.loads(row["payload_json"])
    except (ValueError, TypeError):
        raise PaidReportReviewRejected(409, "runtime-result Evidence payload is invalid") from None
    decision_report = report.get("decision_report")
    evidence_ids = decision_report.get("evidence_ids") if isinstance(decision_report, dict) else None
    provenance = report.get("provenance")
    if not isinstance(provenance, dict) or not isinstance(evidence_ids, list):
        raise PaidReportReviewRejected(409, "customer report provenance references are incomplete")
    task = payload.get("task") if isinstance(payload, dict) else None
    if (
        not isinstance(payload, dict)
        or payload.get("run_id") != report.get("run_id")
        or payload.get("order_id") != order.id
        or payload.get("execution_job_id") != job.id
        or payload.get("requester_id") != requester_id
        or not isinstance(task, str)
        or task != order.task
        or task != job.task
        or hashlib.sha256(task.encode("utf-8")).hexdigest() != order.request_hash
        or decision_report.get("task") != task
        or payload.get("result") != report.get("runtime_result")
        or payload.get("commit") != provenance.get("commit")
        or evidence_id not in evidence_ids
    ):
        raise PaidReportReviewRejected(409, "customer runtime result is not bound to its trusted provenance Evidence record")
    return row


def _trusted_review_evidence_payload(records, review, order_id):
    matches = [row for row in records if row["id"] == review.approval_evidence_id]
    if len(matches) != 1:
        return None
    row = matches[0]
    if row["record_type"] != "human.customer_report_approval" or not trusted_record(row):
        return None
    try:
        payload = json.loads(row["payload_json"])
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    # The signed challenge snapshots the exact Evidence tip immediately
    # before the approval append. Bind the approval row's predecessor to that
    # snapshot so an unrelated append cannot be interposed between review and
    # signed release approval.
    if row["prev_hash"] != review.reviewed_tip_hash:
        return None
    expected = {
        "order_id": order_id,
        "review_id": review.id,
        "tenant_id": review.tenant_id,
        "reviewer_id": review.signed_reviewer_principal_id,
        "reviewer_role": "report_reviewer",
        "report_sha256": review.report_sha256,
        "signed_approval_envelope_sha256": review.signed_approval_envelope_sha256,
        "approval_id": review.signed_approval_id,
        "operation_id": review.signed_operation_id,
        "nonce_ledger_id": review.nonce_ledger_id,
        "decision": "REPORT_APPROVED",
        "effect": "RELEASE_REPORT_TO_ORIGINAL_REQUESTER",
    }
    return payload if all(payload.get(key) == value for key, value in expected.items()) else None


def _trusted_review_evidence(records, review, order_id):
    return _trusted_review_evidence_payload(records, review, order_id) is not None

def preview_paid_order_report(*, tenant_id: str, reviewer_id: str, order_id: str) -> dict:
    """Read-only preview; it grants no approval or execution authority."""
    with SessionLocal() as db:
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.id == order_id,
            CheckoutOrder.tenant_id == tenant_id,
        ))
        if order is None:
            raise PaidReportReviewRejected(404, "paid order not found")
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        reviewer = db.get(ApiKey, reviewer_id)
        if reviewer is None or reviewer.tenant_id != tenant_id or reviewer.role != "report_reviewer":
            raise PaidReportReviewRejected(403, "a tenant-scoped report_reviewer API identity is required")
        if control is None:
            raise PaidReportReviewRejected(409, "Human Gate record is missing")
        if reviewer_id in {
            control.requester_id, control.approver_id, control.signed_approval_principal_id,
        }:
            raise PaidReportReviewRejected(403, "report reviewer must be distinct from requester and execution approver")
        if order.status != "EXECUTED_REVIEW_REQUIRED":
            raise PaidReportReviewRejected(409, "order is not awaiting customer report review")
        existing = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
            CheckoutReportReview.tenant_id == tenant_id,
        ))
        if existing is not None:
            raise PaidReportReviewRejected(409, "report has already been reviewed")
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == order_id,
            CheckoutExecutionJob.tenant_id == tenant_id,
        ))
        if job is None or job.status != "EXECUTED_REVIEW_REQUIRED":
            raise PaidReportReviewRejected(409, "execution job is not awaiting customer report review")
        try:
            job_result = json.loads(job.result_json or "")
        except (ValueError, TypeError):
            raise PaidReportReviewRejected(409, "stored execution result is unavailable") from None
        if not isinstance(job_result, dict) or job_result.get("status") != "EXECUTED_REVIEW_REQUIRED":
            raise PaidReportReviewRejected(409, "stored execution result is not reviewable")
        for key in ("nina_status", "igor_status", "provenance_status", "replay_status"):
            if job_result.get(key) != "VERIFIED":
                raise PaidReportReviewRejected(409, f"report failed independent execution check: {key}")

        report = job_result.get("report")
        decision_report = report.get("decision_report") if isinstance(report, dict) else None
        nested_decision_digest = decision_report.get("report_sha256") if isinstance(decision_report, dict) else None
        if (
            not isinstance(report, dict)
            or report.get("order_id") != order_id
            or report.get("execution_job_id") != job.id
            or job_result.get("decision_report_sha256") != nested_decision_digest
            or _verified_report_digest(report) != nested_decision_digest
            or not isinstance(job_result.get("customer_report_sha256"), str)
            or _verified_customer_report_digest(report) != job_result.get("customer_report_sha256")
        ):
            raise PaidReportReviewRejected(409, "stored customer report package is invalid or mismatched")

        _rows, records = _tenant_records(db, tenant_id)
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            raise PaidReportReviewRejected(409, f"tenant evidence chain is invalid: {chain_reason}")
        _require_runtime_result_evidence(records, report, order, job, control.requester_id)
        if not records:
            raise PaidReportReviewRejected(409, "tenant Evidence chain is empty")
        completion = []
        for record in records:
            if record["record_type"] != "revenue.execution_completed":
                continue
            try:
                payload = json.loads(record["payload_json"])
            except (ValueError, TypeError):
                raise PaidReportReviewRejected(409, "execution completion evidence is invalid") from None
            if isinstance(payload, dict) and payload.get("order_id") == order_id and payload.get("execution_job_id") == job.id:
                completion.append((record, payload))
        if len(completion) != 1:
            raise PaidReportReviewRejected(409, "unique trusted execution-completion evidence is required")
        completion_record, completion_payload = completion[0]
        if (
            not trusted_record(completion_record)
            or completion_payload.get("decision_report_sha256") != nested_decision_digest
            or completion_payload.get("customer_report_sha256") != job_result.get("customer_report_sha256")
            or completion_payload.get("status") != "EXECUTED_REVIEW_REQUIRED"
        ):
            raise PaidReportReviewRejected(409, "execution Evidence does not bind the customer report package")

        return {
            "status": "REPORT_PREVIEW_READY",
            "order_id": order_id,
            "execution_job_id": job.id,
            "tip_hash": records[-1]["record_hash"],
            "report_sha256": job_result["customer_report_sha256"],
            "decision_report_sha256": nested_decision_digest,
            "report": report,
            "read_only": True,
            "approval_created": False,
            "customer_delivery": "NOT_DELIVERED",
        }


def approve_paid_order_report(*, tenant_id: str, reviewer_id: str, order_id: str,
                              tip_hash: str, report_sha256: str, reason: str) -> dict:
    try:
        require_human_gate_v1()
    except HumanGateUnavailable as exc:
        raise PaidReportReviewRejected(503, str(exc)) from exc
    if not all(isinstance(value, str) and value.strip() for value in (
        tenant_id, reviewer_id, order_id, tip_hash, report_sha256, reason
    )):
        raise PaidReportReviewRejected(400, "order, reviewer, report digest, evidence tip and reason are required")
    if re.fullmatch(r"[0-9a-f]{64}", tip_hash) is None or re.fullmatch(r"[0-9a-f]{64}", report_sha256) is None:
        raise PaidReportReviewRejected(400, "report_sha256 and tip_hash must be lowercase SHA-256 digests")
    if len(reason.strip()) > 1000:
        raise PaidReportReviewRejected(400, "review reason exceeds 1000 characters")

    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.id == order_id,
            CheckoutOrder.tenant_id == tenant_id,
        ).with_for_update())
        if order is None:
            raise PaidReportReviewRejected(404, "paid order not found")
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ).with_for_update())
        reviewer = db.get(ApiKey, reviewer_id)
        if reviewer is None or reviewer.tenant_id != tenant_id or reviewer.role != "report_reviewer":
            raise PaidReportReviewRejected(403, "a tenant-scoped report_reviewer API identity is required")
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == order_id,
            CheckoutExecutionJob.tenant_id == tenant_id,
        ).with_for_update())
        if control is None or job is None:
            raise PaidReportReviewRejected(409, "execution or Human Gate record is missing")
        if reviewer_id in {
            control.requester_id, control.approver_id, control.signed_approval_principal_id,
        }:
            raise PaidReportReviewRejected(403, "report reviewer must be distinct from requester and execution approver")
        if order.status != "EXECUTED_REVIEW_REQUIRED" or job.status != "EXECUTED_REVIEW_REQUIRED":
            raise PaidReportReviewRejected(409, "order is not awaiting customer report review")
        existing = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
            CheckoutReportReview.tenant_id == tenant_id,
        ).with_for_update())
        if existing is not None:
            raise PaidReportReviewRejected(409, "report has already been reviewed")
        try:
            job_result = json.loads(job.result_json or "")
        except (ValueError, TypeError):
            raise PaidReportReviewRejected(409, "stored execution result is unavailable") from None
        if not isinstance(job_result, dict) or job_result.get("status") != "EXECUTED_REVIEW_REQUIRED":
            raise PaidReportReviewRejected(409, "stored execution result is not reviewable")
        for key in ("nina_status", "igor_status", "provenance_status", "replay_status"):
            if job_result.get(key) != "VERIFIED":
                raise PaidReportReviewRejected(409, f"report failed independent execution check: {key}")
        report = job_result.get("report")
        decision_report = report.get("decision_report") if isinstance(report, dict) else None
        stored_decision_digest = job_result.get("decision_report_sha256")
        nested_decision_digest = decision_report.get("report_sha256") if isinstance(decision_report, dict) else None
        stored_customer_digest = job_result.get("customer_report_sha256")
        computed_decision_digest = _verified_report_digest(report)
        computed_customer_digest = _verified_customer_report_digest(report)
        if (
            not isinstance(report, dict)
            or not isinstance(stored_decision_digest, str)
            or stored_decision_digest != nested_decision_digest
            or computed_decision_digest != nested_decision_digest
            or not isinstance(stored_customer_digest, str)
            or stored_customer_digest != report_sha256
            or computed_customer_digest != report_sha256
            or report.get("order_id") != order_id
            or report.get("execution_job_id") != job.id
        ):
            raise PaidReportReviewRejected(409, "full customer report digest does not match the independently recomputed package")

        rows, records = _tenant_records(db, tenant_id)
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            raise PaidReportReviewRejected(409, f"tenant evidence chain is invalid: {chain_reason}")
        _require_runtime_result_evidence(records, report, order, job, control.requester_id)
        if not records or records[-1]["record_hash"] != tip_hash:
            raise PaidReportReviewRejected(409, "evidence tip is stale or unknown")
        completion = []
        for record in records:
            if record["record_type"] != "revenue.execution_completed":
                continue
            try:
                payload = json.loads(record["payload_json"])
            except (ValueError, TypeError):
                raise PaidReportReviewRejected(409, "execution completion evidence is invalid") from None
            if isinstance(payload, dict) and payload.get("order_id") == order_id and payload.get("execution_job_id") == job.id:
                completion.append((record, payload))
        if len(completion) != 1:
            raise PaidReportReviewRejected(409, "unique trusted execution-completion evidence is required")
        completion_record, completion_payload = completion[0]
        if (
            not trusted_record(completion_record)
            or completion_payload.get("decision_report_sha256") != nested_decision_digest
            or completion_payload.get("customer_report_sha256") != report_sha256
            or completion_payload.get("status") != "EXECUTED_REVIEW_REQUIRED"
        ):
            raise PaidReportReviewRejected(409, "execution evidence does not bind the submitted report digest")

        reviewed_at = int(time.time())
        review = CheckoutReportReview(
            id=str(uuid.uuid4()), order_id=order_id, tenant_id=tenant_id,
            reviewer_id=reviewer_id, status="APPROVED",
            report_sha256=report_sha256, reviewed_tip_hash=tip_hash,
            reason=reason.strip(), reviewed_at=reviewed_at,
        )
        db.add(review)
        approval_record = _append_locked(db, tenant_id, "human.customer_report_approval", {
            "order_id": order_id,
            "tenant_id": tenant_id,
            "execution_job_id": job.id,
            "requester_id": control.requester_id,
            "execution_approver_id": control.approver_id,
            "reviewer_id": reviewer_id,
            "report_sha256": report_sha256,
            "reviewed_tip_hash": tip_hash,
            "execution_completed_evidence_id": completion_record["id"],
            "execution_completed_evidence_hash": completion_record["record_hash"],
            "reason": reason.strip(),
            "decision": "REPORT_APPROVED",
            "reviewed_at": reviewed_at,
        })
        review.approval_evidence_id = approval_record["id"]
        order.status = "REPORT_APPROVED"
        try:
            payment = json.loads(order.payment_result_json or "{}")
        except (ValueError, TypeError):
            payment = {}
        if isinstance(payment, dict):
            payment.update({
                "status": "REPORT_APPROVED",
                "report_review_status": "APPROVED",
                "report_sha256": report_sha256,
                "customer_delivery": "NOT_DELIVERED",
            })
            order.payment_result_json = json.dumps(payment, sort_keys=True)
        db.commit()

    return {
        "status": "REPORT_APPROVED",
        "order_id": order_id,
        "reviewer_id": reviewer_id,
        "report_sha256": report_sha256,
        "review_evidence_id": approval_record["id"],
        "customer_delivery": "NOT_DELIVERED",
    }


def deliver_paid_order_report(*, tenant_id: str, requester_id: str, order_id: str) -> dict:
    """Release only after re-verifying the distinct signed OIDC report approval."""
    with SessionLocal() as db:
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.id == order_id, CheckoutOrder.tenant_id == tenant_id,
        ))
        if order is None:
            raise PaidReportReviewRejected(404, "paid order not found")
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if control is None or requester_id != control.requester_id:
            raise PaidReportReviewRejected(403, "only the original order requester may retrieve this report")
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
            CheckoutReportReview.tenant_id == tenant_id,
        ))
        if review is None or review.status != "APPROVED":
            raise PaidReportReviewRejected(409, "customer report has not been independently approved")

        begin_write_transaction(db, tenant_id=tenant_id)
        lock_tenant_human_gate_memberships(db, tenant_id)
        # Re-read after the membership lock: the earlier order/control/review
        # objects were loaded before the transaction-wide revocation barrier.
        db.expire_all()
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.id == order_id, CheckoutOrder.tenant_id == tenant_id,
        ).with_for_update())
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ).with_for_update())
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
            CheckoutReportReview.tenant_id == tenant_id,
        ).with_for_update())
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == order_id,
            CheckoutExecutionJob.tenant_id == tenant_id,
        ).with_for_update())
        if review is None or review.status != "APPROVED" or job is None or control is None:
            raise PaidReportReviewRejected(409, "approved report, Human Gate or execution record is unavailable")
        if (
            order is None
            or order.tenant_id != tenant_id
            or control.tenant_id != tenant_id
            or control.order_id != order_id
            or control.requester_id != requester_id
        ):
            raise PaidReportReviewRejected(403, "report is not bound to the original requester")
        try:
            job_result = json.loads(job.result_json or "")
        except (ValueError, TypeError):
            raise PaidReportReviewRejected(409, "stored report is unavailable") from None
        report = job_result.get("report") if isinstance(job_result, dict) else None
        decision_report = report.get("decision_report") if isinstance(report, dict) else None
        nested_decision_digest = decision_report.get("report_sha256") if isinstance(decision_report, dict) else None
        if (
            not isinstance(report, dict)
            or report.get("order_id") != order_id
            or report.get("execution_job_id") != job.id
            or job_result.get("customer_report_sha256") != review.report_sha256
            or _verified_customer_report_digest(report) != review.report_sha256
            or job_result.get("decision_report_sha256") != nested_decision_digest
            or _verified_report_digest(report) != nested_decision_digest
        ):
            raise PaidReportReviewRejected(409, "approved customer report package no longer matches the independently recomputed execution result")

        rows, records = _tenant_records(db, tenant_id)
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            raise PaidReportReviewRejected(409, f"tenant evidence chain is invalid: {chain_reason}")
        _require_runtime_result_evidence(records, report, order, job, requester_id)
        approval_evidence_payload = _trusted_review_evidence_payload(records, review, order_id)
        if approval_evidence_payload is None:
            raise PaidReportReviewRejected(409, "trusted signed report approval evidence is missing or mismatched")

        try:
            from .runtime_provenance import runtime_source_commit
            from .signed_approval_runtime import (
                SignedApprovalRuntimeRejected,
                verify_customer_report_signed_approval,
            )
            verify_customer_report_signed_approval(
                db,
                review=review,
                order=order,
                control=control,
                job=job,
                evidence_rows=records,
                approval_evidence_payload=approval_evidence_payload,
                current_source_commit=runtime_source_commit(),
            )
        except SignedApprovalRuntimeRejected as exc:
            raise PaidReportReviewRejected(409, f"signed report approval verification failed: {exc}") from None

        if review.delivery_evidence_id:
            delivery_rows = [row for row in records if row["id"] == review.delivery_evidence_id]
            if len(delivery_rows) != 1 or delivery_rows[0]["record_type"] != "revenue.report_delivered" or not trusted_record(delivery_rows[0]):
                raise PaidReportReviewRejected(409, "trusted report delivery evidence is missing or mismatched")
            try:
                delivery_payload = json.loads(delivery_rows[0]["payload_json"])
            except (ValueError, TypeError):
                raise PaidReportReviewRejected(409, "trusted report delivery evidence payload is invalid") from None
            if (
                not isinstance(delivery_payload, dict)
                or delivery_payload.get("order_id") != order_id
                or delivery_payload.get("requester_id") != requester_id
                or delivery_payload.get("report_sha256") != review.report_sha256
                or delivery_payload.get("review_evidence_id") != review.approval_evidence_id
                or delivery_payload.get("signed_approval_envelope_sha256") != review.signed_approval_envelope_sha256
                or delivery_payload.get("approval_id") != review.signed_approval_id
                or delivery_payload.get("nonce_ledger_id") != review.nonce_ledger_id
            ):
                raise PaidReportReviewRejected(409, "report delivery Evidence does not bind the signed release approval")
            evidence_id = review.delivery_evidence_id
        else:
            delivered_at = int(time.time())
            delivery = _append_locked(db, tenant_id, "revenue.report_delivered", {
                "order_id": order_id,
                "tenant_id": tenant_id,
                "execution_job_id": job.id,
                "requester_id": requester_id,
                "reviewer_id": review.signed_reviewer_principal_id,
                "report_sha256": review.report_sha256,
                "review_evidence_id": review.approval_evidence_id,
                "signed_approval_envelope_sha256": review.signed_approval_envelope_sha256,
                "approval_id": review.signed_approval_id,
                "operation_id": review.signed_operation_id,
                "nonce_ledger_id": review.nonce_ledger_id,
                "delivery_channel": "authenticated_api",
                "delivered_at": delivered_at,
            })
            review.delivery_evidence_id = delivery["id"]
            review.delivered_at = delivered_at
            order.status = "REPORT_DELIVERED"
            try:
                payment = json.loads(order.payment_result_json or "{}")
            except (ValueError, TypeError):
                payment = {}
            if isinstance(payment, dict):
                payment.update({"status": "REPORT_DELIVERED", "customer_delivery": "DELIVERED"})
                order.payment_result_json = json.dumps(payment, sort_keys=True)
            evidence_id = delivery["id"]
            db.commit()
        return {
            "status": "REPORT_DELIVERED",
            "order_id": order_id,
            "report_sha256": review.report_sha256,
            "delivery_evidence_id": evidence_id,
            "report": report,
        }
