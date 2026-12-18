"""Independent report review and authenticated customer delivery for paid OLA orders."""
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from .database import SessionLocal, begin_write_transaction, lock_tenant_human_gate_memberships
from .hashchain import canonical_json
from .evidence_writer import append_evidence_v4_locked
from .igor_evidence_verifier import verify_chain, trusted_record
from .human_gate import HumanGateUnavailable, require_human_gate_v1
from .approval_contract_v1 import approval_is_current, validate_approval_semantics, verify_signed_approval_envelope
from .signed_approval_runtime import _current_membership, _trusted_public_keys, _trusted_key_principals, signed_envelope_sha256
from .models import (
    CheckoutExecutionJob,
    CheckoutOrder,
    CheckoutOrderControl,
    CheckoutReportReview,
    HumanGateApprovalNonce,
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
    if not isinstance(report, dict):
        return None
    decision_report = report.get("decision_report")
    if not isinstance(decision_report, dict):
        return None
    material = dict(decision_report)
    supplied = material.pop("report_sha256", None)
    computed = hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()
    return computed if supplied == computed else None



def _trusted_review_evidence(db, records, review, order_id):
    """Verify the stored Ed25519 report approval and current OLA memberships."""
    matches = [row for row in records if row["id"] == review.approval_evidence_id]
    if len(matches) != 1:
        return False
    row = matches[0]
    if row["record_type"] != "human.customer_report_approval" or not trusted_record(row):
        return False
    try:
        event = json.loads(row["payload_json"])
        envelope = event.get("signed_approval_envelope")
        if not isinstance(event, dict) or not isinstance(envelope, dict):
            return False
        payload = envelope["payload"]
        reviewer = payload["reviewer"]
        author = payload["author"]
        prior = payload["prior_approvers"]
        if not isinstance(prior, list) or len(prior) != 1:
            return False
        execution_approver = prior[0]

        public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(public_keys)
        verify_signed_approval_envelope(envelope, public_keys)
        if key_principals.get(envelope["signature"]["key_id"]) != reviewer["principal_id"]:
            return False

        issued_at = datetime.fromisoformat(payload["issued_at"].replace("Z", "+00:00"))
        validate_approval_semantics(payload, now=issued_at)
        if not approval_is_current(payload, now=issued_at):
            return False

        tenant_id = review.tenant_id
        if (
            payload["tenant_id"] != tenant_id
            or payload["request"]["action"] != "APPROVE_CUSTOMER_REPORT"
            or payload["request"]["resource_type"] != "customer_report"
            or payload["request"]["resource_id"] != order_id
            or payload["request"]["sha256"] != review.report_sha256
            or payload["effect"]["action"] != "RELEASE_REPORT_TO_ORIGINAL_REQUESTER"
            or payload["effect"]["target_id"] != order_id
            or payload["effect"]["target_sha256"] != review.report_sha256
            or payload["decision"] != "ALLOW"
            or payload["effect_authorized"] is not True
            or author["role"] != "requester"
            or reviewer["role"] != "report_reviewer"
            or execution_approver["role"] != "execution_approver"
            or reviewer["principal_id"] != review.reviewer_id
            or event.get("reviewer_id") != review.reviewer_id
            or event.get("report_sha256") != review.report_sha256
            or event.get("reviewed_tip_hash") != review.reviewed_tip_hash
            or event.get("decision") != "REPORT_APPROVED"
            or event.get("approval_id") != payload["approval_id"]
            or event.get("operation_id") != payload["operation_id"]
            or event.get("nonce") != payload["nonce"]
            or event.get("signed_approval_envelope_sha256") != signed_envelope_sha256(envelope)
            or event.get("reviewed_at") != review.reviewed_at
        ):
            return False

        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if (
            control is None
            or author["principal_id"] != control.requester_id
            or execution_approver["principal_id"] != control.signed_approval_principal_id
            or event.get("requester_id") != control.requester_id
            or event.get("execution_approver_id") != control.signed_approval_principal_id
        ):
            return False

        by_id = {item["id"]: item for item in records}
        references = payload["evidence"]["records"]
        if not references or references[-1]["record_hash"] != payload["evidence"]["tip_hash"]:
            return False
        for reference in references:
            stored = by_id.get(reference["id"])
            if (
                stored is None
                or stored["seq"] != reference["sequence"]
                or stored["record_type"] != reference["record_type"]
                or stored["record_hash"] != reference["record_hash"]
            ):
                return False
        approval_id = event.get("execution_approval_evidence_id")
        completion_id = event.get("execution_completed_evidence_id")
        if (
            not isinstance(approval_id, str)
            or not isinstance(completion_id, str)
            or approval_id not in by_id
            or completion_id not in by_id
            or by_id[approval_id]["record_type"] != "human.revenue_execution_approval"
            or by_id[completion_id]["record_type"] != "revenue.execution_completed"
            or event.get("execution_approval_evidence_hash") != by_id[approval_id]["record_hash"]
            or event.get("execution_completed_evidence_hash") != by_id[completion_id]["record_hash"]
            or {item["id"] for item in references} != {
                approval_id, completion_id, references[-1]["id"],
            }
        ):
            return False

        _current_membership(
            db, author, expected_tenant=tenant_id,
            expected_role="requester", label="report approval author",
        )
        _current_membership(
            db, execution_approver, expected_tenant=tenant_id,
            expected_role="execution_approver", label="prior execution approver",
        )
        _current_membership(
            db, reviewer, expected_tenant=tenant_id,
            expected_role="report_reviewer", label="report reviewer",
        )
        nonce_row = db.scalar(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == tenant_id,
            HumanGateApprovalNonce.approval_id == payload["approval_id"],
            HumanGateApprovalNonce.nonce == payload["nonce"],
            HumanGateApprovalNonce.operation_id == payload["operation_id"],
            HumanGateApprovalNonce.action == "APPROVE_CUSTOMER_REPORT",
            HumanGateApprovalNonce.resource_type == "customer_report",
            HumanGateApprovalNonce.resource_id == order_id,
            HumanGateApprovalNonce.envelope_sha256 == signed_envelope_sha256(envelope),
            HumanGateApprovalNonce.consumed_at == review.reviewed_at,
        ))
        if nonce_row is None:
            return False
        return True
    except Exception:
        return False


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
        if reviewer_id in {control.requester_id, control.approver_id}:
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
        stored_digest = job_result.get("decision_report_sha256")
        nested_digest = decision_report.get("report_sha256") if isinstance(decision_report, dict) else None
        computed_digest = _verified_report_digest(report)
        if (
            not isinstance(report, dict)
            or not isinstance(stored_digest, str)
            or stored_digest != report_sha256
            or nested_digest != report_sha256
            or computed_digest != report_sha256
        ):
            raise PaidReportReviewRejected(409, "report digest does not match the independently recomputed report")

        rows, records = _tenant_records(db, tenant_id)
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            raise PaidReportReviewRejected(409, f"tenant evidence chain is invalid: {chain_reason}")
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
            or completion_payload.get("decision_report_sha256") != report_sha256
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
        if review is None or review.status != "APPROVED" or job is None:
            raise PaidReportReviewRejected(409, "approved report or execution record is unavailable")
        if order is None or order.tenant_id != tenant_id or control is None or control.requester_id != requester_id:
            raise PaidReportReviewRejected(403, "report is not bound to the original requester")
        try:
            job_result = json.loads(job.result_json or "")
        except (ValueError, TypeError):
            raise PaidReportReviewRejected(409, "stored report is unavailable") from None
        report = job_result.get("report") if isinstance(job_result, dict) else None
        if (
            not isinstance(report, dict)
            or job_result.get("decision_report_sha256") != review.report_sha256
            or _verified_report_digest(report) != review.report_sha256
        ):
            raise PaidReportReviewRejected(409, "approved report no longer matches the independently recomputed execution result")

        rows, records = _tenant_records(db, tenant_id)
        chain_ok, chain_reason = verify_chain(records)
        if not chain_ok:
            raise PaidReportReviewRejected(409, f"tenant evidence chain is invalid: {chain_reason}")
        if not _trusted_review_evidence(db, records, review, order_id):
            raise PaidReportReviewRejected(409, "trusted report approval evidence is missing or mismatched")

        if review.delivery_evidence_id:
            delivery_rows = [row for row in records if row["id"] == review.delivery_evidence_id]
            if len(delivery_rows) != 1 or delivery_rows[0]["record_type"] != "revenue.report_delivered" or not trusted_record(delivery_rows[0]):
                raise PaidReportReviewRejected(409, "trusted report delivery evidence is missing or mismatched")
            evidence_id = review.delivery_evidence_id
        else:
            delivered_at = int(time.time())
            delivery = _append_locked(db, tenant_id, "revenue.report_delivered", {
                "order_id": order_id,
                "tenant_id": tenant_id,
                "execution_job_id": job.id,
                "requester_id": requester_id,
                "reviewer_id": review.reviewer_id,
                "report_sha256": review.report_sha256,
                "review_evidence_id": review.approval_evidence_id,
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
