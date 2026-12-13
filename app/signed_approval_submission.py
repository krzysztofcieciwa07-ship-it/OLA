"""External Signed Approval v1 intake for tenant-scoped paid orders.

The caller must authenticate the OIDC bearer token before calling this
service. The private Ed25519 signing key stays outside OLA; this service only
verifies an externally signed envelope and atomically records the approval and
single execution outbox job. It does not execute the job or consume its nonce.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from .approval_contract_v1 import (
    ApprovalContractError,
    approval_is_current,
    oidc_session_fingerprint,
    signing_input,
    validate_approval_semantics,
    verify_signed_approval_envelope,
)
from .approval_nonce_ledger import (
    ApprovalNonceLedgerUnavailable,
    ApprovalNonceReplayError,
    PostgresApprovalNonceLedger,
)
from .approval_identity import VerifiedSubject
from .approval_membership import (
    HumanGateMembershipError,
    resolve_human_gate_membership,
)
from .database import begin_write_transaction, lock_tenant_human_gate_memberships
from .evidence_writer import append_evidence_v4_locked
from .igor_evidence_verifier import trusted_record
from .models import (
    ApiKey,
    CheckoutExecutionJob,
    CheckoutOrder,
    CheckoutOrderControl,
    CheckoutReportReview,
    EvidenceRecord,
    HumanGateApprovalNonce,
    HumanGateMembership,
)
from .order_approval import _validate_paid_order
from .runtime_provenance import runtime_source_commit
from .vantage_adapter import VantageAdapterError, ensure_vantage_order_assessment
from .signed_approval_runtime import (
    SignedApprovalRuntimeRejected,
    _trusted_public_keys,
    _trusted_key_principals,
    signed_envelope_sha256,
    verify_paid_order_signed_approval,
)


class SignedApprovalSubmissionRejected(ValueError):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


_PAYLOAD_KEYS = {
    "schema", "approval_id", "tenant_id", "operation_id", "request", "effect",
    "decision", "effect_authorized", "execution_observed", "author", "reviewer",
    "prior_approvers", "reviewer_authentication", "policy", "evidence", "runtime",
    "reason", "nonce", "issued_at", "expires_at", "closure",
}
_ACTOR_KEYS = {
    "principal_id", "tenant_id", "issuer", "subject_fingerprint",
    "fingerprint_key_id", "role", "membership_version",
}
_MAX_ENVELOPE_BYTES = 66_000
_MAX_REASON_CHARS = 1000
_MAX_STEP_UP_AGE_SECONDS = 300


def _utc_now() -> datetime:
    """Return a fresh UTC clock reading; injectable for lock-wait expiry tests."""
    return datetime.now(timezone.utc)






def _strict_object(value, expected: set[str], name: str) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise SignedApprovalSubmissionRejected(400, f"signed approval {name} shape is invalid")
    return value


def _identity_fingerprint_config() -> tuple[bytes, str]:
    encoded = os.getenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_B64", "")
    key_id = os.getenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID", "")
    if (
        not isinstance(encoded, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{43,}", encoded) is None
        or not isinstance(key_id, str)
        or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key_id) is None
    ):
        raise SignedApprovalSubmissionRejected(
            503, "Human Gate identity fingerprint key is not configured"
        )
    try:
        key = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    except (ValueError, base64.binascii.Error):
        raise SignedApprovalSubmissionRejected(
            503, "Human Gate identity fingerprint key is invalid"
        ) from None
    if len(key) < 32 or base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii") != encoded:
        raise SignedApprovalSubmissionRejected(
            503, "Human Gate identity fingerprint key must be canonical base64url and at least 32 bytes"
        )
    return key, key_id


def _required_step_up_policy() -> tuple[str, frozenset[str]]:
    acr = os.getenv("OLA_APPROVAL_REQUIRED_ACR", "")
    amr = frozenset(
        item.strip()
        for item in os.getenv("OLA_APPROVAL_REQUIRED_AMR", "").split(",")
        if item.strip()
    )
    if (
        not isinstance(acr, str)
        or not acr
        or len(acr) > 256
        or not amr
        or any(len(item) > 64 for item in amr)
    ):
        raise SignedApprovalSubmissionRejected(
            503, "Human Gate step-up authentication policy is not configured"
        )
    return acr, amr


def _actor_matches_membership(actor: dict, membership: HumanGateMembership | None, *, tenant_id: str, role: str):
    if (
        membership is None
        or membership.id != actor["principal_id"]
        or membership.tenant_id != tenant_id
        or actor["tenant_id"] != tenant_id
        or membership.issuer != actor["issuer"]
        or membership.subject_fingerprint != actor["subject_fingerprint"]
        or membership.fingerprint_key_id != actor["fingerprint_key_id"]
        or membership.role != role
        or actor["role"] != role
        or membership.membership_version != actor["membership_version"]
        or membership.active is not True
        or membership.revoked_at is not None
    ):
        raise SignedApprovalSubmissionRejected(
            403, f"current {role} membership does not match the signed approval"
        )


def _validate_live_reviewer_session(
    payload: dict,
    verified_subject: VerifiedSubject,
    *,
    fingerprint_key: bytes,
    fingerprint_key_id: str,
    now: datetime,
):
    reviewer = payload["reviewer"]
    authentication = payload["reviewer_authentication"]
    required_acr, required_amr = _required_step_up_policy()
    if (
        verified_subject.auth_time is None
        or verified_subject.acr is None
        or not verified_subject.amr
        or verified_subject.session_id is None
    ):
        raise SignedApprovalSubmissionRejected(
            401, "OIDC bearer token lacks required step-up or session claims"
        )
    if (
        verified_subject.acr != required_acr
        or not required_amr.issubset(set(verified_subject.amr))
        or authentication.get("acr") != verified_subject.acr
        or tuple(authentication.get("amr", ())) != tuple(verified_subject.amr)
    ):
        raise SignedApprovalSubmissionRejected(
            403, "live OIDC reviewer step-up claims do not match the signed approval"
        )
    now_seconds = int(now.timestamp())
    if (
        verified_subject.auth_time > now_seconds
        or now_seconds - verified_subject.auth_time > _MAX_STEP_UP_AGE_SECONDS
    ):
        raise SignedApprovalSubmissionRejected(
            401, "OIDC reviewer step-up authentication is too old or in the future"
        )
    live_auth_time = datetime.fromtimestamp(
        verified_subject.auth_time, tz=timezone.utc,
    ).isoformat(timespec="seconds").replace("+00:00", "Z")
    if authentication.get("auth_time") != live_auth_time:
        raise SignedApprovalSubmissionRejected(
            403, "signed approval auth_time does not match the live OIDC session"
        )
    session = oidc_session_fingerprint(
        fingerprint_key,
        fingerprint_key_id,
        verified_subject.tenant_id,
        verified_subject.issuer,
        verified_subject.subject,
        verified_subject.session_id,
    )
    if (
        authentication.get("session_fingerprint") != session["value"]
        or reviewer.get("issuer") != verified_subject.issuer
        or reviewer.get("tenant_id") != verified_subject.tenant_id
    ):
        raise SignedApprovalSubmissionRejected(
            403, "signed approval reviewer is not bound to the live OIDC session"
        )




def prepare_signed_paid_order_approval_challenge(
    db,
    *,
    order_id: str,
    reason: str,
    verified_subject: VerifiedSubject,
    now: datetime | None = None,
) -> dict:
    """Prepare Signed Approval v1 bytes after recording the optional Vantage advisory.

    The challenge does not persist an approval or execution job, consume a nonce,
    or sign bytes. When Vantage advisory mode is enabled, this step records one
    task-bound AFE assessment in OLA Evidence before selecting the signed tip.
    The OLA Human Gate remains the sole execution-approval authority.
    """
    if db.get_bind().dialect.name != "postgresql":
        raise SignedApprovalSubmissionRejected(
            503, "signed Human Gate approval challenges require PostgreSQL"
        )
    if not isinstance(order_id, str):
        raise SignedApprovalSubmissionRejected(400, "order_id is invalid")
    try:
        normalized_order_id = str(uuid.UUID(order_id))
    except (ValueError, TypeError, AttributeError):
        raise SignedApprovalSubmissionRejected(400, "order_id must be a UUID") from None
    if normalized_order_id != order_id:
        raise SignedApprovalSubmissionRejected(400, "order_id must be a canonical lowercase UUID")
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > _MAX_REASON_CHARS:
        raise SignedApprovalSubmissionRejected(400, "approval reason must contain 1 to 1000 characters")
    if not isinstance(verified_subject, VerifiedSubject):
        raise SignedApprovalSubmissionRejected(401, "verified OIDC reviewer identity is required")

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() != timezone.utc.utcoffset(current):
        raise SignedApprovalSubmissionRejected(500, "approval validation clock must be timezone-aware UTC")

    fingerprint_key, fingerprint_key_id = _identity_fingerprint_config()
    source_commit = runtime_source_commit()
    policy_version = os.getenv("OLA_APPROVAL_POLICY_VERSION", "")
    policy_sha256 = os.getenv("OLA_APPROVAL_POLICY_SHA256", "")
    required_acr, required_amr = _required_step_up_policy()
    if (
        not isinstance(source_commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", source_commit) is None
        or not policy_version
        or re.fullmatch(r"[0-9a-f]{64}", policy_sha256) is None
    ):
        raise SignedApprovalSubmissionRejected(
            503, "current runtime source or approval policy is not configured"
        )
    if (
        verified_subject.tenant_id is None
        or verified_subject.issuer is None
        or verified_subject.subject is None
        or verified_subject.auth_time is None
        or verified_subject.acr != required_acr
        or not required_amr.issubset(set(verified_subject.amr))
        or not verified_subject.session_id
    ):
        raise SignedApprovalSubmissionRejected(
            401, "OIDC bearer token lacks the required reviewer step-up session"
        )
    now_seconds = int(current.timestamp())
    if (
        verified_subject.auth_time > now_seconds
        or now_seconds - verified_subject.auth_time > _MAX_STEP_UP_AGE_SECONDS
    ):
        raise SignedApprovalSubmissionRejected(
            401, "OIDC reviewer step-up authentication is too old or in the future"
        )

    try:
        resolved_reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=verified_subject.tenant_id,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="execution_approver",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None

    requester_id = None
    with db.no_autoflush:
        control_hint = db.scalar(
            select(CheckoutOrderControl).where(
                CheckoutOrderControl.order_id == order_id,
                CheckoutOrderControl.tenant_id == verified_subject.tenant_id,
            )
        )
    if control_hint is None:
        raise SignedApprovalSubmissionRejected(404, "paid order not found")

    author_membership = db.get(HumanGateMembership, control_hint.requester_id)
    if (
        author_membership is None
        or author_membership.id != control_hint.requester_id
        or author_membership.tenant_id != verified_subject.tenant_id
        or author_membership.role != "requester"
        or author_membership.active is not True
        or author_membership.revoked_at is not None
        or not isinstance(author_membership.membership_version, int)
        or isinstance(author_membership.membership_version, bool)
        or author_membership.membership_version < 1
    ):
        raise SignedApprovalSubmissionRejected(
            403, "original requester does not have a current requester membership"
        )
    if author_membership.id == resolved_reviewer.principal_id:
        raise SignedApprovalSubmissionRejected(403, "request author cannot approve their own order")
    requester_id = author_membership.id
    requester_key = db.get(ApiKey, requester_id)
    if requester_key is None or requester_key.tenant_id != verified_subject.tenant_id:
        raise SignedApprovalSubmissionRejected(
            403, "original requester is not linked to the paid-order technical identity"
        )

    tip_hash = db.scalar(
        select(EvidenceRecord.record_hash)
        .where(EvidenceRecord.tenant_id == verified_subject.tenant_id)
        .order_by(EvidenceRecord.seq.desc())
        .limit(1)
    )
    if not isinstance(tip_hash, str) or re.fullmatch(r"[0-9a-f]{64}", tip_hash) is None:
        raise SignedApprovalSubmissionRejected(409, "tenant evidence chain has no valid current tip")

    try:
        order, control, _payment, checkout_proof, payment_proof, private_task, _rows, records = _validate_paid_order(
            db,
            tenant_id=verified_subject.tenant_id,
            order_id=order_id,
            approver_id=resolved_reviewer.principal_id,
            tip_hash=tip_hash,
            verified_approver_membership=resolved_reviewer,
        )
    except ValueError as exc:
        raise SignedApprovalSubmissionRejected(getattr(exc, "code", 409), str(exc)) from None

    if len(private_task.encode("utf-8")) > 32 * 1024:
        raise SignedApprovalSubmissionRejected(413, "task preview exceeds the 32 KiB Human Gate limit")

    try:
        afe_assessment = ensure_vantage_order_assessment(
            db,
            tenant_id=verified_subject.tenant_id,
            order_id=order_id,
            request_hash=order.request_hash,
            task_text=private_task,
            task_type="risk",
        )
    except VantageAdapterError as exc:
        raise SignedApprovalSubmissionRejected(
            503, f"Vantage advisory assessment is unavailable: {exc}",
        ) from None

    if afe_assessment is not None:
        if afe_assessment.get("decision") == "BLOCK":
            raise SignedApprovalSubmissionRejected(
                403,
                "Vantage advisory returned BLOCK; OLA will not issue an execution-approval challenge",
            )

        # The adapter commits the AFE receipt. That closes PostgreSQL's
        # transaction-local Human Gate RLS setting, so re-resolve both current
        # memberships in the new transaction before refreshing ORM objects.
        try:
            resolved_reviewer = resolve_human_gate_membership(
                db,
                verified_subject,
                resource_tenant_id=verified_subject.tenant_id,
                fingerprint_key=fingerprint_key,
                fingerprint_key_id=fingerprint_key_id,
                required_role="execution_approver",
            )
        except HumanGateMembershipError as exc:
            raise SignedApprovalSubmissionRejected(403, str(exc)) from None

        author_membership = db.get(HumanGateMembership, requester_id)
        if (
            author_membership is None
            or author_membership.id != requester_id
            or author_membership.tenant_id != verified_subject.tenant_id
            or author_membership.role != "requester"
            or author_membership.active is not True
            or author_membership.revoked_at is not None
            or not isinstance(author_membership.membership_version, int)
            or isinstance(author_membership.membership_version, bool)
            or author_membership.membership_version < 1
        ):
            raise SignedApprovalSubmissionRejected(
                403, "original requester does not have a current requester membership"
            )
        if author_membership.id == resolved_reviewer.principal_id:
            raise SignedApprovalSubmissionRejected(403, "request author cannot approve their own order")
        requester_key = db.get(ApiKey, requester_id)
        if requester_key is None or requester_key.tenant_id != verified_subject.tenant_id:
            raise SignedApprovalSubmissionRejected(
                403, "original requester is not linked to the paid-order technical identity"
            )

        # The AFE event append changes the tenant tip. Revalidate the checkout,
        # payment, and complete evidence chain against the new exact tip.
        tip_hash = db.scalar(
            select(EvidenceRecord.record_hash)
            .where(EvidenceRecord.tenant_id == verified_subject.tenant_id)
            .order_by(EvidenceRecord.seq.desc())
            .limit(1)
        )
        if not isinstance(tip_hash, str) or re.fullmatch(r"[0-9a-f]{64}", tip_hash) is None:
            raise SignedApprovalSubmissionRejected(409, "Vantage assessment did not leave a valid Evidence tip")
        try:
            order, control, _payment, checkout_proof, payment_proof, private_task, _rows, records = _validate_paid_order(
                db,
                tenant_id=verified_subject.tenant_id,
                order_id=order_id,
                approver_id=resolved_reviewer.principal_id,
                tip_hash=tip_hash,
                verified_approver_membership=resolved_reviewer,
            )
        except ValueError as exc:
            raise SignedApprovalSubmissionRejected(getattr(exc, "code", 409), str(exc)) from None

    if (
        control.signed_approval_envelope_json
        or control.approval_record_hash
        or control.approver_id is not None
        or control.signed_approval_principal_id is not None
        or db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == order_id
        )) is not None
    ):
        raise SignedApprovalSubmissionRejected(409, "order already has an approval or execution job")

    def actor(membership):
        return {
            "principal_id": membership.id,
            "tenant_id": membership.tenant_id,
            "issuer": membership.issuer,
            "subject_fingerprint": membership.subject_fingerprint,
            "fingerprint_key_id": membership.fingerprint_key_id,
            "role": membership.role,
            "membership_version": membership.membership_version,
        }

    auth_time_text = datetime.fromtimestamp(
        verified_subject.auth_time, tz=timezone.utc,
    ).isoformat(timespec="seconds").replace("+00:00", "Z")
    session_fingerprint = oidc_session_fingerprint(
        fingerprint_key,
        fingerprint_key_id,
        verified_subject.tenant_id,
        verified_subject.issuer,
        verified_subject.subject,
        verified_subject.session_id,
    )["value"]
    checkout_record = {
        "id": checkout_proof["id"],
        "sequence": checkout_proof["seq"],
        "record_type": checkout_proof["record_type"],
        "record_hash": checkout_proof["record_hash"],
    }
    payment_record = {
        "id": payment_proof["id"],
        "sequence": payment_proof["seq"],
        "record_type": payment_proof["record_type"],
        "record_hash": payment_proof["record_hash"],
    }
    evidence_references = [checkout_record, payment_record]
    if afe_assessment is not None:
        afe_rows = [row for row in records if row["id"] == afe_assessment.get("record_id")]
        if (
            len(afe_rows) != 1
            or afe_rows[0]["record_type"] != "afe.vantage_decision"
            or afe_rows[0]["record_hash"] != afe_assessment.get("record_hash")
            or not trusted_record(afe_rows[0])
        ):
            raise SignedApprovalSubmissionRejected(409, "Vantage advisory Evidence is missing or untrusted")
        evidence_references.append({
            "id": afe_rows[0]["id"],
            "sequence": afe_rows[0]["seq"],
            "record_type": afe_rows[0]["record_type"],
            "record_hash": afe_rows[0]["record_hash"],
        })
    tip_record = next(
        (record for record in records if record["record_hash"] == tip_hash),
        None,
    )
    if tip_record is None:
        raise SignedApprovalSubmissionRejected(409, "current evidence tip is missing from the verified chain")
    if tip_record["id"] not in {reference["id"] for reference in evidence_references}:
        if tip_record["seq"] <= payment_proof["seq"]:
            raise SignedApprovalSubmissionRejected(409, "current evidence tip does not follow payment confirmation")
        evidence_references.append({
            "id": tip_record["id"],
            "sequence": tip_record["seq"],
            "record_type": tip_record["record_type"],
            "record_hash": tip_record["record_hash"],
        })
    reviewer_actor = {
        "principal_id": resolved_reviewer.principal_id,
        "tenant_id": resolved_reviewer.tenant_id,
        "issuer": resolved_reviewer.issuer,
        "subject_fingerprint": resolved_reviewer.subject_fingerprint,
        "fingerprint_key_id": resolved_reviewer.fingerprint_key_id,
        "role": resolved_reviewer.role,
        "membership_version": resolved_reviewer.membership_version,
    }
    payload = {
        "schema": "ola.signed-approval/v1",
        "approval_id": str(uuid.uuid4()),
        "tenant_id": order.tenant_id,
        "operation_id": str(uuid.uuid4()),
        "request": {
            "action": "EXECUTE_PAID_ORDER",
            "resource_type": "checkout_order",
            "resource_id": order.id,
            "sha256": order.request_hash,
        },
        "effect": {
            "action": "QUEUE_SINGLE_EXECUTION",
            "target_id": order.id,
            "target_sha256": order.request_hash,
        },
        "decision": "ALLOW",
        "effect_authorized": True,
        "execution_observed": "NOT_STARTED",
        "author": actor(author_membership),
        "reviewer": reviewer_actor,
        "prior_approvers": [],
        "reviewer_authentication": {
            "auth_time": auth_time_text,
            "acr": verified_subject.acr,
            "amr": list(verified_subject.amr),
            "session_fingerprint": session_fingerprint,
        },
        "policy": {"version": policy_version, "sha256": policy_sha256},
        "evidence": {
            "tip_hash": tip_hash,
            "records": evidence_references,
        },
        "runtime": {"source_commit": source_commit},
        "reason": reason.strip(),
        "nonce": str(uuid.uuid4()),
        "issued_at": current.astimezone(timezone.utc).isoformat(
            timespec="seconds",
        ).replace("+00:00", "Z"),
        "expires_at": (current + timedelta(seconds=300)).astimezone(
            timezone.utc,
        ).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "closure": {"operational": "OPEN", "epistemic": "OPEN", "remedial": "OPEN"},
    }
    try:
        validate_approval_semantics(payload, now=current)
        if not approval_is_current(payload, now=current):
            raise ApprovalContractError("newly prepared approval is outside its validity window")
        _validate_live_reviewer_session(
            payload,
            verified_subject,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            now=current,
        )
        trusted_public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(trusted_public_keys)
        key_ids = sorted(
            key_id
            for key_id, principal_id in key_principals.items()
            if principal_id == resolved_reviewer.principal_id
        )
        if not key_ids:
            raise SignedApprovalRuntimeRejected(
                "no trusted Ed25519 signing key is bound to the current OLA reviewer principal"
            )
    except ApprovalContractError as exc:
        raise SignedApprovalSubmissionRejected(409, f"approval challenge contract is invalid: {exc}") from None
    except SignedApprovalRuntimeRejected as exc:
        raise SignedApprovalSubmissionRejected(503, f"approval signing trust configuration is unavailable: {exc}") from None

    signing_bytes = signing_input(payload)
    if len(signing_bytes) > 65_600:
        raise SignedApprovalSubmissionRejected(413, "canonical signing input exceeds size limit")
    return {
        "status": "CHALLENGE_READY",
        "order_id": order.id,
        "order_preview": {
            "order_id": order.id,
            "tenant_id": order.tenant_id,
            "task_text": private_task,
            "task_sha256": order.request_hash,
            "task_byte_length": len(private_task.encode("utf-8")),
        },
        "payload": payload,
        "signing": {
            "algorithm": "Ed25519",
            "domain": "OLA-SIGNED-APPROVAL/v1",
            "key_ids": key_ids,
            "input_encoding": "base64url",
            "input": base64.urlsafe_b64encode(signing_bytes).rstrip(b"=").decode("ascii"),
            "input_sha256": hashlib.sha256(signing_bytes).hexdigest(),
        },
        "expires_at": payload["expires_at"],
        "requires_external_signature": True,
        "private_key_available_in_ola": False,
        "afe_assessment": (
            {
                "status": afe_assessment["status"],
                "decision": afe_assessment["decision"],
                "task_sha256": afe_assessment["task_sha256"],
                "source_commit": afe_assessment["runtime_commit"],
                "record_id": afe_assessment["record_id"],
                "record_hash": afe_assessment["record_hash"],
                "decision_semantically_verified": False,
                "sandbox_isolation_verified": False,
                "vantage_response_signature_verified": False,
                "vantage_runtime_attestation_verified": False,
                "effect_authorization": "NONE",
            }
            if afe_assessment is not None
            else {"status": "NOT_CONFIGURED", "decision": None, "effect_authorization": "NONE"}
        ),
    }


def accept_signed_paid_order_approval(
    db,
    *,
    order_id: str,
    envelope: object,
    verified_subject: VerifiedSubject,
    now: datetime | None = None,
) -> dict:
    """Verify a live OIDC reviewer and atomically queue one signed paid-order job."""
    if db.get_bind().dialect.name != "postgresql":
        raise SignedApprovalSubmissionRejected(
            503, "signed Human Gate approval intake requires PostgreSQL"
        )
    if not isinstance(order_id, str):
        raise SignedApprovalSubmissionRejected(400, "order_id is invalid")
    try:
        order_id = str(uuid.UUID(order_id))
    except (ValueError, TypeError, AttributeError):
        raise SignedApprovalSubmissionRejected(400, "order_id must be a UUID") from None
    if order_id != order_id.lower():
        raise SignedApprovalSubmissionRejected(400, "order_id must be a canonical lowercase UUID")
    if not isinstance(verified_subject, VerifiedSubject):
        raise SignedApprovalSubmissionRejected(401, "verified OIDC reviewer identity is required")

    try:
        encoded = json.dumps(
            envelope, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise SignedApprovalSubmissionRejected(400, "signed approval envelope is invalid JSON data") from None
    if len(encoded) > _MAX_ENVELOPE_BYTES:
        raise SignedApprovalSubmissionRejected(413, "signed approval envelope exceeds size limit")

    current = now or _utc_now()
    if current.tzinfo is None or current.utcoffset() != timezone.utc.utcoffset(current):
        raise SignedApprovalSubmissionRejected(500, "approval validation clock must be timezone-aware UTC")

    fingerprint_key, fingerprint_key_id = _identity_fingerprint_config()

    try:
        trusted_public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(trusted_public_keys)
    except SignedApprovalRuntimeRejected as exc:
        raise SignedApprovalSubmissionRejected(
            503, f"signed approval signing trust configuration is unavailable: {exc}"
        ) from None
    try:
        verify_signed_approval_envelope(envelope, trusted_public_keys)
    except (ApprovalContractError, TypeError, ValueError) as exc:
        raise SignedApprovalSubmissionRejected(401, f"signed approval signature is invalid: {exc}") from None

    payload = envelope["payload"]
    _strict_object(payload, _PAYLOAD_KEYS, "payload")
    _strict_object(payload["author"], _ACTOR_KEYS, "author")
    _strict_object(payload["reviewer"], _ACTOR_KEYS, "reviewer")
    signer_key_id = envelope["signature"]["key_id"]
    if key_principals.get(signer_key_id) != payload["reviewer"]["principal_id"]:
        raise SignedApprovalSubmissionRejected(
            403, "Ed25519 signing key is not bound to the signed OIDC reviewer principal"
        )
    _strict_object(
        payload["request"],
        {"action", "resource_type", "resource_id", "sha256"},
        "request",
    )
    _strict_object(
        payload["effect"],
        {"action", "target_id", "target_sha256"},
        "effect",
    )
    _strict_object(
        payload["reviewer_authentication"],
        {"auth_time", "acr", "amr", "session_fingerprint"},
        "reviewer authentication",
    )
    _strict_object(payload["policy"], {"version", "sha256"}, "policy")
    _strict_object(payload["evidence"], {"tip_hash", "records"}, "evidence")
    _strict_object(payload["runtime"], {"source_commit"}, "runtime")
    _strict_object(
        payload["closure"],
        {"operational", "epistemic", "remedial"},
        "closure",
    )
    if not isinstance(payload["prior_approvers"], list):
        raise SignedApprovalSubmissionRejected(400, "signed approval prior_approvers must be an array")
    for index, actor in enumerate(payload["prior_approvers"]):
        _strict_object(actor, _ACTOR_KEYS, f"prior approver {index}")
    if not isinstance(payload["evidence"]["records"], list):
        raise SignedApprovalSubmissionRejected(400, "signed approval evidence records must be an array")
    for index, record in enumerate(payload["evidence"]["records"]):
        _strict_object(
            record,
            {"id", "sequence", "record_type", "record_hash"},
            f"evidence record {index}",
        )
    if (
        not isinstance(payload["reason"], str)
        or not payload["reason"].strip()
        or len(payload["reason"]) > _MAX_REASON_CHARS
    ):
        raise SignedApprovalSubmissionRejected(400, "signed approval reason is invalid")

    try:
        validate_approval_semantics(payload, now=current)
        if not approval_is_current(payload, now=current):
            raise ApprovalContractError("signed approval is expired or not yet valid")
    except ApprovalContractError as exc:
        raise SignedApprovalSubmissionRejected(400, f"signed approval contract is invalid: {exc}") from None

    if (
        payload["tenant_id"] != verified_subject.tenant_id
        or payload["request"]["action"] != "EXECUTE_PAID_ORDER"
        or payload["request"]["resource_type"] != "checkout_order"
        or payload["request"]["resource_id"] != order_id
        or payload["effect"]["action"] != "QUEUE_SINGLE_EXECUTION"
        or payload["effect"]["target_id"] != order_id
        or payload["effect"]["target_sha256"] != payload["request"]["sha256"]
        or payload["decision"] != "ALLOW"
        or payload["effect_authorized"] is not True
    ):
        raise SignedApprovalSubmissionRejected(
            403, "signed approval does not authorize this exact paid order effect"
        )

    current_source = runtime_source_commit()
    policy_version = os.getenv("OLA_APPROVAL_POLICY_VERSION", "")
    policy_sha256 = os.getenv("OLA_APPROVAL_POLICY_SHA256", "")
    if (
        not isinstance(current_source, str)
        or re.fullmatch(r"[0-9a-f]{40}", current_source) is None
        or payload["runtime"]["source_commit"] != current_source
        or not policy_version
        or re.fullmatch(r"[0-9a-f]{64}", policy_sha256) is None
        or payload["policy"]["version"] != policy_version
        or payload["policy"]["sha256"] != policy_sha256
    ):
        raise SignedApprovalSubmissionRejected(
            409, "signed approval source or policy binding is stale or unavailable"
        )

    try:
        _validate_live_reviewer_session(
            payload,
            verified_subject,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            now=current,
        )
        resolved_reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=payload["tenant_id"],
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="execution_approver",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None

    reviewer = payload["reviewer"]
    if (
        reviewer["principal_id"] != resolved_reviewer.principal_id
        or reviewer["tenant_id"] != resolved_reviewer.tenant_id
        or reviewer["issuer"] != resolved_reviewer.issuer
        or reviewer["subject_fingerprint"] != resolved_reviewer.subject_fingerprint
        or reviewer["fingerprint_key_id"] != resolved_reviewer.fingerprint_key_id
        or reviewer["role"] != resolved_reviewer.role
        or reviewer["membership_version"] != resolved_reviewer.membership_version
    ):
        raise SignedApprovalSubmissionRejected(
            403, "signed reviewer membership does not match the live OIDC membership"
        )

    begin_write_transaction(db, tenant_id=payload["tenant_id"])
    # DB-owner INSERT/UPDATE/DELETE operations are serialized by the matching
    # database trigger. Re-resolve the reviewer after taking that transaction lock.
    lock_tenant_human_gate_memberships(db, payload["tenant_id"])
    try:
        locked_reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=payload["tenant_id"],
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="execution_approver",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None
    if (
        reviewer["principal_id"] != locked_reviewer.principal_id
        or reviewer["tenant_id"] != locked_reviewer.tenant_id
        or reviewer["issuer"] != locked_reviewer.issuer
        or reviewer["subject_fingerprint"] != locked_reviewer.subject_fingerprint
        or reviewer["fingerprint_key_id"] != locked_reviewer.fingerprint_key_id
        or reviewer["role"] != locked_reviewer.role
        or reviewer["membership_version"] != locked_reviewer.membership_version
    ):
        raise SignedApprovalSubmissionRejected(
            403, "signed reviewer membership changed before approval persistence"
        )
    resolved_reviewer = locked_reviewer
    accepted_at = now or _utc_now()
    try:
        validate_approval_semantics(payload, now=accepted_at)
        if not approval_is_current(payload, now=accepted_at):
            raise ApprovalContractError("signed approval expired while waiting for the Human Gate locks")
        _validate_live_reviewer_session(
            payload,
            verified_subject,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            now=accepted_at,
        )
    except ApprovalContractError as exc:
        raise SignedApprovalSubmissionRejected(400, f"signed approval is expired or invalid at commit time: {exc}") from None
    try:
        order, control, payment, checkout_proof, payment_proof, private_task, rows, records = _validate_paid_order(
            db,
            tenant_id=payload["tenant_id"],
            order_id=order_id,
            approver_id=resolved_reviewer.principal_id,
            tip_hash=payload["evidence"]["tip_hash"],
            verified_approver_membership=resolved_reviewer,
        )
    except ValueError as exc:
        raise SignedApprovalSubmissionRejected(
            getattr(exc, "code", 409), str(exc),
        ) from None

    if (
        order.request_hash != payload["request"]["sha256"]
        or hashlib.sha256(private_task.encode("utf-8")).hexdigest() != order.request_hash
        or payload["operation_id"] == order.id
    ):
        raise SignedApprovalSubmissionRejected(
            409, "signed approval request digest or operation binding is invalid"
        )
    if (
        control.signed_approval_envelope_json
        or control.approval_record_hash
        or control.approver_id is not None
        or control.signed_approval_principal_id is not None
    ):
        raise SignedApprovalSubmissionRejected(409, "order already has a signed or legacy approval")
    existing_job = db.scalar(
        select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == order_id)
    )
    if existing_job is not None or db.get(CheckoutExecutionJob, payload["operation_id"]) is not None:
        raise SignedApprovalSubmissionRejected(409, "execution job already exists for this order or operation")

    author = payload["author"]
    author_membership = db.get(HumanGateMembership, control.requester_id)
    _actor_matches_membership(
        author, author_membership, tenant_id=order.tenant_id, role="requester",
    )
    if author["principal_id"] != control.requester_id:
        raise SignedApprovalSubmissionRejected(403, "signed author is not the original order requester")
    requester_key = db.get(ApiKey, control.requester_id)
    if requester_key is None or requester_key.tenant_id != order.tenant_id:
        raise SignedApprovalSubmissionRejected(403, "original requester principal mapping is unavailable")

    rows_by_id = {row["id"]: row for row in records}
    references = payload["evidence"]["records"]
    for ref in references:
        row = rows_by_id.get(ref["id"])
        if (
            row is None
            or row["seq"] != ref["sequence"]
            or row["record_type"] != ref["record_type"]
            or row["record_hash"] != ref["record_hash"]
        ):
            raise SignedApprovalSubmissionRejected(409, "signed approval evidence reference is stale or mismatched")
    if (
        not references
        or references[-1]["record_hash"] != payload["evidence"]["tip_hash"]
        or payload["evidence"]["tip_hash"] != records[-1]["record_hash"]
    ):
        raise SignedApprovalSubmissionRejected(409, "signed approval evidence tip is stale")

    checkout_refs = [ref for ref in references if ref["record_type"] == "stripe.checkout_created"]
    payment_refs = [ref for ref in references if ref["record_type"] == "stripe.payment_confirmed"]
    if (
        len(checkout_refs) != 1
        or len(payment_refs) != 1
        or checkout_refs[0]["id"] != checkout_proof["id"]
        or payment_refs[0]["id"] != payment_proof["id"]
        or checkout_refs[0]["sequence"] >= payment_refs[0]["sequence"]
    ):
        raise SignedApprovalSubmissionRejected(409, "signed approval does not bind the trusted checkout and payment records")

    approval_digest = signed_envelope_sha256(envelope)
    approved_at = int(accepted_at.timestamp())
    approval_payload = {
        "event": "human.revenue_execution_approval",
        "order_id": order.id,
        "tenant_id": order.tenant_id,
        "requester_id": control.requester_id,
        "approver_id": resolved_reviewer.principal_id,
        "approver_role": "execution_approver",
        "reason": payload["reason"],
        "checkout_session_id": order.stripe_session_id,
        "stripe_event_id": payment["event_id"],
        "checkout_evidence_id": checkout_proof["id"],
        "checkout_evidence_hash": checkout_proof["record_hash"],
        "payment_evidence_id": payment_proof["id"],
        "payment_evidence_hash": payment_proof["record_hash"],
        "request_hash": order.request_hash,
        "approved_tip_hash": payload["evidence"]["tip_hash"],
        "source_commit": current_source,
        "approved_at": approved_at,
        "decision": "APPROVED_FOR_EXECUTION",
        "execution_authorized": True,
        "deployment_authorized": False,
        "production_authorized": False,
        "signed_approval_envelope_sha256": approval_digest,
        "approval_id": payload["approval_id"],
        "operation_id": payload["operation_id"],
        "nonce": payload["nonce"],
    }
    approval_record = append_evidence_v4_locked(
        db,
        order.tenant_id,
        "human.revenue_execution_approval",
        approval_payload,
        producer_id="ola_runtime",
    )

    control.status = "APPROVED_FOR_EXECUTION"
    control.signed_approval_principal_id = resolved_reviewer.principal_id
    control.approval_reason = payload["reason"]
    control.approved_tip_hash = payload["evidence"]["tip_hash"]
    control.approval_record_hash = approval_record["record_hash"]
    control.approved_at = approved_at
    control.signed_approval_envelope_json = json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    )
    job = CheckoutExecutionJob(
        id=payload["operation_id"],
        tenant_id=order.tenant_id,
        order_id=order.id,
        approval_record_hash=approval_record["record_hash"],
        task=private_task,
        status="QUEUED",
        attempt_count=0,
    )
    db.add(job)
    db.flush()

    # Re-run exactly the same worker-side verifier against the just-appended
    # approval record before committing the approval/outbox transaction.
    updated_records = [*records, {
        "id": approval_record["id"],
        "tenant_id": order.tenant_id,
        "seq": approval_record["seq"],
        "record_type": "human.revenue_execution_approval",
        "prev_hash": payload["evidence"]["tip_hash"],
        "record_hash": approval_record["record_hash"],
        "payload_json": json.dumps(approval_payload, sort_keys=True, separators=(",", ":")),
    }]
    try:
        verify_paid_order_signed_approval(
            db,
            envelope_json=control.signed_approval_envelope_json,
            order=order,
            control=control,
            job=job,
            evidence_rows=updated_records,
            approval_evidence_payload=approval_payload,
            current_source_commit=current_source,
        )
    except SignedApprovalRuntimeRejected as exc:
        raise SignedApprovalSubmissionRejected(409, str(exc)) from None
    db.commit()
    return {
        "status": "APPROVED_FOR_EXECUTION",
        "order_id": order.id,
        "approval_record_id": approval_record["id"],
        "execution_job_id": job.id,
        "execution": "QUEUED",
        "execution_job_status": "QUEUED",
        "next_gate": "EXECUTION_DISPATCH",
        "deployment_authorized": False,
        "production_authorized": False,
    }


def _report_member_actor(membership: HumanGateMembership) -> dict:
    return {
        "principal_id": membership.id,
        "tenant_id": membership.tenant_id,
        "issuer": membership.issuer,
        "subject_fingerprint": membership.subject_fingerprint,
        "fingerprint_key_id": membership.fingerprint_key_id,
        "role": membership.role,
        "membership_version": membership.membership_version,
    }


def _report_approval_policy() -> tuple[str, str]:
    version = os.getenv("OLA_REPORT_APPROVAL_POLICY_VERSION", "")
    digest = os.getenv("OLA_REPORT_APPROVAL_POLICY_SHA256", "")
    if (
        not isinstance(version, str)
        or not version
        or len(version) > 128
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        raise SignedApprovalSubmissionRejected(
            503, "signed customer-report approval policy is not configured"
        )
    return version, digest


def _parse_signed_payload_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise SignedApprovalSubmissionRejected(400, f"signed approval {field} timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise SignedApprovalSubmissionRejected(400, f"signed approval {field} timestamp is invalid") from None
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise SignedApprovalSubmissionRejected(400, f"signed approval {field} timestamp must be UTC")
    return parsed.astimezone(timezone.utc)


def _report_evidence_reference(row: dict) -> dict:
    return {
        "id": row["id"],
        "sequence": row["seq"],
        "record_type": row["record_type"],
        "record_hash": row["record_hash"],
    }


def _load_signed_report_approval_context(
    db,
    *,
    tenant_id: str,
    order_id: str,
    reviewer_principal_id: str,
) -> dict:
    """Load and independently verify the completed paid-order report before sign-off."""
    from .report_review import (
        PaidReportReviewRejected,
        _require_runtime_result_evidence,
        _tenant_records,
        _verified_customer_report_digest,
        _verified_report_digest,
    )
    from .igor_evidence_verifier import verify_chain

    order = db.scalar(select(CheckoutOrder).where(
        CheckoutOrder.id == order_id,
        CheckoutOrder.tenant_id == tenant_id,
    ))
    control = db.scalar(select(CheckoutOrderControl).where(
        CheckoutOrderControl.order_id == order_id,
        CheckoutOrderControl.tenant_id == tenant_id,
    ))
    job = db.scalar(select(CheckoutExecutionJob).where(
        CheckoutExecutionJob.order_id == order_id,
        CheckoutExecutionJob.tenant_id == tenant_id,
    ))
    if order is None or control is None or job is None:
        raise SignedApprovalSubmissionRejected(404, "completed paid order was not found")
    if (
        order.status != "EXECUTED_REVIEW_REQUIRED"
        or job.status != "EXECUTED_REVIEW_REQUIRED"
        or control.status != "APPROVED_FOR_EXECUTION"
        or control.approver_id is not None
        or not control.signed_approval_envelope_json
        or not control.approval_record_hash
        or not control.signed_approval_principal_id
    ):
        raise SignedApprovalSubmissionRejected(409, "order is not eligible for signed customer-report review")
    existing = db.scalar(select(CheckoutReportReview).where(
        CheckoutReportReview.order_id == order_id,
        CheckoutReportReview.tenant_id == tenant_id,
    ))
    if existing is not None:
        raise SignedApprovalSubmissionRejected(409, "customer report already has an approval or review record")

    # OIDC membership is the approval identity. A separate API-key preview
    # identity is optional and is never used as proof of the signed reviewer.
    reviewer_key = db.get(ApiKey, reviewer_principal_id)
    if reviewer_key is not None and (
        reviewer_key.tenant_id != tenant_id or reviewer_key.role != "report_reviewer"
    ):
        reviewer_key = None

    requester_membership = db.get(HumanGateMembership, control.requester_id)
    execution_approver_membership = db.get(
        HumanGateMembership, control.signed_approval_principal_id,
    )
    if requester_membership is None or execution_approver_membership is None:
        raise SignedApprovalSubmissionRejected(403, "current requester or execution-approver membership is missing")
    _actor_matches_membership(
        _report_member_actor(requester_membership),
        requester_membership,
        tenant_id=tenant_id,
        role="requester",
    )
    _actor_matches_membership(
        _report_member_actor(execution_approver_membership),
        execution_approver_membership,
        tenant_id=tenant_id,
        role="execution_approver",
    )
    if (
        requester_membership.id in {reviewer_principal_id, execution_approver_membership.id}
        or reviewer_principal_id == execution_approver_membership.id
    ):
        raise SignedApprovalSubmissionRejected(403, "report reviewer must be distinct from requester and execution approver")
    requester_key = db.get(ApiKey, control.requester_id)
    if requester_key is None or requester_key.tenant_id != tenant_id:
        raise SignedApprovalSubmissionRejected(403, "original requester technical identity is unavailable")

    try:
        job_result = json.loads(job.result_json or "")
    except (ValueError, TypeError):
        raise SignedApprovalSubmissionRejected(409, "stored execution result is unavailable") from None
    if not isinstance(job_result, dict) or job_result.get("status") != "EXECUTED_REVIEW_REQUIRED":
        raise SignedApprovalSubmissionRejected(409, "stored execution result is not reviewable")
    for key in ("nina_status", "igor_status", "provenance_status", "replay_status"):
        if job_result.get(key) != "VERIFIED":
            raise SignedApprovalSubmissionRejected(409, f"execution result failed independent verification: {key}")
    report = job_result.get("report")
    decision_report = report.get("decision_report") if isinstance(report, dict) else None
    nested_digest = decision_report.get("report_sha256") if isinstance(decision_report, dict) else None
    package_digest = job_result.get("customer_report_sha256")
    if (
        not isinstance(report, dict)
        or report.get("customer_report_schema") != "ola.customer-report-package.v1"
        or report.get("order_id") != order_id
        or report.get("execution_job_id") != job.id
        or job_result.get("decision_report_sha256") != nested_digest
        or _verified_report_digest(report) != nested_digest
        or not isinstance(package_digest, str)
        or _verified_customer_report_digest(report) != package_digest
        or not isinstance(report.get("provenance"), dict)
        or not isinstance(report["provenance"].get("commit"), str)
        or re.fullmatch(r"[0-9a-f]{40}", report["provenance"]["commit"]) is None
    ):
        raise SignedApprovalSubmissionRejected(409, "full customer report package is invalid or mismatched")

    _rows, records = _tenant_records(db, tenant_id)
    chain_ok, chain_reason = verify_chain(records)
    if not chain_ok or not records:
        raise SignedApprovalSubmissionRejected(409, f"tenant Evidence chain is invalid: {chain_reason}")
    try:
        runtime_record = _require_runtime_result_evidence(
            records, report, order, job, control.requester_id,
        )
    except PaidReportReviewRejected as exc:
        raise SignedApprovalSubmissionRejected(exc.code, str(exc)) from None

    completions = []
    approval_records = [
        row for row in records
        if row["record_type"] == "human.revenue_execution_approval"
        and row["record_hash"] == control.approval_record_hash
    ]
    for row in records:
        if row["record_type"] != "revenue.execution_completed":
            continue
        try:
            candidate = json.loads(row["payload_json"])
        except (ValueError, TypeError):
            raise SignedApprovalSubmissionRejected(409, "execution-completion Evidence is invalid") from None
        if (
            isinstance(candidate, dict)
            and candidate.get("order_id") == order_id
            and candidate.get("execution_job_id") == job.id
        ):
            completions.append((row, candidate))
    if len(approval_records) != 1 or len(completions) != 1:
        raise SignedApprovalSubmissionRejected(409, "unique execution approval and completion Evidence are required")
    approval_record = approval_records[0]
    completion_record, completion_payload = completions[0]
    if (
        not trusted_record(approval_record)
        or not trusted_record(completion_record)
        or completion_payload.get("status") != "EXECUTED_REVIEW_REQUIRED"
        or completion_payload.get("customer_report_sha256") != package_digest
        or completion_payload.get("decision_report_sha256") != nested_digest
    ):
        raise SignedApprovalSubmissionRejected(409, "trusted execution Evidence does not bind this customer report")

    try:
        original_envelope = json.loads(control.signed_approval_envelope_json)
        trusted_public_keys = _trusted_public_keys()
        verify_signed_approval_envelope(original_envelope, trusted_public_keys)
        original_payload = original_envelope["payload"]
        original_issued_at = _parse_signed_payload_time(original_payload.get("issued_at"), "original issued_at")
        validate_approval_semantics(original_payload, now=original_issued_at)
    except (ValueError, TypeError, KeyError, ApprovalContractError, SignedApprovalRuntimeRejected) as exc:
        raise SignedApprovalSubmissionRejected(409, f"persisted execution approval is invalid: {exc}") from None
    original_digest = signed_envelope_sha256(original_envelope)
    original_signer_key_id = original_envelope["signature"]["key_id"]
    original_key_principals = _trusted_key_principals(trusted_public_keys)
    original_approval_payload = json.loads(approval_record["payload_json"])
    original_reviewer = original_payload.get("reviewer")
    if (
        original_key_principals.get(original_signer_key_id) != control.signed_approval_principal_id
        or original_payload.get("tenant_id") != tenant_id
        or original_payload.get("request", {}).get("action") != "EXECUTE_PAID_ORDER"
        or original_payload.get("request", {}).get("resource_type") != "checkout_order"
        or original_payload.get("request", {}).get("resource_id") != order_id
        or original_payload.get("request", {}).get("sha256") != order.request_hash
        or original_payload.get("effect", {}).get("action") != "QUEUE_SINGLE_EXECUTION"
        or original_payload.get("effect", {}).get("target_id") != order_id
        or original_payload.get("effect", {}).get("target_sha256") != order.request_hash
        or original_payload.get("operation_id") != job.id
        or original_payload.get("author", {}).get("principal_id") != control.requester_id
        or not isinstance(original_reviewer, dict)
        or original_reviewer.get("principal_id") != control.signed_approval_principal_id
        or original_reviewer.get("role") != "execution_approver"
        or original_payload.get("runtime", {}).get("source_commit") != report["provenance"].get("commit")
        or original_approval_payload.get("signed_approval_envelope_sha256") != original_digest
        or original_approval_payload.get("approval_id") != original_payload.get("approval_id")
        or original_approval_payload.get("operation_id") != original_payload.get("operation_id")
        or original_approval_payload.get("nonce") != original_payload.get("nonce")
        or original_approval_payload.get("approver_id") != control.signed_approval_principal_id
        or original_approval_payload.get("requester_id") != control.requester_id
        or original_approval_payload.get("decision") != "APPROVED_FOR_EXECUTION"
        or original_approval_payload.get("source_commit") != original_payload.get("runtime", {}).get("source_commit")
        or original_approval_payload.get("approved_tip_hash") != original_payload.get("evidence", {}).get("tip_hash")
        or approval_record.get("prev_hash") != original_payload.get("evidence", {}).get("tip_hash")
    ):
        raise SignedApprovalSubmissionRejected(409, "persisted execution approval does not match the executed order")
    original_nonce = db.scalar(select(HumanGateApprovalNonce).where(
        HumanGateApprovalNonce.tenant_id == tenant_id,
        HumanGateApprovalNonce.approval_id == original_payload["approval_id"],
        HumanGateApprovalNonce.nonce == original_payload["nonce"],
        HumanGateApprovalNonce.operation_id == original_payload["operation_id"],
        HumanGateApprovalNonce.action == "EXECUTE_PAID_ORDER",
        HumanGateApprovalNonce.resource_type == "checkout_order",
        HumanGateApprovalNonce.resource_id == order_id,
        HumanGateApprovalNonce.envelope_sha256 == original_digest,
    ))
    if original_nonce is None:
        raise SignedApprovalSubmissionRejected(409, "original execution approval nonce was not durably consumed")
    try:
        original_issued_at = _parse_signed_payload_time(original_payload.get("issued_at"), "original issued_at")
        original_expires_at = _parse_signed_payload_time(original_payload.get("expires_at"), "original expires_at")
        original_nonce_time = datetime.fromtimestamp(
            int(original_nonce.consumed_at), tz=timezone.utc,
        )
        if (
            not original_issued_at <= original_nonce_time < original_expires_at
            or approval_is_current(original_payload, now=original_nonce_time) is not True
        ):
            raise SignedApprovalSubmissionRejected(
                409, "original execution approval nonce was not consumed during its signed validity window"
            )
    except (ValueError, TypeError, OverflowError) as exc:
        raise SignedApprovalSubmissionRejected(
            409, f"original execution approval nonce timing is invalid: {exc}"
        ) from None

    original_author_membership = db.get(HumanGateMembership, original_payload["author"]["principal_id"])
    _actor_matches_membership(
        original_payload["author"], original_author_membership,
        tenant_id=tenant_id, role="requester",
    )
    _actor_matches_membership(
        original_reviewer, execution_approver_membership,
        tenant_id=tenant_id, role="execution_approver",
    )
    if (
        report["provenance"].get("commit") != original_payload.get("runtime", {}).get("source_commit")
        or report.get("runtime_result_evidence_id") != runtime_record["id"]
    ):
        raise SignedApprovalSubmissionRejected(409, "customer report source does not match the signed execution provenance")

    rows_by_id = {row["id"]: row for row in records}
    references_by_id = {}
    for reference in original_payload.get("evidence", {}).get("records", []):
        row = rows_by_id.get(reference.get("id")) if isinstance(reference, dict) else None
        if (
            row is None
            or row["seq"] != reference.get("sequence")
            or row["record_type"] != reference.get("record_type")
            or row["record_hash"] != reference.get("record_hash")
        ):
            raise SignedApprovalSubmissionRejected(409, "original execution approval evidence reference is stale")
        references_by_id[row["id"]] = _report_evidence_reference(row)
    for row in (approval_record, runtime_record, completion_record, records[-1]):
        references_by_id[row["id"]] = _report_evidence_reference(row)
    references = sorted(references_by_id.values(), key=lambda item: item["sequence"])
    if not references or references[-1]["record_hash"] != records[-1]["record_hash"]:
        raise SignedApprovalSubmissionRejected(409, "current tenant Evidence tip is not included in report challenge")
    return {
        "order": order,
        "control": control,
        "job": job,
        "report": report,
        "report_sha256": package_digest,
        "decision_report_sha256": nested_digest,
        "requester_membership": requester_membership,
        "execution_approver_membership": execution_approver_membership,
        "reviewer_key": reviewer_key,
        "runtime_record": runtime_record,
        "approval_record": approval_record,
        "completion_record": completion_record,
        "completion_payload": completion_payload,
        "original_envelope": original_envelope,
        "original_payload": original_payload,
        "original_nonce": original_nonce,
        "records": records,
        "tip_hash": records[-1]["record_hash"],
        "evidence_references": references,
    }





def preview_signed_customer_report(
    db,
    *,
    order_id: str,
    verified_subject: VerifiedSubject,
    now: datetime | None = None,
) -> dict:
    """Return a read-only customer report preview to a live OIDC report reviewer."""
    if db.get_bind().dialect.name != "postgresql":
        raise SignedApprovalSubmissionRejected(
            503, "signed customer-report preview requires PostgreSQL"
        )
    if not isinstance(order_id, str):
        raise SignedApprovalSubmissionRejected(400, "order_id is invalid")
    try:
        canonical_order_id = str(uuid.UUID(order_id))
    except (ValueError, TypeError, AttributeError):
        raise SignedApprovalSubmissionRejected(400, "order_id must be a UUID") from None
    if canonical_order_id != order_id:
        raise SignedApprovalSubmissionRejected(400, "order_id must be a canonical lowercase UUID")
    if not isinstance(verified_subject, VerifiedSubject):
        raise SignedApprovalSubmissionRejected(401, "verified OIDC reviewer identity is required")

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() != timezone.utc.utcoffset(current):
        raise SignedApprovalSubmissionRejected(500, "approval validation clock must be timezone-aware UTC")
    fingerprint_key, fingerprint_key_id = _identity_fingerprint_config()
    required_acr, required_amr = _required_step_up_policy()
    now_seconds = int(current.timestamp())
    if (
        verified_subject.auth_time is None
        or verified_subject.auth_time > now_seconds
        or now_seconds - verified_subject.auth_time > _MAX_STEP_UP_AGE_SECONDS
        or verified_subject.acr != required_acr
        or not required_amr.issubset(set(verified_subject.amr))
        or not verified_subject.session_id
    ):
        raise SignedApprovalSubmissionRejected(401, "OIDC report-review step-up authentication is stale or insufficient")
    try:
        reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=verified_subject.tenant_id,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="report_reviewer",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None

    context = _load_signed_report_approval_context(
        db,
        tenant_id=verified_subject.tenant_id,
        order_id=order_id,
        reviewer_principal_id=reviewer.principal_id,
    )
    return {
        "status": "REPORT_PREVIEW_READY",
        "order_id": order_id,
        "execution_job_id": context["job"].id,
        "report_sha256": context["report_sha256"],
        "decision_report_sha256": context["decision_report_sha256"],
        "tip_hash": context["tip_hash"],
        "reviewer_principal_id": reviewer.principal_id,
        "reviewer_membership_version": reviewer.membership_version,
        "report": context["report"],
        "read_only": True,
        "approval_created": False,
        "customer_delivery": "NOT_DELIVERED",
    }


def prepare_signed_customer_report_approval_challenge(
    db,
    *,
    order_id: str,
    reason: str,
    verified_subject: VerifiedSubject,
    now: datetime | None = None,
) -> dict:
    """Prepare a separate, signed OIDC challenge to release one exact report."""
    if db.get_bind().dialect.name != "postgresql":
        raise SignedApprovalSubmissionRejected(
            503, "signed customer-report approval requires PostgreSQL"
        )
    if not isinstance(order_id, str):
        raise SignedApprovalSubmissionRejected(400, "order_id is invalid")
    try:
        canonical_order_id = str(uuid.UUID(order_id))
    except (ValueError, TypeError, AttributeError):
        raise SignedApprovalSubmissionRejected(400, "order_id must be a UUID") from None
    if canonical_order_id != order_id:
        raise SignedApprovalSubmissionRejected(400, "order_id must be a canonical lowercase UUID")
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > _MAX_REASON_CHARS:
        raise SignedApprovalSubmissionRejected(400, "approval reason must contain 1 to 1000 characters")
    if not isinstance(verified_subject, VerifiedSubject):
        raise SignedApprovalSubmissionRejected(401, "verified OIDC reviewer identity is required")

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() != timezone.utc.utcoffset(current):
        raise SignedApprovalSubmissionRejected(500, "approval validation clock must be timezone-aware UTC")
    fingerprint_key, fingerprint_key_id = _identity_fingerprint_config()
    source_commit = runtime_source_commit()
    policy_version, policy_sha256 = _report_approval_policy()
    required_acr, required_amr = _required_step_up_policy()
    if (
        not isinstance(source_commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", source_commit) is None
        or verified_subject.auth_time is None
        or verified_subject.acr != required_acr
        or not required_amr.issubset(set(verified_subject.amr))
        or not verified_subject.session_id
    ):
        raise SignedApprovalSubmissionRejected(401, "OIDC session, source or report-review policy is unavailable")
    now_seconds = int(current.timestamp())
    if verified_subject.auth_time > now_seconds or now_seconds - verified_subject.auth_time > _MAX_STEP_UP_AGE_SECONDS:
        raise SignedApprovalSubmissionRejected(401, "OIDC report-review step-up authentication is too old or in the future")

    try:
        resolved_reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=verified_subject.tenant_id,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="report_reviewer",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None
    context = _load_signed_report_approval_context(
        db,
        tenant_id=verified_subject.tenant_id,
        order_id=order_id,
        reviewer_principal_id=resolved_reviewer.principal_id,
    )
    requester = _report_member_actor(context["requester_membership"])
    execution_approver = _report_member_actor(context["execution_approver_membership"])
    reviewer = {
        "principal_id": resolved_reviewer.principal_id,
        "tenant_id": resolved_reviewer.tenant_id,
        "issuer": resolved_reviewer.issuer,
        "subject_fingerprint": resolved_reviewer.subject_fingerprint,
        "fingerprint_key_id": resolved_reviewer.fingerprint_key_id,
        "role": resolved_reviewer.role,
        "membership_version": resolved_reviewer.membership_version,
    }
    if reviewer["principal_id"] in {requester["principal_id"], execution_approver["principal_id"]}:
        raise SignedApprovalSubmissionRejected(403, "report reviewer must be distinct from requester and execution approver")

    auth_time_text = datetime.fromtimestamp(
        verified_subject.auth_time, tz=timezone.utc,
    ).isoformat(timespec="seconds").replace("+00:00", "Z")
    session_fingerprint = oidc_session_fingerprint(
        fingerprint_key,
        fingerprint_key_id,
        verified_subject.tenant_id,
        verified_subject.issuer,
        verified_subject.subject,
        verified_subject.session_id,
    )["value"]
    payload = {
        "schema": "ola.signed-approval/v1",
        "approval_id": str(uuid.uuid4()),
        "tenant_id": verified_subject.tenant_id,
        "operation_id": str(uuid.uuid4()),
        "request": {
            "action": "APPROVE_CUSTOMER_REPORT",
            "resource_type": "customer_report",
            "resource_id": order_id,
            "sha256": context["report_sha256"],
        },
        "effect": {
            "action": "RELEASE_REPORT_TO_ORIGINAL_REQUESTER",
            "target_id": order_id,
            "target_sha256": context["report_sha256"],
        },
        "decision": "ALLOW",
        "effect_authorized": True,
        "execution_observed": "NOT_STARTED",
        "author": requester,
        "reviewer": reviewer,
        "prior_approvers": [execution_approver],
        "reviewer_authentication": {
            "auth_time": auth_time_text,
            "acr": verified_subject.acr,
            "amr": list(verified_subject.amr),
            "session_fingerprint": session_fingerprint,
        },
        "policy": {"version": policy_version, "sha256": policy_sha256},
        "evidence": {
            "tip_hash": context["tip_hash"],
            "records": context["evidence_references"],
        },
        "runtime": {"source_commit": source_commit},
        "reason": reason.strip(),
        "nonce": str(uuid.uuid4()),
        "issued_at": current.astimezone(timezone.utc).isoformat(
            timespec="seconds",
        ).replace("+00:00", "Z"),
        "expires_at": (current + timedelta(seconds=300)).astimezone(
            timezone.utc,
        ).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "closure": {"operational": "OPEN", "epistemic": "OPEN", "remedial": "OPEN"},
    }
    try:
        validate_approval_semantics(payload, now=current)
        if not approval_is_current(payload, now=current):
            raise ApprovalContractError("newly prepared report approval is outside its validity window")
        _validate_live_reviewer_session(
            payload,
            verified_subject,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            now=current,
        )
        trusted_public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(trusted_public_keys)
        key_ids = sorted(
            key_id for key_id, principal_id in key_principals.items()
            if principal_id == resolved_reviewer.principal_id
        )
        if not key_ids:
            raise SignedApprovalRuntimeRejected(
                "no trusted Ed25519 signing key is bound to the current report-reviewer principal"
            )
    except ApprovalContractError as exc:
        raise SignedApprovalSubmissionRejected(409, f"report approval challenge contract is invalid: {exc}") from None
    except SignedApprovalRuntimeRejected as exc:
        raise SignedApprovalSubmissionRejected(503, f"report approval signing trust configuration is unavailable: {exc}") from None

    signing_bytes = signing_input(payload)
    if len(signing_bytes) > 65_600:
        raise SignedApprovalSubmissionRejected(413, "canonical report approval signing input exceeds size limit")
    return {
        "status": "CHALLENGE_READY",
        "order_id": order_id,
        "report_sha256": context["report_sha256"],
        "decision_report_sha256": context["decision_report_sha256"],
        "evidence_tip_hash": context["tip_hash"],
        "requester_principal_id": requester["principal_id"],
        "execution_approver_principal_id": execution_approver["principal_id"],
        "report_reviewer_principal_id": reviewer["principal_id"],
        "payload": payload,
        "signing": {
            "algorithm": "Ed25519",
            "domain": "OLA-SIGNED-APPROVAL/v1",
            "key_ids": key_ids,
            "input_encoding": "base64url",
            "input": base64.urlsafe_b64encode(signing_bytes).rstrip(b"=").decode("ascii"),
            "input_sha256": hashlib.sha256(signing_bytes).hexdigest(),
        },
        "expires_at": payload["expires_at"],
        "authorization_status": "AWAITING_EXTERNAL_SIGNATURE",
        "requires_external_signature": True,
        "private_key_available_in_ola": False,
        # The signed payload describes the effect the reviewer is being asked
        # to authorize; this unsigned challenge has not authorized it yet.
        "effect_authorized": False,
        "proposed_effect": "RELEASE_REPORT_TO_ORIGINAL_REQUESTER",
        "execution_authorized": False,
        "deployment_authorized": False,
        "production_authorized": False,
    }


def accept_signed_customer_report_approval(
    db,
    *,
    order_id: str,
    envelope: object,
    verified_subject: VerifiedSubject,
    now: datetime | None = None,
) -> dict:
    """Atomically consume one OIDC/Ed25519 report-release approval and record Evidence."""
    if db.get_bind().dialect.name != "postgresql":
        raise SignedApprovalSubmissionRejected(
            503, "signed customer-report approval acceptance requires PostgreSQL"
        )
    if not isinstance(order_id, str):
        raise SignedApprovalSubmissionRejected(400, "order_id is invalid")
    try:
        canonical_order_id = str(uuid.UUID(order_id))
    except (ValueError, TypeError, AttributeError):
        raise SignedApprovalSubmissionRejected(400, "order_id must be a UUID") from None
    if canonical_order_id != order_id:
        raise SignedApprovalSubmissionRejected(400, "order_id must be a canonical lowercase UUID")
    if not isinstance(verified_subject, VerifiedSubject):
        raise SignedApprovalSubmissionRejected(401, "verified OIDC report-reviewer identity is required")

    try:
        encoded = json.dumps(
            envelope,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise SignedApprovalSubmissionRejected(400, "signed report approval envelope is invalid JSON data") from None
    if len(encoded) > _MAX_ENVELOPE_BYTES:
        raise SignedApprovalSubmissionRejected(413, "signed report approval envelope exceeds size limit")

    current = now or _utc_now()
    if current.tzinfo is None or current.utcoffset() != timezone.utc.utcoffset(current):
        raise SignedApprovalSubmissionRejected(500, "approval validation clock must be timezone-aware UTC")
    fingerprint_key, fingerprint_key_id = _identity_fingerprint_config()
    policy_version, policy_sha256 = _report_approval_policy()
    current_source = runtime_source_commit()
    if not isinstance(current_source, str) or re.fullmatch(r"[0-9a-f]{40}", current_source) is None:
        raise SignedApprovalSubmissionRejected(503, "current OLA source commit is unavailable")

    try:
        trusted_public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(trusted_public_keys)
        verify_signed_approval_envelope(envelope, trusted_public_keys)
    except (ApprovalContractError, TypeError, ValueError, SignedApprovalRuntimeRejected) as exc:
        raise SignedApprovalSubmissionRejected(401, f"signed report approval signature is invalid: {exc}") from None

    payload = envelope["payload"]
    _strict_object(payload, _PAYLOAD_KEYS, "payload")
    _strict_object(payload["author"], _ACTOR_KEYS, "author")
    _strict_object(payload["reviewer"], _ACTOR_KEYS, "reviewer")
    _strict_object(payload["request"], {"action", "resource_type", "resource_id", "sha256"}, "request")
    _strict_object(payload["effect"], {"action", "target_id", "target_sha256"}, "effect")
    _strict_object(
        payload["reviewer_authentication"],
        {"auth_time", "acr", "amr", "session_fingerprint"},
        "reviewer authentication",
    )
    _strict_object(payload["policy"], {"version", "sha256"}, "policy")
    _strict_object(payload["evidence"], {"tip_hash", "records"}, "evidence")
    _strict_object(payload["runtime"], {"source_commit"}, "runtime")
    _strict_object(payload["closure"], {"operational", "epistemic", "remedial"}, "closure")
    if not isinstance(payload["prior_approvers"], list):
        raise SignedApprovalSubmissionRejected(400, "report approval prior_approvers must be an array")
    for index, actor in enumerate(payload["prior_approvers"]):
        _strict_object(actor, _ACTOR_KEYS, f"prior approver {index}")
    if not isinstance(payload["evidence"]["records"], list):
        raise SignedApprovalSubmissionRejected(400, "report approval evidence records must be an array")
    for index, reference in enumerate(payload["evidence"]["records"]):
        _strict_object(
            reference,
            {"id", "sequence", "record_type", "record_hash"},
            f"evidence record {index}",
        )
    if (
        not isinstance(payload["reason"], str)
        or not payload["reason"].strip()
        or len(payload["reason"]) > _MAX_REASON_CHARS
    ):
        raise SignedApprovalSubmissionRejected(400, "report approval reason is invalid")

    try:
        validate_approval_semantics(payload, now=current)
        if not approval_is_current(payload, now=current):
            raise ApprovalContractError("signed report approval is expired or not yet valid")
    except ApprovalContractError as exc:
        raise SignedApprovalSubmissionRejected(400, f"signed report approval contract is invalid: {exc}") from None

    signer_key_id = envelope["signature"]["key_id"]
    reviewer_actor = payload["reviewer"]
    if (
        key_principals.get(signer_key_id) != reviewer_actor["principal_id"]
        or payload["tenant_id"] != verified_subject.tenant_id
        or payload["request"]["action"] != "APPROVE_CUSTOMER_REPORT"
        or payload["request"]["resource_type"] != "customer_report"
        or payload["request"]["resource_id"] != order_id
        or payload["effect"]["action"] != "RELEASE_REPORT_TO_ORIGINAL_REQUESTER"
        or payload["effect"]["target_id"] != order_id
        or payload["effect"]["target_sha256"] != payload["request"]["sha256"]
        or payload["decision"] != "ALLOW"
        or payload["effect_authorized"] is not True
        or payload["runtime"]["source_commit"] != current_source
        or payload["policy"]["version"] != policy_version
        or payload["policy"]["sha256"] != policy_sha256
    ):
        raise SignedApprovalSubmissionRejected(
            403, "signed report approval is not bound to the exact report release action, source and policy"
        )

    try:
        _validate_live_reviewer_session(
            payload,
            verified_subject,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            now=current,
        )
        resolved_reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=payload["tenant_id"],
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="report_reviewer",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None

    def _actor_matches_resolved(actor, resolved):
        return (
            actor["principal_id"] == resolved.principal_id
            and actor["tenant_id"] == resolved.tenant_id
            and actor["issuer"] == resolved.issuer
            and actor["subject_fingerprint"] == resolved.subject_fingerprint
            and actor["fingerprint_key_id"] == resolved.fingerprint_key_id
            and actor["role"] == resolved.role
            and actor["membership_version"] == resolved.membership_version
        )

    if not _actor_matches_resolved(reviewer_actor, resolved_reviewer):
        raise SignedApprovalSubmissionRejected(403, "signed report reviewer does not match the live OIDC membership")

    # The tenant chain lock serializes report approval against any other
    # Evidence append for this tenant. Membership revocation uses its own
    # advisory lock; acquire it before the final live-principal reads.
    begin_write_transaction(db, tenant_id=payload["tenant_id"])
    lock_tenant_human_gate_memberships(db, payload["tenant_id"])
    # The first membership resolution occurred before the advisory lock.
    # Expire identity-map objects so the post-lock check observes committed
    # grants/revocations rather than reusing a stale ORM instance.
    db.expire_all()
    try:
        locked_reviewer = resolve_human_gate_membership(
            db,
            verified_subject,
            resource_tenant_id=payload["tenant_id"],
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            required_role="report_reviewer",
        )
    except HumanGateMembershipError as exc:
        raise SignedApprovalSubmissionRejected(403, str(exc)) from None
    if not _actor_matches_resolved(reviewer_actor, locked_reviewer):
        raise SignedApprovalSubmissionRejected(403, "report reviewer membership changed before approval persistence")

    try:
        context = _load_signed_report_approval_context(
            db,
            tenant_id=payload["tenant_id"],
            order_id=order_id,
            reviewer_principal_id=locked_reviewer.principal_id,
        )
    except SignedApprovalSubmissionRejected:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise SignedApprovalSubmissionRejected(409, f"report approval state is invalid: {exc}") from None

    requester_actor = _report_member_actor(context["requester_membership"])
    execution_approver_actor = _report_member_actor(context["execution_approver_membership"])
    if (
        payload["author"] != requester_actor
        or payload["prior_approvers"] != [execution_approver_actor]
        or payload["reviewer"] != {
            "principal_id": locked_reviewer.principal_id,
            "tenant_id": locked_reviewer.tenant_id,
            "issuer": locked_reviewer.issuer,
            "subject_fingerprint": locked_reviewer.subject_fingerprint,
            "fingerprint_key_id": locked_reviewer.fingerprint_key_id,
            "role": locked_reviewer.role,
            "membership_version": locked_reviewer.membership_version,
        }
        or payload["request"]["sha256"] != context["report_sha256"]
        or payload["effect"]["target_sha256"] != context["report_sha256"]
        or payload["evidence"]["tip_hash"] != context["tip_hash"]
        or payload["evidence"]["records"] != context["evidence_references"]
    ):
        raise SignedApprovalSubmissionRejected(
            409, "signed report approval author, reviewer, prior approver, package digest or Evidence snapshot is stale"
        )

    # Re-check the signed five-minute window and live OIDC step-up after all
    # tenant/evidence and membership locks have been acquired. The request-entry
    # timestamp is not sufficient if PostgreSQL lock acquisition was delayed.
    accepted_at = now or _utc_now()
    try:
        validate_approval_semantics(payload, now=accepted_at)
        if not approval_is_current(payload, now=accepted_at):
            raise ApprovalContractError("signed report approval expired while waiting for PostgreSQL locks")
        _validate_live_reviewer_session(
            payload,
            verified_subject,
            fingerprint_key=fingerprint_key,
            fingerprint_key_id=fingerprint_key_id,
            now=accepted_at,
        )
    except ApprovalContractError as exc:
        raise SignedApprovalSubmissionRejected(
            400, f"signed report approval expired or became invalid before persistence: {exc}"
        ) from None

    existing_operation = db.scalar(select(CheckoutReportReview).where(
        CheckoutReportReview.tenant_id == payload["tenant_id"],
        CheckoutReportReview.signed_operation_id == payload["operation_id"],
    ))
    existing_approval = db.scalar(select(CheckoutReportReview).where(
        CheckoutReportReview.tenant_id == payload["tenant_id"],
        CheckoutReportReview.signed_approval_id == payload["approval_id"],
    ))
    if existing_operation is not None or existing_approval is not None:
        raise SignedApprovalSubmissionRejected(409, "report approval operation or approval ID has already been used")

    envelope_digest = signed_envelope_sha256(envelope)
    consumed_at = int(accepted_at.timestamp())
    try:
        nonce_record_id = PostgresApprovalNonceLedger().consume(
            db,
            tenant_id=payload["tenant_id"],
            approval_id=payload["approval_id"],
            nonce=payload["nonce"],
            operation_id=payload["operation_id"],
            action="APPROVE_CUSTOMER_REPORT",
            resource_type="customer_report",
            resource_id=order_id,
            envelope_sha256=envelope_digest,
            consumed_at=consumed_at,
        )
    except ApprovalNonceReplayError:
        raise SignedApprovalSubmissionRejected(409, "signed report approval nonce or approval ID was already consumed") from None
    except (ApprovalNonceLedgerUnavailable, ValueError) as exc:
        raise SignedApprovalSubmissionRejected(503, f"signed report approval nonce ledger is unavailable: {exc}") from None

    review_id = str(uuid.uuid4())
    approval_payload = {
        "event": "human.customer_report_approval",
        "order_id": order_id,
        "tenant_id": payload["tenant_id"],
        "execution_job_id": context["job"].id,
        "review_id": review_id,
        "requester_id": context["control"].requester_id,
        "reviewer_id": locked_reviewer.principal_id,
        "reviewer_role": "report_reviewer",
        "execution_approver_id": context["control"].signed_approval_principal_id,
        "reason": payload["reason"],
        "report_sha256": context["report_sha256"],
        "decision_report_sha256": context["decision_report_sha256"],
        "runtime_result_evidence_id": context["runtime_record"]["id"],
        "execution_approval_evidence_id": context["approval_record"]["id"],
        "execution_completion_evidence_id": context["completion_record"]["id"],
        "reviewed_tip_hash": context["tip_hash"],
        "source_commit": current_source,
        "execution_source_commit": context["original_payload"]["runtime"]["source_commit"],
        "policy_version": policy_version,
        "policy_sha256": policy_sha256,
        "reviewed_at": consumed_at,
        "decision": "REPORT_APPROVED",
        "effect": "RELEASE_REPORT_TO_ORIGINAL_REQUESTER",
        "signed_approval_envelope_sha256": envelope_digest,
        "approval_id": payload["approval_id"],
        "operation_id": payload["operation_id"],
        "nonce": payload["nonce"],
        "nonce_ledger_id": nonce_record_id,
    }
    approval_record = append_evidence_v4_locked(
        db,
        payload["tenant_id"],
        "human.customer_report_approval",
        approval_payload,
        producer_id="ola_runtime",
    )
    review = CheckoutReportReview(
        id=review_id,
        order_id=order_id,
        tenant_id=payload["tenant_id"],
        reviewer_id=context["reviewer_key"].id if context["reviewer_key"] is not None else None,
        status="APPROVED",
        report_sha256=context["report_sha256"],
        reviewed_tip_hash=context["tip_hash"],
        reason=payload["reason"],
        approval_evidence_id=approval_record["id"],
        reviewed_at=consumed_at,
        signed_reviewer_principal_id=locked_reviewer.principal_id,
        signed_approval_envelope_json=json.dumps(
            envelope,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ),
        signed_approval_envelope_sha256=envelope_digest,
        signed_approval_id=payload["approval_id"],
        signed_operation_id=payload["operation_id"],
        nonce_ledger_id=nonce_record_id,
    )
    db.add(review)
    context["order"].status = "REPORT_APPROVED"
    db.flush()

    # Persist the approval Evidence and the immutable signed envelope in one
    # transaction. The follow-up delivery verifier rechecks the signature,
    # membership, consumed nonce, package digest and this exact Evidence row.
    db.commit()
    return {
        "status": "REPORT_APPROVED",
        "order_id": order_id,
        "execution_job_id": context["job"].id,
        "report_sha256": context["report_sha256"],
        "reviewer_principal_id": locked_reviewer.principal_id,
        "approval_evidence_id": approval_record["id"],
        "approval_evidence_hash": approval_record["record_hash"],
        "signed_approval_envelope_sha256": envelope_digest,
        "nonce_ledger_id": nonce_record_id,
        "customer_delivery": "NOT_DELIVERED",
        "deployment_authorized": False,
        "production_authorized": False,
    }
