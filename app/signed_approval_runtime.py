"""Fail-closed Signed Approval v1 verifier at the paid-order effect boundary.

This module verifies a stored, externally signed envelope. It never creates a
signature, trusts keys supplied by the caller, performs OIDC network discovery,
consumes a nonce, commits a transaction, or runs an external effect.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from .approval_contract_v1 import (
    ApprovalContractError,
    approval_is_current,
    validate_approval_semantics,
    verify_signed_approval_envelope,
)
from .database import set_human_gate_tenant_scope
from .igor_evidence_verifier import trusted_record
from .models import HumanGateApprovalNonce, HumanGateMembership
from .vantage_adapter import (
    VantageAdapterError,
    expected_vantage_commit,
    expected_vantage_tenant_id,
    vantage_advisory_enabled,
)


class SignedApprovalRuntimeRejected(ValueError):
    """A stored signed approval is not currently valid for this paid-order job."""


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
_ALLOWED_REVIEWER_AMR = frozenset({"webauthn", "mfa"})


def _exact_keys(value, expected, name):
    if not isinstance(value, dict) or set(value) != expected:
        raise SignedApprovalRuntimeRejected(f"signed approval {name} shape is invalid")


def _unique_json_object(pairs):
    """Reject duplicate JSON object keys instead of silently taking the last value."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _trusted_public_keys():
    raw = os.getenv("OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON", "")
    if not raw:
        raise SignedApprovalRuntimeRejected("signed approval Ed25519 trust store is not configured")
    try:
        document = json.loads(raw, object_pairs_hook=_unique_json_object)
    except (TypeError, ValueError):
        raise SignedApprovalRuntimeRejected("signed approval Ed25519 trust store is invalid") from None
    if not isinstance(document, dict) or not document or len(document) > 16:
        raise SignedApprovalRuntimeRejected("signed approval Ed25519 trust store shape is invalid")
    result = {}
    for key_id, encoded in document.items():
        if (
            not isinstance(key_id, str)
            or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key_id) is None
            or not isinstance(encoded, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{43}", encoded) is None
        ):
            raise SignedApprovalRuntimeRejected("signed approval trusted key entry is invalid")
        try:
            decoded = base64.urlsafe_b64decode(encoded + "=")
        except (ValueError, base64.binascii.Error):
            raise SignedApprovalRuntimeRejected("signed approval trusted public key is invalid") from None
        if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != encoded:
            raise SignedApprovalRuntimeRejected("signed approval trusted public key must be canonical 32-byte Ed25519")
        if decoded in result.values():
            raise SignedApprovalRuntimeRejected(
                "one Ed25519 public key must not be aliased under multiple trusted key IDs"
            )
        result[key_id] = decoded
    return result


def _trusted_key_principals(trusted_public_keys: dict[str, bytes] | None = None) -> dict[str, str]:
    """Bind each non-aliased public signing key to exactly one OLA reviewer principal."""
    public_keys = trusted_public_keys if trusted_public_keys is not None else _trusted_public_keys()
    raw = os.getenv("OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON", "")
    if not raw:
        raise SignedApprovalRuntimeRejected("signed approval key-to-principal registry is not configured")
    try:
        document = json.loads(raw, object_pairs_hook=_unique_json_object)
    except (TypeError, ValueError):
        raise SignedApprovalRuntimeRejected("signed approval key-to-principal registry is invalid") from None
    if (
        not isinstance(document, dict)
        or not document
        or len(document) > 16
        or set(document) != set(public_keys)
    ):
        raise SignedApprovalRuntimeRejected(
            "signed approval key-to-principal registry must exactly match the trusted public-key IDs"
        )
    result: dict[str, str] = {}
    for key_id, principal_id in document.items():
        if not isinstance(key_id, str) or key_id not in public_keys or not isinstance(principal_id, str):
            raise SignedApprovalRuntimeRejected("signed approval key-to-principal entry is invalid")
        try:
            canonical_principal = str(uuid.UUID(principal_id))
        except (ValueError, TypeError, AttributeError):
            raise SignedApprovalRuntimeRejected("signed approval key principal must be a canonical UUID") from None
        if principal_id != canonical_principal:
            raise SignedApprovalRuntimeRejected("signed approval key principal must be a canonical lowercase UUID")
        result[key_id] = canonical_principal
    return result


def signed_envelope_sha256(envelope: dict) -> str:
    try:
        encoded = json.dumps(
            envelope, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise SignedApprovalRuntimeRejected("signed approval envelope cannot be serialized") from None
    if len(encoded) > 66_000:
        raise SignedApprovalRuntimeRejected("signed approval envelope exceeds size limit")
    return hashlib.sha256(encoded).hexdigest()


def _current_membership(db, actor, *, expected_tenant, expected_role, label):
    # RLS is transaction-scoped: establish the resource tenant before the
    # primary-key lookup, then keep the explicit row/actor tenant comparisons.
    try:
        set_human_gate_tenant_scope(db, expected_tenant)
    except (ValueError, RuntimeError):
        raise SignedApprovalRuntimeRejected(
            "current Human Gate tenant RLS scope could not be established"
        ) from None
    row = db.get(HumanGateMembership, actor["principal_id"])
    if (
        row is None
        or row.id != actor["principal_id"]
        or row.tenant_id != expected_tenant
        or actor["tenant_id"] != expected_tenant
        or row.issuer != actor["issuer"]
        or row.subject_fingerprint != actor["subject_fingerprint"]
        or row.fingerprint_key_id != actor["fingerprint_key_id"]
        or row.role != expected_role
        or actor["role"] != expected_role
        or row.membership_version != actor["membership_version"]
        or row.active is not True
        or row.revoked_at is not None
    ):
        raise SignedApprovalRuntimeRejected(
            f"current {label} tenant membership is missing, changed, revoked or has the wrong role"
        )
    return row


def verify_paid_order_signed_approval(
    db,
    *,
    envelope_json: str | None,
    order,
    control,
    job,
    evidence_rows: list[dict],
    approval_evidence_payload: dict,
    current_source_commit: str,
):
    """Verify one exact paid-order effect against the current persisted state."""
    if not isinstance(envelope_json, str) or not envelope_json:
        raise SignedApprovalRuntimeRejected(
            "legacy API-key approval is not an execution authorization; signed Human Gate envelope is required"
        )
    if len(envelope_json.encode("utf-8")) > 66_000:
        raise SignedApprovalRuntimeRejected("stored signed approval envelope exceeds size limit")
    try:
        envelope = json.loads(envelope_json)
    except (ValueError, TypeError):
        raise SignedApprovalRuntimeRejected("stored signed approval envelope is invalid JSON") from None

    try:
        trusted_public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(trusted_public_keys)
        verify_signed_approval_envelope(envelope, trusted_public_keys)
        payload = envelope["payload"]
        _exact_keys(payload, _PAYLOAD_KEYS, "payload")
        _exact_keys(payload["author"], _ACTOR_KEYS, "author")
        _exact_keys(payload["reviewer"], _ACTOR_KEYS, "reviewer")
        signer_key_id = envelope["signature"]["key_id"]
        if key_principals.get(signer_key_id) != payload["reviewer"]["principal_id"]:
            raise SignedApprovalRuntimeRejected(
                "Ed25519 signing key is not bound to the signed OIDC reviewer principal"
            )
        _exact_keys(payload["request"], {"action", "resource_type", "resource_id", "sha256"}, "request")
        _exact_keys(payload["effect"], {"action", "target_id", "target_sha256"}, "effect")
        _exact_keys(
            payload["reviewer_authentication"],
            {"auth_time", "acr", "amr", "session_fingerprint"},
            "reviewer authentication",
        )
        _exact_keys(payload["policy"], {"version", "sha256"}, "policy")
        _exact_keys(payload["evidence"], {"tip_hash", "records"}, "evidence")
        _exact_keys(payload["runtime"], {"source_commit"}, "runtime")
        _exact_keys(payload["closure"], {"operational", "epistemic", "remedial"}, "closure")
        for index, record in enumerate(payload["evidence"]["records"]):
            _exact_keys(record, {"id", "sequence", "record_type", "record_hash"}, f"evidence record {index}")
        validate_approval_semantics(payload)
    except (ApprovalContractError, KeyError, TypeError, ValueError) as exc:
        raise SignedApprovalRuntimeRejected(f"signed approval contract validation failed: {exc}") from None

    if not approval_is_current(payload):
        raise SignedApprovalRuntimeRejected("signed Human Gate approval is expired or not yet valid")
    if payload.get("decision") != "ALLOW" or payload.get("effect_authorized") is not True:
        raise SignedApprovalRuntimeRejected("signed Human Gate approval does not authorize an effect")

    tenant_id = order.tenant_id
    request = payload["request"]
    effect = payload["effect"]
    if (
        payload["tenant_id"] != tenant_id
        or request["action"] != "EXECUTE_PAID_ORDER"
        or request["resource_type"] != "checkout_order"
        or request["resource_id"] != order.id
        or request["sha256"] != order.request_hash
        or effect["action"] != "QUEUE_SINGLE_EXECUTION"
        or effect["target_id"] != order.id
        or effect["target_sha256"] != order.request_hash
        or payload["operation_id"] != job.id
    ):
        raise SignedApprovalRuntimeRejected("signed approval is bound to a different tenant, order, task or operation")

    if payload["runtime"]["source_commit"] != current_source_commit:
        raise SignedApprovalRuntimeRejected("signed approval source commit is stale or mismatched")
    required_acr = os.getenv("OLA_APPROVAL_REQUIRED_ACR", "")
    required_amr = {
        item.strip() for item in os.getenv("OLA_APPROVAL_REQUIRED_AMR", "").split(",")
        if item.strip()
    }
    if (
        not required_acr
        or not required_amr
        or payload["reviewer_authentication"]["acr"] != required_acr
        or not required_amr.issubset(set(payload["reviewer_authentication"]["amr"]))
    ):
        raise SignedApprovalRuntimeRejected("signed approval reviewer step-up authentication does not meet current policy")
    expected_policy_version = os.getenv("OLA_APPROVAL_POLICY_VERSION", "")
    expected_policy_sha256 = os.getenv("OLA_APPROVAL_POLICY_SHA256", "")
    if (
        not expected_policy_version
        or re.fullmatch(r"[0-9a-f]{64}", expected_policy_sha256) is None
        or payload["policy"]["version"] != expected_policy_version
        or payload["policy"]["sha256"] != expected_policy_sha256
    ):
        raise SignedApprovalRuntimeRejected("signed approval policy is not the current configured policy")

    author = payload["author"]
    reviewer = payload["reviewer"]
    if author["principal_id"] != control.requester_id:
        raise SignedApprovalRuntimeRejected("signed approval author is not the original checkout requester")
    if (
        reviewer["principal_id"] != control.signed_approval_principal_id
        or control.approver_id is not None
    ):
        raise SignedApprovalRuntimeRejected(
            "signed approval reviewer does not match the independent persisted OIDC approver"
        )
    _current_membership(
        db, author, expected_tenant=tenant_id, expected_role="requester", label="author",
    )
    reviewer_membership = _current_membership(
        db, reviewer, expected_tenant=tenant_id,
        expected_role="execution_approver", label="reviewer",
    )
    if reviewer_membership.id == author["principal_id"]:
        raise SignedApprovalRuntimeRejected("checkout requester cannot approve their own order")

    rows_by_id = {row["id"]: row for row in evidence_rows}
    references = payload["evidence"]["records"]
    for reference in references:
        row = rows_by_id.get(reference["id"])
        if (
            row is None
            or row["tenant_id"] != tenant_id
            or row["seq"] != reference["sequence"]
            or row["record_type"] != reference["record_type"]
            or row["record_hash"] != reference["record_hash"]
        ):
            raise SignedApprovalRuntimeRejected("signed approval evidence reference is missing or changed")
    if not references or references[-1]["record_hash"] != payload["evidence"]["tip_hash"]:
        raise SignedApprovalRuntimeRejected("signed approval evidence tip does not match its final reference")
    afe_references = [
        reference for reference in references
        if reference["record_type"] == "afe.vantage_decision"
    ]
    if vantage_advisory_enabled() and len(afe_references) != 1:
        raise SignedApprovalRuntimeRejected(
            "current policy requires exactly one order-bound Vantage advisory Evidence record"
        )
    if len(afe_references) > 1:
        raise SignedApprovalRuntimeRejected("multiple Vantage advisory records are bound to one approval")
    if afe_references:
        afe_row = rows_by_id.get(afe_references[0]["id"])
        if afe_row is None or not trusted_record(afe_row):
            raise SignedApprovalRuntimeRejected("Vantage advisory Evidence is not a trusted OLA record")
        try:
            afe_payload = json.loads(afe_row["payload_json"])
            afe_assessment = afe_payload.get("assessment") if isinstance(afe_payload, dict) else None
            afe_event = afe_payload.get("event") if isinstance(afe_payload, dict) else None
            afe_trust = afe_payload.get("trust") if isinstance(afe_payload, dict) else None
            afe_subject = afe_event.get("subject") if isinstance(afe_event, dict) else None
            afe_producer = afe_event.get("producer") if isinstance(afe_event, dict) else None
            afe_decision = afe_event.get("decision") if isinstance(afe_event, dict) else None
            afe_execution = afe_event.get("execution") if isinstance(afe_event, dict) else None
            afe_verification = afe_event.get("verification") if isinstance(afe_event, dict) else None
            afe_sandbox = afe_event.get("sandbox") if isinstance(afe_event, dict) else None
        except (ValueError, TypeError):
            raise SignedApprovalRuntimeRejected("Vantage advisory Evidence payload is invalid") from None
        try:
            # Once the signed envelope references an AFE record, the worker
            # must verify its source pin even if its own advisory-enable flag
            # differs from the API process configuration.
            pinned_vantage_commit = expected_vantage_commit()
            pinned_vantage_tenant = expected_vantage_tenant_id()
        except VantageAdapterError as exc:
            raise SignedApprovalRuntimeRejected(f"Vantage advisory source pin is unavailable: {exc}") from None
        if (
            not isinstance(afe_payload, dict)
            or afe_payload.get("schema_version") != "ola.afe.vantage.receipt.v1"
            or afe_payload.get("tenant_id") != tenant_id
            or pinned_vantage_tenant != tenant_id
            or afe_payload.get("order_id") != order.id
            or afe_payload.get("request_hash") != order.request_hash
            or afe_payload.get("task_sha256") != order.request_hash
            or not isinstance(afe_event, dict)
            or afe_event.get("schema_version") != "afe.event.v1"
            or afe_event.get("event_type") != "decision.issued"
            or afe_event.get("tenant_id") != tenant_id
            or not isinstance(afe_subject, dict)
            or afe_subject.get("task_digest_sha256") != order.request_hash
            or not isinstance(afe_producer, dict)
            or afe_producer.get("source_commit") != pinned_vantage_commit
            or not isinstance(afe_decision, dict)
            or afe_decision.get("outcome") != (afe_assessment or {}).get("decision")
            or not isinstance(afe_execution, dict)
            or afe_execution.get("state") != "NOT_AUTHORIZED"
            or not isinstance(afe_verification, dict)
            or afe_verification.get("status") != "NOT_ASSESSED"
            or not isinstance(afe_sandbox, dict)
            or afe_sandbox.get("assertion") != "SIMULATION_ONLY"
            or not isinstance(afe_assessment, dict)
            or afe_assessment.get("task_sha256") != order.request_hash
            or afe_assessment.get("runtime_commit") != pinned_vantage_commit
            or afe_assessment.get("decision") not in {"ALLOW", "HUMAN_APPROVAL"}
            or afe_assessment.get("effect_authorization") != "NONE"
            or not isinstance(afe_trust, dict)
            or afe_trust.get("vantage_transport_authenticated") is not True
            or afe_trust.get("afe_event_schema_validated") is not True
            or afe_trust.get("vantage_reported_commit_matches_expected") is not True
            or afe_trust.get("vantage_response_signature_verified") is not False
            or afe_trust.get("vantage_runtime_attestation_verified") is not False
            or afe_trust.get("decision_semantically_verified") is not False
            or afe_trust.get("sandbox_isolation_verified") is not False
            or afe_trust.get("effect_authorization") != "NONE"
        ):
            raise SignedApprovalRuntimeRejected(
                "Vantage advisory Evidence does not match the approved order or current trust policy"
            )
    checkout_refs = [row for row in references if row["record_type"] == "stripe.checkout_created"]
    payment_refs = [row for row in references if row["record_type"] == "stripe.payment_confirmed"]
    if len(checkout_refs) != 1 or len(payment_refs) != 1:
        raise SignedApprovalRuntimeRejected("signed approval must bind exactly one trusted checkout and payment record")
    if checkout_refs[0]["sequence"] >= payment_refs[0]["sequence"]:
        raise SignedApprovalRuntimeRejected("signed approval checkout evidence must precede payment evidence")
    if not any(
        row["record_type"] == "stripe.checkout_created" and row["id"] == checkout_refs[0]["id"]
        for row in evidence_rows
    ):
        raise SignedApprovalRuntimeRejected("trusted checkout evidence is unavailable")
    if not any(
        row["record_type"] == "stripe.payment_confirmed" and row["id"] == payment_refs[0]["id"]
        for row in evidence_rows
    ):
        raise SignedApprovalRuntimeRejected("trusted payment evidence is unavailable")

    envelope_digest = signed_envelope_sha256(envelope)
    approval_record_rows = [
        row for row in evidence_rows
        if row["record_hash"] == job.approval_record_hash
    ]
    if (
        len(approval_record_rows) != 1
        or approval_record_rows[0]["prev_hash"] != payload["evidence"]["tip_hash"]
        or not evidence_rows
        or evidence_rows[-1]["id"] != approval_record_rows[0]["id"]
        or evidence_rows[-1]["record_hash"] != job.approval_record_hash
    ):
        raise SignedApprovalRuntimeRejected(
            "signed approval evidence is stale: approval record is not the current tenant evidence tip"
        )
    if not isinstance(approval_evidence_payload, dict):
        raise SignedApprovalRuntimeRejected("trusted approval evidence payload is invalid")
    if (
        approval_evidence_payload.get("checkout_evidence_id") != checkout_refs[0]["id"]
        or approval_evidence_payload.get("checkout_evidence_hash") != checkout_refs[0]["record_hash"]
        or approval_evidence_payload.get("payment_evidence_id") != payment_refs[0]["id"]
        or approval_evidence_payload.get("payment_evidence_hash") != payment_refs[0]["record_hash"]
        or approval_evidence_payload.get("approved_tip_hash") != payload["evidence"]["tip_hash"]
        or approval_evidence_payload.get("requester_id") != author["principal_id"]
        or approval_evidence_payload.get("approver_id") != reviewer["principal_id"]
        or approval_evidence_payload.get("source_commit") != current_source_commit
        or control.approved_tip_hash != payload["evidence"]["tip_hash"]
    ):
        raise SignedApprovalRuntimeRejected("signed approval evidence references do not match the approved checkout/payment chain")
    if (
        not isinstance(approval_evidence_payload, dict)
        or approval_evidence_payload.get("signed_approval_envelope_sha256") != envelope_digest
        or approval_evidence_payload.get("approval_id") != payload["approval_id"]
        or approval_evidence_payload.get("operation_id") != payload["operation_id"]
        or approval_evidence_payload.get("nonce") != payload["nonce"]
        or approval_evidence_payload.get("order_id") != order.id
        or approval_evidence_payload.get("tenant_id") != tenant_id
        or approval_evidence_payload.get("request_hash") != order.request_hash
        or approval_evidence_payload.get("decision") != "APPROVED_FOR_EXECUTION"
        or approval_evidence_payload.get("execution_authorized") is not True
        or approval_evidence_payload.get("deployment_authorized") is not False
        or approval_evidence_payload.get("production_authorized") is not False
    ):
        raise SignedApprovalRuntimeRejected("trusted approval evidence does not bind the signed envelope")
    return payload, envelope_digest


def verify_customer_report_signed_approval(
    db,
    *,
    review,
    order,
    control,
    job,
    evidence_rows: list[dict],
    approval_evidence_payload: dict,
    current_source_commit: str,
):
    """Re-verify the signed report release grant at the customer-delivery boundary.

    The approval's five-minute validity window is evaluated at the persisted
    review time, not at delivery time. Current OLA membership, the consumed
    nonce, the complete report digest and the append-only approval Evidence
    are checked again immediately before the report can be released.
    """
    envelope_json = getattr(review, "signed_approval_envelope_json", None)
    if not isinstance(envelope_json, str) or not envelope_json or len(envelope_json.encode("utf-8")) > 66_000:
        raise SignedApprovalRuntimeRejected("signed customer-report approval envelope is missing or oversized")
    try:
        envelope = json.loads(envelope_json, object_pairs_hook=_unique_json_object)
        trusted_public_keys = _trusted_public_keys()
        key_principals = _trusted_key_principals(trusted_public_keys)
        verify_signed_approval_envelope(envelope, trusted_public_keys)
        payload = envelope["payload"]
        _exact_keys(payload, _PAYLOAD_KEYS, "payload")
        _exact_keys(payload["author"], _ACTOR_KEYS, "author")
        _exact_keys(payload["reviewer"], _ACTOR_KEYS, "reviewer")
        _exact_keys(payload["request"], {"action", "resource_type", "resource_id", "sha256"}, "request")
        _exact_keys(payload["effect"], {"action", "target_id", "target_sha256"}, "effect")
        _exact_keys(
            payload["reviewer_authentication"],
            {"auth_time", "acr", "amr", "session_fingerprint"},
            "reviewer authentication",
        )
        _exact_keys(payload["policy"], {"version", "sha256"}, "policy")
        _exact_keys(payload["evidence"], {"tip_hash", "records"}, "evidence")
        _exact_keys(payload["runtime"], {"source_commit"}, "runtime")
        _exact_keys(payload["closure"], {"operational", "epistemic", "remedial"}, "closure")
        if not isinstance(payload["prior_approvers"], list) or len(payload["prior_approvers"]) != 1:
            raise SignedApprovalRuntimeRejected("report approval must contain exactly one prior execution approver")
        for index, actor in enumerate(payload["prior_approvers"]):
            _exact_keys(actor, _ACTOR_KEYS, f"prior approver {index}")
        if not isinstance(payload["evidence"]["records"], list):
            raise SignedApprovalRuntimeRejected("report approval evidence references are invalid")
        for index, reference in enumerate(payload["evidence"]["records"]):
            _exact_keys(
                reference,
                {"id", "sequence", "record_type", "record_hash"},
                f"evidence record {index}",
            )
        issued_at = datetime.fromisoformat(payload["issued_at"].replace("Z", "+00:00"))
        reviewed_at = datetime.fromtimestamp(int(review.reviewed_at), tz=timezone.utc)
        validate_approval_semantics(payload, now=issued_at.astimezone(timezone.utc))
    except (ApprovalContractError, KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise SignedApprovalRuntimeRejected(f"signed report approval contract is invalid: {exc}") from None

    try:
        digest = signed_envelope_sha256(envelope)
    except SignedApprovalRuntimeRejected:
        raise
    signer_key_id = envelope["signature"]["key_id"]
    reviewer = payload["reviewer"]
    prior = payload["prior_approvers"][0]
    author = payload["author"]
    request = payload["request"]
    effect = payload["effect"]
    try:
        policy_sha256 = os.getenv("OLA_REPORT_APPROVAL_POLICY_SHA256", "")
        policy_version = os.getenv("OLA_REPORT_APPROVAL_POLICY_VERSION", "")
        required_acr = os.getenv("OLA_APPROVAL_REQUIRED_ACR", "")
        required_amr = {
            item.strip() for item in os.getenv("OLA_APPROVAL_REQUIRED_AMR", "").split(",")
            if item.strip()
        }
    except (TypeError, ValueError):
        raise SignedApprovalRuntimeRejected("current report approval policy configuration is invalid") from None

    if (
        key_principals.get(signer_key_id) != reviewer.get("principal_id")
        or payload.get("schema") != "ola.signed-approval/v1"
        or payload.get("decision") != "ALLOW"
        or payload.get("effect_authorized") is not True
        or payload.get("execution_observed") != "NOT_STARTED"
        or payload.get("tenant_id") != order.tenant_id
        or request.get("action") != "APPROVE_CUSTOMER_REPORT"
        or request.get("resource_type") != "customer_report"
        or request.get("resource_id") != order.id
        or request.get("sha256") != review.report_sha256
        or effect.get("action") != "RELEASE_REPORT_TO_ORIGINAL_REQUESTER"
        or effect.get("target_id") != order.id
        or effect.get("target_sha256") != review.report_sha256
        or payload.get("operation_id") != review.signed_operation_id
        or payload.get("approval_id") != review.signed_approval_id
        or reviewer.get("principal_id") != review.signed_reviewer_principal_id
        or reviewer.get("role") != "report_reviewer"
        or author.get("principal_id") != control.requester_id
        or author.get("role") != "requester"
        or len(payload.get("prior_approvers", [])) != 1
        or prior.get("principal_id") != control.signed_approval_principal_id
        or prior.get("role") != "execution_approver"
        or not required_acr
        or not required_amr
        or payload["reviewer_authentication"].get("acr") != required_acr
        or not required_amr.issubset(set(payload["reviewer_authentication"].get("amr", [])))
        or not policy_version
        or re.fullmatch(r"[0-9a-f]{64}", policy_sha256) is None
        or payload["policy"].get("version") != policy_version
        or payload["policy"].get("sha256") != policy_sha256
        or payload["runtime"].get("source_commit") != current_source_commit
        or payload["runtime"].get("source_commit") != approval_evidence_payload.get("source_commit")
        or review.signed_approval_envelope_sha256 != digest
        or approval_evidence_payload.get("signed_approval_envelope_sha256") != digest
        or approval_evidence_payload.get("order_id") != order.id
        or approval_evidence_payload.get("tenant_id") != order.tenant_id
        or approval_evidence_payload.get("execution_job_id") != job.id
        or approval_evidence_payload.get("review_id") != review.id
        or approval_evidence_payload.get("requester_id") != control.requester_id
        or approval_evidence_payload.get("reviewer_id") != review.signed_reviewer_principal_id
        or approval_evidence_payload.get("execution_approver_id") != control.signed_approval_principal_id
        or approval_evidence_payload.get("report_sha256") != review.report_sha256
        or approval_evidence_payload.get("reviewed_tip_hash") != review.reviewed_tip_hash
        or approval_evidence_payload.get("decision") != "REPORT_APPROVED"
        or approval_evidence_payload.get("effect") != "RELEASE_REPORT_TO_ORIGINAL_REQUESTER"
        or approval_evidence_payload.get("approval_id") != review.signed_approval_id
        or approval_evidence_payload.get("operation_id") != review.signed_operation_id
        or approval_evidence_payload.get("nonce") != payload.get("nonce")
        or approval_evidence_payload.get("nonce_ledger_id") != review.nonce_ledger_id
        or approval_evidence_payload.get("policy_version") != policy_version
        or approval_evidence_payload.get("policy_sha256") != policy_sha256
        or approval_evidence_payload.get("source_commit") != current_source_commit
        or review.status != "APPROVED"
        or order.status not in {"REPORT_APPROVED", "REPORT_DELIVERED"}
        or job.status != "EXECUTED_REVIEW_REQUIRED"
        or control.status != "APPROVED_FOR_EXECUTION"
        or control.approver_id is not None
    ):
        raise SignedApprovalRuntimeRejected(
            "signed report approval is not bound to the current order, reviewer, report package or release effect"
        )

    if not (
        issued_at.astimezone(timezone.utc)
        <= reviewed_at
        < datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
    ):
        raise SignedApprovalRuntimeRejected("report approval was not consumed inside its signed validity window")
    if approval_is_current(payload, now=reviewed_at) is not True:
        raise SignedApprovalRuntimeRejected("report approval was expired or not yet valid when consumed")

    envelope_digest = digest
    _current_membership(
        db, author, expected_tenant=order.tenant_id,
        expected_role="requester", label="report author",
    )
    _current_membership(
        db, reviewer, expected_tenant=order.tenant_id,
        expected_role="report reviewer", label="report reviewer",
    )
    _current_membership(
        db, prior, expected_tenant=order.tenant_id,
        expected_role="execution approver", label="prior execution approver",
    )
    if len({author["principal_id"], reviewer["principal_id"], prior["principal_id"]}) != 3:
        raise SignedApprovalRuntimeRejected("report author, reviewer and prior approver must be three distinct principals")

    nonce_record = db.scalar(select(HumanGateApprovalNonce).where(
        HumanGateApprovalNonce.id == review.nonce_ledger_id,
        HumanGateApprovalNonce.tenant_id == order.tenant_id,
        HumanGateApprovalNonce.approval_id == review.signed_approval_id,
        HumanGateApprovalNonce.nonce == payload["nonce"],
        HumanGateApprovalNonce.operation_id == review.signed_operation_id,
        HumanGateApprovalNonce.action == "APPROVE_CUSTOMER_REPORT",
        HumanGateApprovalNonce.resource_type == "customer_report",
        HumanGateApprovalNonce.resource_id == order.id,
        HumanGateApprovalNonce.envelope_sha256 == envelope_digest,
        HumanGateApprovalNonce.consumed_at == int(review.reviewed_at),
    ))
    if nonce_record is None:
        raise SignedApprovalRuntimeRejected("signed report approval nonce is not durably consumed in the tenant ledger")

    rows_by_id = {row["id"]: row for row in evidence_rows}
    references = payload["evidence"]["records"]
    for reference in references:
        row = rows_by_id.get(reference["id"])
        if (
            row is None
            or row["tenant_id"] != order.tenant_id
            or row["seq"] != reference["sequence"]
            or row["record_type"] != reference["record_type"]
            or row["record_hash"] != reference["record_hash"]
        ):
            raise SignedApprovalRuntimeRejected("signed report approval Evidence reference is missing or changed")
    if (
        not references
        or references[-1]["record_hash"] != payload["evidence"]["tip_hash"]
        or payload["evidence"]["tip_hash"] != review.reviewed_tip_hash
    ):
        raise SignedApprovalRuntimeRejected("signed report approval Evidence tip does not match the reviewed snapshot")

    original_envelope_json = control.signed_approval_envelope_json
    if not isinstance(original_envelope_json, str) or not original_envelope_json:
        raise SignedApprovalRuntimeRejected("original signed execution approval envelope is missing")
    try:
        original_envelope = json.loads(original_envelope_json, object_pairs_hook=_unique_json_object)
        verify_signed_approval_envelope(original_envelope, trusted_public_keys)
        original_payload = original_envelope["payload"]
        original_issued_at = datetime.fromisoformat(original_payload["issued_at"].replace("Z", "+00:00"))
        validate_approval_semantics(original_payload, now=original_issued_at.astimezone(timezone.utc))
    except (ApprovalContractError, KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise SignedApprovalRuntimeRejected(f"original signed execution approval is invalid: {exc}") from None
    original_digest = signed_envelope_sha256(original_envelope)
    original_signer = original_envelope["signature"]["key_id"]
    original_reviewer = original_payload.get("reviewer")
    if (
        key_principals.get(original_signer) != control.signed_approval_principal_id
        or original_payload.get("tenant_id") != order.tenant_id
        or original_payload.get("request", {}).get("action") != "EXECUTE_PAID_ORDER"
        or original_payload.get("request", {}).get("resource_type") != "checkout_order"
        or original_payload.get("request", {}).get("resource_id") != order.id
        or original_payload.get("request", {}).get("sha256") != order.request_hash
        or original_payload.get("operation_id") != job.id
        or original_payload.get("author", {}).get("principal_id") != control.requester_id
        or not isinstance(original_reviewer, dict)
        or original_reviewer.get("principal_id") != control.signed_approval_principal_id
        or original_reviewer.get("role") != "execution_approver"
    ):
        raise SignedApprovalRuntimeRejected("original signed execution approval is not bound to this order")
    original_approval_rows = [
        row for row in evidence_rows
        if row["record_type"] == "human.revenue_execution_approval"
        and row["record_hash"] == control.approval_record_hash
    ]
    if len(original_approval_rows) != 1 or job.approval_record_hash != control.approval_record_hash:
        raise SignedApprovalRuntimeRejected("trusted execution-approval Evidence reference is missing")
    original_approval_row = original_approval_rows[0]
    if not trusted_record(original_approval_row):
        raise SignedApprovalRuntimeRejected("original execution-approval Evidence is not trusted")
    try:
        original_approval_payload = json.loads(original_approval_row["payload_json"])
    except (ValueError, TypeError):
        raise SignedApprovalRuntimeRejected("original execution-approval Evidence payload is invalid") from None
    if (
        original_approval_payload.get("signed_approval_envelope_sha256") != original_digest
        or original_approval_payload.get("approval_id") != original_payload.get("approval_id")
        or original_approval_payload.get("operation_id") != original_payload.get("operation_id")
        or original_approval_payload.get("nonce") != original_payload.get("nonce")
        or original_approval_payload.get("requester_id") != control.requester_id
        or original_approval_payload.get("approver_id") != control.signed_approval_principal_id
        or original_approval_payload.get("decision") != "APPROVED_FOR_EXECUTION"
        or original_approval_payload.get("source_commit") != original_payload.get("runtime", {}).get("source_commit")
        or original_approval_payload.get("approved_tip_hash") != original_payload.get("evidence", {}).get("tip_hash")
        or original_approval_row.get("prev_hash") != original_payload.get("evidence", {}).get("tip_hash")
        or approval_evidence_payload.get("execution_source_commit") != original_payload.get("runtime", {}).get("source_commit")
    ):
        raise SignedApprovalRuntimeRejected("original execution-approval Evidence does not bind its signed envelope")
    original_nonce = db.scalar(select(HumanGateApprovalNonce).where(
        HumanGateApprovalNonce.tenant_id == order.tenant_id,
        HumanGateApprovalNonce.approval_id == original_payload["approval_id"],
        HumanGateApprovalNonce.nonce == original_payload["nonce"],
        HumanGateApprovalNonce.operation_id == job.id,
        HumanGateApprovalNonce.action == "EXECUTE_PAID_ORDER",
        HumanGateApprovalNonce.resource_type == "checkout_order",
        HumanGateApprovalNonce.resource_id == order.id,
        HumanGateApprovalNonce.envelope_sha256 == original_digest,
    ))
    if original_nonce is None:
        raise SignedApprovalRuntimeRejected("original execution approval nonce is not durably consumed")

    # Re-check the original execution approval snapshot itself, not only the
    # later report-approval snapshot that contains its record references.
    original_references = original_payload.get("evidence", {}).get("records", [])
    for reference in original_references:
        if not isinstance(reference, dict):
            raise SignedApprovalRuntimeRejected("original execution approval Evidence reference is invalid")
        original_row = rows_by_id.get(reference.get("id"))
        if (
            original_row is None
            or original_row["tenant_id"] != order.tenant_id
            or original_row["seq"] != reference.get("sequence")
            or original_row["record_type"] != reference.get("record_type")
            or original_row["record_hash"] != reference.get("record_hash")
        ):
            raise SignedApprovalRuntimeRejected("original execution approval Evidence reference is missing or changed")
    if (
        not original_references
        or original_references[-1].get("record_hash") != original_payload.get("evidence", {}).get("tip_hash")
    ):
        raise SignedApprovalRuntimeRejected("original execution approval Evidence tip is invalid")

    try:
        original_issued_at = datetime.fromisoformat(
            original_payload["issued_at"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)
        original_expires_at = datetime.fromisoformat(
            original_payload["expires_at"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)
        original_nonce_consumed_at = datetime.fromtimestamp(
            int(original_nonce.consumed_at), tz=timezone.utc,
        )
        if not (
            original_issued_at
            <= original_nonce_consumed_at
            < original_expires_at
        ) or approval_is_current(original_payload, now=original_nonce_consumed_at) is not True:
            raise SignedApprovalRuntimeRejected(
                "original execution approval nonce was not consumed during its signed validity window"
            )
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise SignedApprovalRuntimeRejected(
            f"original execution approval nonce timing is invalid: {exc}"
        ) from None

    return True
