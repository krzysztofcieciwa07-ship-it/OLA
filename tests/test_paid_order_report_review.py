"""Report review and tenant-bound delivery tests for paid OLA orders."""
import hashlib
import json

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import CheckoutExecutionJob, CheckoutReportReview, CheckoutOrder, EvidenceRecord
from app.paid_order_execution import execute_paid_order_job
from test_paid_order_approval import _seed_paid_order, _approve, _approve_signed


def _completed_order(monkeypatch):
    from app import nina_execution

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve_signed(ctx, monkeypatch)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id

    confidential = "CONFIDENTIAL_REPORT_BODY_" + ctx["order_id"]
    report_body = {"summary": confidential, "report_id": ctx["order_id"]}
    report_digest = hashlib.sha256(
        json.dumps(report_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    decision_report = {**report_body, "report_sha256": report_digest}
    def runner(*args, **kwargs):
        return {
            "run_id": "run-" + ctx["order_id"],
            "nina": {"status": "VERIFIED"},
            "igor": {"status": "VERIFIED"},
            "provenance": {"status": "VERIFIED"},
            "replay_verification": {"status": "VERIFIED"},
            "decision_report": decision_report,
            "status": "REVIEW",
        }
    result = execute_paid_order_job(job_id, runner=runner)
    assert result["status"] == "EXECUTED_REVIEW_REQUIRED"
    ctx.update({"job_id": job_id, "report_digest": report_digest, "confidential": confidential})
    return ctx


def _tip(ctx):
    response = TestClient(app).get("/evidence/tip", headers={"X-API-Key": ctx["requester_key"]})
    assert response.status_code == 200, response.text
    return response.json()["tip_hash"]


def _review(ctx, *, reviewer_key=None, tip_hash=None, report_sha256=None):
    return TestClient(app).post(
        f"/checkout-orders/{ctx['order_id']}/review-report",
        headers={"Authorization": f"Bearer {reviewer_key or ctx['reviewer_key']}"},
        json={
            "tip_hash": tip_hash or _tip(ctx),
            "report_sha256": report_sha256 or ctx["report_digest"],
            "reason": "Independent review of the exact report and evidence tip",
        },
    )




def _approve_signed_report(ctx, monkeypatch, *, reason="Independently reviewed the exact completed customer report"):
    """Test-only external OIDC + Ed25519 path for the report-release effect."""
    import base64
    import json
    import os
    import uuid
    from datetime import datetime, timezone

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from app.approval_contract_v1 import (
        oidc_session_fingerprint,
        oidc_subject_fingerprint,
        signing_input,
    )
    from app.approval_identity import VerifiedSubject
    from app.approval_nonce_ledger import PostgresApprovalNonceLedger
    from app.models import HumanGateApprovalNonce, HumanGateMembership

    fingerprint_key = b"ola-test-only-fingerprint-key-material-32-bytes!"
    fingerprint_key_id = "ci-identity-k1"
    issuer = "https://login.example.test/tenant"
    subject = f"report-reviewer:{ctx['reviewer_id']}"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    auth_time = int(now.timestamp()) - 10
    session_id = "test-report-review-session-" + uuid.uuid4().hex

    monkeypatch.setenv(
        "OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_B64",
        base64.urlsafe_b64encode(fingerprint_key).rstrip(b"=").decode("ascii"),
    )
    monkeypatch.setenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID", fingerprint_key_id)

    subject_fingerprint = oidc_subject_fingerprint(
        fingerprint_key, fingerprint_key_id, ctx["tenant_id"], issuer, subject,
    )["value"]
    with SessionLocal() as db:
        db.add(HumanGateMembership(
            id=ctx["reviewer_id"],
            tenant_id=ctx["tenant_id"],
            issuer=issuer,
            subject_fingerprint=subject_fingerprint,
            fingerprint_key_id=fingerprint_key_id,
            role="report_reviewer",
            membership_version=1,
            active=True,
            revoked_at=None,
        ))
        db.commit()

    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = "ci-report-approval-" + uuid.uuid4().hex
    public_b64 = base64.urlsafe_b64encode(public_raw).rstrip(b"=").decode("ascii")
    trusted_keys = json.loads(os.environ["OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON"])
    key_principals = json.loads(os.environ["OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON"])
    trusted_keys[key_id] = public_b64
    key_principals[key_id] = ctx["reviewer_id"]
    monkeypatch.setenv("OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON", json.dumps(trusted_keys))
    monkeypatch.setenv("OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON", json.dumps(key_principals))

    verified_subject = VerifiedSubject(
        issuer=issuer,
        subject=subject,
        tenant_id=ctx["tenant_id"],
        auth_time=auth_time,
        acr="urn:example:loa:2",
        amr=("webauthn", "mfa"),
        session_id=session_id,
    )
    monkeypatch.setattr(
        "app.approval_identity.verify_subject_token",
        lambda _token: verified_subject,
    )
    # The production report-review path is PostgreSQL-only. This adapter exists
    # only in this isolated SQLite test; the PG17 integration tests exercise the
    # real ledger implementation and its transaction semantics.
    monkeypatch.setattr(
        "app.signed_approval_submission._require_postgresql",
        lambda _db, _effect: None,
    )

    def consume_test_nonce(_self, db, **fields):
        row = HumanGateApprovalNonce(id=str(uuid.uuid4()), **fields)
        db.add(row)
        db.flush()
        return row.id

    monkeypatch.setattr(PostgresApprovalNonceLedger, "consume", consume_test_nonce)

    client = TestClient(app)
    authorization = {"Authorization": "Bearer test-only-verified-report-reviewer"}
    challenge_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/report-approval/challenge",
        headers=authorization,
        json={"reason": reason},
    )
    assert challenge_response.status_code == 200, challenge_response.text
    challenge = challenge_response.json()
    payload = challenge["payload"]
    session_fingerprint = oidc_session_fingerprint(
        fingerprint_key,
        fingerprint_key_id,
        ctx["tenant_id"],
        issuer,
        subject,
        session_id,
    )["value"]
    assert payload["reviewer_authentication"]["session_fingerprint"] == session_fingerprint

    signature = base64.urlsafe_b64encode(
        private_key.sign(signing_input(payload))
    ).rstrip(b"=").decode("ascii")
    envelope = {
        "payload": payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "value": signature,
        },
    }
    approval_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/report-approval",
        headers=authorization,
        json={"envelope": envelope},
    )
    return approval_response


def test_checkout_retry_never_discloses_completed_report(monkeypatch):
    from app.main import app as main_app
    ctx = _completed_order(monkeypatch)
    response = TestClient(main_app).post(
        "/checkout",
        headers={"X-API-Key": ctx["requester_key"], "Idempotency-Key": ctx["idempotency_key"]},
        json={"task": ctx["task"]},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    serialized = json.dumps(body, sort_keys=True)
    assert "execution_result" not in body
    assert "report" not in body
    assert ctx["confidential"] not in serialized


def test_report_review_and_download_routes_are_registered():
    paths = {route.path for route in app.routes}
    assert "/checkout-orders/{order_id}/review-report" in paths
    assert "/checkout-orders/{order_id}/report-approval/challenge" in paths
    assert "/checkout-orders/{order_id}/report-approval" in paths
    assert "/checkout-orders/{order_id}/report" in paths


def test_customer_cannot_download_report_before_independent_review(monkeypatch):
    ctx = _completed_order(monkeypatch)
    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert response.status_code == 409
    assert ctx["confidential"] not in response.text


def test_report_review_requires_third_distinct_identity(monkeypatch):
    ctx = _completed_order(monkeypatch)
    requester_attempt = _review(ctx, reviewer_key=ctx["requester_key"])
    approver_attempt = _review(ctx, reviewer_key=ctx["approver_key"])
    assert requester_attempt.status_code == 403
    assert approver_attempt.status_code == 403


def test_report_review_binds_digest_and_fresh_evidence_tip(monkeypatch):
    ctx = _completed_order(monkeypatch)
    wrong_digest = _review(ctx, report_sha256="f" * 64)
    assert wrong_digest.status_code == 409
    stale_tip = _review(ctx, tip_hash="0" * 64)
    assert stale_tip.status_code == 409
    with SessionLocal() as db:
        assert db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        )) is None


def test_reviewed_report_is_delivered_only_to_original_requester(monkeypatch):
    ctx = _completed_order(monkeypatch)
    approved = _approve_signed_report(ctx, monkeypatch)
    assert approved.status_code == 200, approved.text
    approval_body = approved.json()
    assert approval_body["status"] == "REPORT_APPROVED"
    assert "report" not in approval_body
    assert ctx["confidential"] not in json.dumps(approval_body)

    wrong_identity = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['approver_key']}"},
    )
    assert wrong_identity.status_code == 403

    delivered = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert delivered.status_code == 200, delivered.text
    assert delivered.json()["status"] == "REPORT_DELIVERED"
    assert delivered.json()["report"]["decision_report"]["summary"] == ctx["confidential"]

    repeated = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert repeated.status_code == 200
    assert repeated.json() == delivered.json()

    with SessionLocal() as db:
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        ))
        order = db.get(CheckoutOrder, ctx["order_id"])
        job = db.get(CheckoutExecutionJob, ctx["job_id"])
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"]
        )).all()
    assert review.status == "APPROVED"
    assert review.delivery_evidence_id
    assert review.reviewer_id == ctx["reviewer_id"]
    assert order.status == "REPORT_DELIVERED"
    assert job.status == "EXECUTED_REVIEW_REQUIRED"
    assert sum(row.record_type == "human.customer_report_approval" for row in records) == 1
    assert sum(row.record_type == "revenue.report_delivered" for row in records) == 1


def test_third_tenant_key_without_report_reviewer_role_is_rejected(monkeypatch):
    import uuid
    from app.api_key_hashing import api_key_fingerprint
    from app.models import ApiKey
    ctx = _completed_order(monkeypatch)
    ordinary_key = "ordinary-tenant-key-" + uuid.uuid4().hex
    with SessionLocal() as db:
        db.add(ApiKey(
            id=str(uuid.uuid4()), tenant_id=ctx["tenant_id"],
            key_hash=api_key_fingerprint(ordinary_key), role="tenant",
        ))
        db.commit()
    response = _review(ctx, reviewer_key=ordinary_key)
    assert response.status_code == 403



def test_api_key_report_reviewer_cannot_release_without_real_human_gate(monkeypatch):
    from app import report_review as review_module
    from app.human_gate import require_human_gate_v1
    ctx = _completed_order(monkeypatch)
    # Restore the real production guard after the legacy fixture's local bypass.
    monkeypatch.setattr(review_module, "require_human_gate_v1", require_human_gate_v1)

    response = _review(ctx)
    assert response.status_code == 503, response.text
    assert "OIDC subject verification" in response.text
    with SessionLocal() as db:
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        ))
        order = db.get(CheckoutOrder, ctx["order_id"])
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "human.customer_report_approval",
        )).all()
        deliveries = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "revenue.report_delivered",
        )).all()
    assert review is None
    assert order.status == "EXECUTED_REVIEW_REQUIRED"
    assert approvals == []
    assert deliveries == []



def test_legacy_approved_report_cannot_be_delivered(monkeypatch):
    from app import report_review as review_module
    from app.human_gate import require_human_gate_v1
    ctx = _completed_order(monkeypatch)
    approved = _review(ctx)
    assert approved.status_code == 200, approved.text

    # Simulate an existing legacy-approved review, then verify the signed
    # delivery boundary rejects it because no valid envelope/nonce exists.
    monkeypatch.setattr(review_module, "require_human_gate_v1", require_human_gate_v1)
    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert response.status_code == 409, response.text
    assert "trusted report approval evidence" in response.text
    with SessionLocal() as db:
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        ))
        order = db.get(CheckoutOrder, ctx["order_id"])
        deliveries = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "revenue.report_delivered",
        )).all()
    assert review.status == "APPROVED"
    assert order.status == "REPORT_APPROVED"
    assert review.delivery_evidence_id is None
    assert deliveries == []
