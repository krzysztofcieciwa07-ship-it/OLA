"""Report review and tenant-bound delivery tests for paid OLA orders."""
import hashlib
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import CheckoutExecutionJob, CheckoutReportReview, CheckoutOrder, EvidenceRecord
from app.paid_order_execution import execute_paid_order_job
from test_paid_order_approval import _seed_paid_order, _approve, _approve_signed





def _tip(ctx):
    """Read the current tenant evidence tip for an approval-bound report test."""
    with SessionLocal() as db:
        return db.scalar(
            select(EvidenceRecord.record_hash)
            .where(EvidenceRecord.tenant_id == ctx["tenant_id"])
            .order_by(EvidenceRecord.seq.desc())
            .limit(1)
        )


@pytest.fixture(autouse=True)
def _sqlite_report_worker_nonce_adapter(monkeypatch):
    """Report-review unit tests run on SQLite; PostgreSQL nonce is proven separately."""
    from app.approval_nonce_ledger import PostgresApprovalNonceLedger
    monkeypatch.setattr(
        PostgresApprovalNonceLedger, "consume",
        lambda self, db, **kwargs: "test-only-postgres-nonce-consumed",
    )


def _completed_order(monkeypatch):
    from app import nina_execution
    from app.hashchain import canonical_json

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve_signed(ctx, monkeypatch)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id

    confidential = "CONFIDENTIAL_REPORT_BODY_" + ctx["order_id"]
    runtime_result = {
        "summary": confidential,
        "invoice_id": ctx["order_id"],
        "gross_total": "1210.00",
        "status": "VERIFIED",
    }
    run_id = "run-" + ctx["order_id"]
    runtime_commit = "a" * 40
    runner_state = {}

    def runner(tenant_id, requester_id, task_text, requested_tools, *, execution_context=None):
        runtime_record = nina_execution.append_record(
            tenant_id,
            "provenance.runtime",
            {
                "run_id": run_id,
                "commit": runtime_commit,
                "task": task_text,
                "result": runtime_result,
                "provider": "test",
                "model": "report-review-fixture",
                "invocation_type": "local_deterministic_model",
                "llm_invocations": 0,
                "response_ids": [],
                "requester_id": requester_id,
                **(execution_context or {}),
            },
        )
        decision_report_material = {
            "summary": confidential,
            "report_id": ctx["order_id"],
            "task": task_text,
            "evidence_ids": [runtime_record["id"]],
        }
        decision_report_digest = hashlib.sha256(
            canonical_json(decision_report_material).encode("utf-8")
        ).hexdigest()
        runner_result = {
            "run_id": run_id,
            "nina": {"status": "VERIFIED"},
            "igor": {"status": "VERIFIED"},
            "provenance": {"status": "VERIFIED", "commit": runtime_commit},
            "replay_verification": {"status": "VERIFIED"},
            "decision_report": {
                **decision_report_material,
                "report_sha256": decision_report_digest,
            },
            "runtime_result": runtime_result,
            "runtime_result_evidence_id": runtime_record["id"],
            "status": "REVIEW",
        }
        runner_state.update({
            "result": runner_result,
            "decision_report_digest": decision_report_digest,
            "runtime_record_id": runtime_record["id"],
        })
        return runner_result

    result = execute_paid_order_job(job_id, runner=runner)
    assert result["status"] == "EXECUTED_REVIEW_REQUIRED"
    assert result["report"]["runtime_result_evidence_id"] == runner_state["runtime_record_id"]
    assert result["report"]["runtime_result"] == runtime_result
    assert result["report"]["decision_report"]["evidence_ids"] == [runner_state["runtime_record_id"]]
    assert result["customer_report_sha256"] == hashlib.sha256(
        canonical_json(result["report"]).encode("utf-8")
    ).hexdigest()
    ctx.update({
        "job_id": job_id,
        "report_digest": result["customer_report_sha256"],
        "decision_report_digest": runner_state["decision_report_digest"],
        "runtime_result": runtime_result,
        "runtime_result_evidence_id": runner_state["runtime_record_id"],
        "confidential": confidential,
    })
    return ctx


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


def test_report_review_and_signed_approval_routes_are_registered():
    paths = {route.path for route in app.routes}
    assert "/checkout-orders/{order_id}/review-report" in paths
    assert "/checkout-orders/{order_id}/report/preview" in paths
    assert "/checkout-orders/{order_id}/report" in paths
    assert "/checkout-orders/{order_id}/signed-report-approval/preview" in paths
    assert "/checkout-orders/{order_id}/signed-report-approval/challenge" in paths
    assert "/checkout-orders/{order_id}/signed-report-approval" in paths


def test_signed_report_approval_submission_handlers_are_present():
    from app import signed_approval_submission as submission

    assert callable(submission.preview_signed_customer_report)
    assert callable(submission.prepare_signed_customer_report_approval_challenge)
    assert callable(submission.accept_signed_customer_report_approval)

def test_signed_report_routes_reject_missing_oidc_before_processing():
    client = TestClient(app)
    preview = client.get("/checkout-orders/00000000-0000-0000-0000-000000000001/signed-report-approval/preview")
    challenge = client.post(
        "/checkout-orders/00000000-0000-0000-0000-000000000001/signed-report-approval/challenge",
        json={"reason": "review"},
    )
    submission = client.post(
        "/checkout-orders/00000000-0000-0000-0000-000000000001/signed-report-approval",
        json={"envelope": {}},
    )
    assert preview.status_code == 401
    assert challenge.status_code == 401
    assert submission.status_code == 401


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


def test_legacy_api_key_review_cannot_release_customer_report(monkeypatch):
    ctx = _completed_order(monkeypatch)
    approved = _review(ctx)
    assert approved.status_code == 200, approved.text
    approval_body = approved.json()
    assert approval_body["status"] == "REPORT_APPROVED"
    assert "report" not in approval_body

    wrong_identity = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['approver_key']}"},
    )
    assert wrong_identity.status_code == 403

    delivered = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert delivered.status_code == 409, delivered.text
    assert "signed report approval" in delivered.text.lower()

    with SessionLocal() as db:
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        ))
        order = db.get(CheckoutOrder, ctx["order_id"])
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"]
        )).all()
    assert review.status == "APPROVED"
    assert review.signed_approval_envelope_json is None
    assert review.signed_approval_envelope_sha256 is None
    assert review.delivery_evidence_id is None
    assert order.status == "REPORT_APPROVED"
    assert sum(row.record_type == "revenue.report_delivered" for row in records) == 0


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

    # Simulate an existing legacy-approved review, then restore the real guard.
    monkeypatch.setattr(review_module, "require_human_gate_v1", require_human_gate_v1)
    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert response.status_code == 409, response.text
    assert "signed report approval" in response.text.lower()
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


def test_report_package_must_match_source_runtime_evidence_result(monkeypatch):
    from app.models import CheckoutOrder
    from app.report_review import _require_runtime_result_evidence, _tenant_records, PaidReportReviewRejected

    ctx = _completed_order(monkeypatch)
    with SessionLocal() as db:
        order = db.get(CheckoutOrder, ctx["order_id"])
        job = db.get(CheckoutExecutionJob, ctx["job_id"])
        _rows, records = _tenant_records(db, ctx["tenant_id"])
        report = json.loads(job.result_json)["report"]

        # Keep Evidence untouched and try to replace the business result in the
        # exact customer package. Hashing alone would authenticate the altered
        # package, but source-Evidence binding must reject the divergence.
        report["runtime_result"] = {
            **report["runtime_result"],
            "gross_total": "0.00",
        }
        with pytest.raises(PaidReportReviewRejected, match="runtime result"):
            _require_runtime_result_evidence(
                records, report, order, job, ctx["requester_id"],
            )


def test_report_review_rejects_outer_package_mutation_even_if_decision_report_is_unchanged(monkeypatch):
    ctx = _completed_order(monkeypatch)
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, ctx["job_id"])
        job_result = json.loads(job.result_json)
        job_result["report"]["runtime_result"]["gross_total"] = "0.00"
        job.result_json = json.dumps(job_result, sort_keys=True, separators=(",", ":"))
        db.commit()

    response = _review(ctx)
    assert response.status_code == 409, response.text
    with SessionLocal() as db:
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        ))
    assert review is None


def test_report_delivery_rejects_outer_package_mutation_after_approval(monkeypatch):
    ctx = _completed_order(monkeypatch)
    approved = _review(ctx)
    assert approved.status_code == 200, approved.text

    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, ctx["job_id"])
        job_result = json.loads(job.result_json)
        job_result["report"]["provenance"]["status"] = "BLOCK"
        job.result_json = json.dumps(job_result, sort_keys=True, separators=(",", ":"))
        db.commit()

    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert response.status_code == 409, response.text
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
    assert review.delivery_evidence_id is None
    assert order.status == "REPORT_APPROVED"
    assert deliveries == []


def test_reviewer_can_preview_exact_full_package_before_approval(monkeypatch):
    ctx = _completed_order(monkeypatch)
    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report/preview",
        headers={"Authorization": f"Bearer {ctx['reviewer_key']}"},
    )
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["status"] == "REPORT_PREVIEW_READY"
    assert preview["order_id"] == ctx["order_id"]
    assert preview["execution_job_id"] == ctx["job_id"]
    assert preview["report_sha256"] == ctx["report_digest"]
    assert preview["tip_hash"] == _tip(ctx)
    assert preview["read_only"] is True
    assert preview["approval_created"] is False
    assert preview["customer_delivery"] == "NOT_DELIVERED"
    assert preview["report"]["runtime_result"] == ctx["runtime_result"]
    assert preview["report"]["customer_report_schema"] == "ola.customer-report-package.v1"

    with SessionLocal() as db:
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == ctx["order_id"]
        ))
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "human.customer_report_approval",
        )).all()
        deliveries = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "revenue.report_delivered",
        )).all()
    assert review is None
    assert approvals == []
    assert deliveries == []


def test_read_only_preview_remains_available_while_human_approval_is_fail_closed(monkeypatch):
    from app import report_review as review_module
    from app.human_gate import require_human_gate_v1

    ctx = _completed_order(monkeypatch)
    # The production Human Gate remains deliberately unavailable. Preview is
    # read-only and must not invoke or weaken that approval boundary.
    monkeypatch.setattr(review_module, "require_human_gate_v1", require_human_gate_v1)
    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report/preview",
        headers={"Authorization": f"Bearer {ctx['reviewer_key']}"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["approval_created"] is False
    assert response.json()["customer_delivery"] == "NOT_DELIVERED"


def test_report_preview_rejects_non_reviewer_identity(monkeypatch):
    ctx = _completed_order(monkeypatch)
    response = TestClient(app).get(
        f"/checkout-orders/{ctx['order_id']}/report/preview",
        headers={"Authorization": f"Bearer {ctx['requester_key']}"},
    )
    assert response.status_code == 403
