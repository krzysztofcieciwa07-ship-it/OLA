import pytest
from app.main import app



def _invoice_runner_result(tenant_id, requester_id, task, requested_tools, *, execution_context=None):
    import hashlib
    from app.invoice_verify import (
        build_business_result, canonical_json, parse_invoice_model_output,
        parse_invoice_verify_task,
    )
    assert requested_tools == ["invoice.verify"]
    contract = parse_invoice_verify_task(task)
    run_id = "run-invoice-test-001"
    profile = {"provider": "ollama", "model": "qwen2.5:7b-instruct", "invocation_type": "real_llm"}
    model_evidence = {
        "real_llm_invoked": True,
        **profile,
        "profile_id": "ollama:qwen2.5:7b-instruct",
        "profile_sha256": hashlib.sha256(canonical_json(profile).encode()).hexdigest(),
        "prompt_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "response_id": "ollama:" + "c" * 64,
        "response_id_is_provider_native": False,
        "provider_response_id_kind": "body_sha256_reference",
    }
    extracted = parse_invoice_model_output(canonical_json({
        "supplier": "ACME NV", "invoice_number": "INV-001", "currency": "EUR",
        "issue_date": "2026-12-01",
        "line_items": [{"description": "Consulting", "net_amount": "100.00", "vat_rate_percent": "21"}],
        "stated_totals": {"net": "100.00", "vat": "21.00", "gross": "121.00"},
        "unresolved_items": [], "model_discrepancies": [],
    }))
    context = dict(execution_context or {})
    context.update({"tenant_id": tenant_id, "requester_id": requester_id})
    business_result, digest = build_business_result(
        contract, extracted, model_evidence, execution_context=context,
        run_id=run_id,
        invoice_text_sha256=hashlib.sha256(contract["invoice_text"].encode()).hexdigest(),
    )
    return {
        "status": "BUSINESS_RESULT_READY",
        "run_id": run_id,
        "business_result": business_result,
        "business_result_sha256": digest,
        "model_evidence": model_evidence,
        "payment_action": "NONE",
        "customer_delivery": "NOT_DELIVERED",
    }




def test_internal_paid_order_execution_worker_route_is_registered():
    routes = {route.path for route in app.routes}
    assert "/internal/checkout-execution/{job_id}/run" in routes


def test_worker_runs_paid_order_once_and_replays_completed_response(monkeypatch):
    import json
    from sqlalchemy import select
    from fastapi.testclient import TestClient
    from app.main import app
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, EvidenceRecord
    from app.paid_order_execution import _append_locked
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve(ctx)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == ctx["order_id"]))
        job_id = job.id
    token = "worker-secret-" + "w" * 40
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    calls = []
    def fake_runner(tenant_id, requester_id, task, requested_tools, *, execution_context=None):
        calls.append((tenant_id, requester_id, task, requested_tools, execution_context))
        return _invoice_runner_result(
            tenant_id, requester_id, task, requested_tools,
            execution_context=execution_context,
        )
    import app.business_runtime as business_runtime
    # Patch the production runner behind the internal worker's explicit service boundary.
    monkeypatch.setattr(business_runtime, "run_invoice_verify_task", fake_runner)
    response = TestClient(app).post(
        f"/internal/checkout-execution/{job_id}/run",
        headers={"X-OLA-Worker-Token": token},
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "BUSINESS_RESULT_READY"
    assert response.json()["nina_status"] == "ALLOW"
    assert response.json()["business_result"]["calculation"]["gross"] == "121.00"
    assert response.json()["business_result_sha256"]
    assert response.json()["customer_delivery"] == "NOT_DELIVERED"
    assert len(calls) == 1
    second = TestClient(app).post(
        f"/internal/checkout-execution/{job_id}/run",
        headers={"X-OLA-Worker-Token": token},
    )
    assert second.status_code == 200, second.text
    assert second.json() == response.json()
    assert len(calls) == 1
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        assert job.status == "BUSINESS_RESULT_READY"
        assert job.attempt_count == 1
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"]
        )).all()
        events = [row.record_type for row in records]
        assert events.count("revenue.execution_started") == 1
        assert events.count("revenue.execution_completed") == 1
        from app.igor_evidence_verifier import trusted_record
        worker_events = [row for row in records if row.record_type in {
            "revenue.execution_started", "revenue.execution_completed"
        }]
        runtime_records = [row for row in records if row.record_type == "provenance.runtime"]
        assert len(worker_events) == 2
        assert len(runtime_records) == 1
        completion = next(row for row in worker_events if row.record_type == "revenue.execution_completed")
        completion_payload = json.loads(completion.payload_json)
        runtime_record = runtime_records[0]
        runtime_payload = json.loads(runtime_record.payload_json)
        from app.evidence_v4 import V4_META_KEY

        assert set(completion_payload) == {
            "order_id", "execution_job_id", "approval_record_hash",
            "started_evidence_id", "run_id", "status",
            "runtime_result_evidence_id", "business_result_sha256",
            "customer_report_sha256", "igor_status", "decision_report_sha256",
            "error_code", V4_META_KEY,
        }
        completion_meta = completion_payload[V4_META_KEY]
        assert completion_meta["version"] == 4
        assert completion_meta["record_type"] == "revenue.execution_completed"
        assert completion_meta["producer"] == "ola_runtime"
        assert completion_payload["status"] == "BUSINESS_RESULT_READY"
        assert completion_payload["igor_status"] == "VERIFIED"
        assert completion_payload["decision_report_sha256"] is None
        assert completion_payload["runtime_result_evidence_id"] == runtime_record.id
        assert completion_payload["business_result_sha256"] == response.json()["business_result_sha256"]
        assert response.json()["igor_status"] == "VERIFIED"
        assert response.json()["runtime_result_evidence_id"] == runtime_record.id
        report_package = response.json()["report"]
        from app.invoice_verify import canonical_json
        import hashlib
        report_digest = hashlib.sha256(
            canonical_json(report_package).encode("utf-8")
        ).hexdigest()
        assert report_package["customer_report_schema"] == "ola.customer-report-package.v1"
        assert report_package["order_id"] == ctx["order_id"]
        assert report_package["execution_job_id"] == job_id
        assert report_package["run_id"] == response.json()["run_id"]
        assert report_package["runtime_result_evidence_id"] == runtime_record.id
        assert report_package["runtime_result"] == response.json()["business_result"]
        assert report_package["runtime_result_sha256"] == response.json()["business_result_sha256"]
        assert report_package["model_evidence"] == response.json()["model_evidence"]
        assert response.json()["customer_report_sha256"] == report_digest
        assert completion_payload["customer_report_sha256"] == report_digest
        assert response.json()["customer_delivery"] == "NOT_DELIVERED"
        assert response.json()["next_gate"] == "SIGNED_REPORT_REVIEW_REQUIRED"

        assert set(runtime_payload) == {
            "schema", "run_id", "order_id", "execution_job_id", "requester_id",
            "request_hash", "task_sha256", "service_id", "service_version",
            "invoice_text_sha256", "result", "result_sha256", "model_evidence",
            "source_commit", "igor_verification", V4_META_KEY,
        }
        runtime_meta = runtime_payload[V4_META_KEY]
        assert runtime_meta["version"] == 4
        assert runtime_meta["record_type"] == "provenance.runtime"
        assert runtime_meta["producer"] == "ola_runtime"
        runtime_application_payload = {
            key: value for key, value in runtime_payload.items() if key != V4_META_KEY
        }
        assert runtime_application_payload["result"] == response.json()["business_result"]
        assert runtime_application_payload["result_sha256"] == response.json()["business_result_sha256"]
        assert runtime_application_payload["run_id"] == response.json()["run_id"]
        assert runtime_application_payload["task_sha256"] == runtime_application_payload["request_hash"]
        assert runtime_application_payload["service_id"] == "invoice.verify"
        assert runtime_application_payload["service_version"] == "1.0.0"
        assert runtime_application_payload["igor_verification"]["status"] == "VERIFIED"
        assert "task" not in runtime_application_payload
        assert "invoice_text" not in runtime_application_payload
        assert "invoice_text" not in runtime_application_payload["result"]

        from app.igor_evidence_verifier import verify_chain
        chain_rows = [{
            "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
            "record_type": row.record_type, "payload_json": row.payload_json,
            "prev_hash": row.prev_hash, "record_hash": row.record_hash,
        } for row in records]
        chain_ok, chain_reason = verify_chain(chain_rows)
        assert chain_ok, chain_reason
        assert all(trusted_record({
            "record_type": row.record_type,
            "payload_json": row.payload_json,
        }) for row in [*worker_events, *runtime_records])

    # Exercise the actual CLI in a separate process against the Evidence just
    # written by the worker. This verifies the CLI contract and the DB read path;
    # the worker runner above is deliberately mocked, so this is not a real-LLM proof.
    import subprocess
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[1]
    verification = subprocess.run(
        [
            sys.executable,
            str(repo_root / "scripts" / "verify_business_invoice.py"),
            "--tenant-id", ctx["tenant_id"],
            "--execution-job-id", job_id,
            "--run-id", response.json()["run_id"],
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert verification.returncode == 0, (
        f"stdout={verification.stdout}\\nstderr={verification.stderr}"
    )
    proof = json.loads(verification.stdout)
    assert proof["status"] == "VERIFIED", proof
    assert proof["execution_job_id"] == job_id, proof
    assert proof["run_id"] == response.json()["run_id"], proof
    assert proof["runtime_evidence_id"] == response.json()["runtime_result_evidence_id"], proof
    assert proof["business_result_sha256"] == response.json()["business_result_sha256"], proof
    assert proof["independent_igor"] == "VERIFIED", proof
    assert proof["payment_action"] == "NONE", proof
    assert proof["raw_invoice_text_emitted"] is False, proof


def test_worker_rejects_missing_or_wrong_token(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    token = "worker-secret-" + "w" * 40
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    client = TestClient(app)
    missing = client.post("/internal/checkout-execution/not-a-job/run")
    wrong = client.post("/internal/checkout-execution/not-a-job/run", headers={"X-OLA-Worker-Token": "wrong"})
    assert missing.status_code == 401
    assert wrong.status_code == 403


def test_stale_running_job_is_marked_interrupted_and_never_replayed(monkeypatch):
    import time
    from sqlalchemy import select
    from fastapi.testclient import TestClient
    from app.main import app
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, EvidenceRecord
    from test_paid_order_approval import _seed_paid_order, _approve
    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == ctx["order_id"]))
        job.status = "RUNNING"
        job.attempt_count = 1
        job.started_at = int(time.time()) - 901
        db.commit()
        job_id = job.id
    token = "worker-secret-" + "w" * 40
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    response = TestClient(app).post(
        f"/internal/checkout-execution/{job_id}/run",
        headers={"X-OLA-Worker-Token": token},
    )
    assert response.status_code == 409
    assert "manual reconciliation" in response.text
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        assert job.status == "INTERRUPTED"
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"]
        )).all()
        assert sum(row.record_type == "revenue.execution_interrupted" for row in records) == 1


def test_nina_failure_is_terminal_and_does_not_auto_retry(monkeypatch):
    from sqlalchemy import select
    from fastapi.testclient import TestClient
    from app.main import app
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, EvidenceRecord
    from test_paid_order_approval import _seed_paid_order, _approve
    import app.business_runtime as business_runtime
    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == ctx["order_id"]))
        job_id = job.id
    token = "worker-secret-" + "w" * 40
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)
    calls = []
    def failing_runner(*args, **kwargs):
        calls.append(1)
        raise RuntimeError("provider unavailable")
    monkeypatch.setattr(business_runtime, "run_invoice_verify_task", failing_runner)
    client = TestClient(app)
    first = client.post(f"/internal/checkout-execution/{job_id}/run", headers={"X-OLA-Worker-Token": token})
    second = client.post(f"/internal/checkout-execution/{job_id}/run", headers={"X-OLA-Worker-Token": token})
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "FAILED"
    assert second.status_code == 409
    assert len(calls) == 1
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        assert job.status == "FAILED"
        assert job.attempt_count == 1
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"]
        )).all()
        assert sum(row.record_type == "revenue.execution_failed" for row in records) == 1


def test_worker_fails_closed_when_secret_is_not_configured(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    monkeypatch.delenv("OLA_EXECUTION_WORKER_TOKEN", raising=False)
    response = TestClient(app).post("/internal/checkout-execution/not-a-job/run")
    assert response.status_code == 503


def test_worker_requires_real_model_before_consuming_approval(monkeypatch):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, CheckoutOrder
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
    monkeypatch.setenv("OLA_LLM_MODE", "deterministic")
    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(job_id)
    assert exc.value.code == 503
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
    assert job.status == "QUEUED"
    assert job.attempt_count == 0
    assert order.status == "PAID_PENDING_REVIEW"

@pytest.mark.parametrize("invalid_state", ["reader_role", "unknown_role", "revoked", "expired"])
def test_worker_blocks_execution_when_original_requester_is_no_longer_valid(monkeypatch, invalid_state):
    import time
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import ApiKey, CheckoutExecutionJob, CheckoutOrder
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve(ctx)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
        requester = db.get(ApiKey, ctx["requester_id"])
        if invalid_state == "reader_role":
            requester.role = "cockpit_reader"
        elif invalid_state == "unknown_role":
            requester.role = "unknown_requester_role"
        elif invalid_state == "revoked":
            requester.revoked_at = int(time.time())
        else:
            requester.expires_at = int(time.time()) - 1
        db.commit()

    calls = []
    def should_not_run(*args, **kwargs):
        calls.append(True)
        raise AssertionError("NINA runner must not execute for an invalidated requester")

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(job_id, runner=should_not_run)
    assert exc.value.code == 409
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
        assert job.status == "BLOCKED"
        assert job.attempt_count == 0
        assert order.status == "BLOCKED"


def test_worker_blocks_changed_task_scope_before_running_nina(monkeypatch):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, CheckoutOrder
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from test_paid_order_approval import _seed_paid_order, _approve
    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == ctx["order_id"]))
        job_id = job.id
        job.task = "changed after approval"
        db.commit()
    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(job_id)
    assert exc.value.code == 409
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
        assert job.status == "BLOCKED"
        assert job.attempt_count == 0
        assert order.status == "BLOCKED"


def test_worker_polling_selects_queued_and_stale_but_not_terminal_jobs(monkeypatch):
    import time
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob
    from scripts.run_paid_order_worker import pending_job_ids
    from test_paid_order_approval import _seed_paid_order, _approve
    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == ctx["order_id"]))
        queued_id = job.id
        job.status = "RUNNING"
        job.attempt_count = 1
        job.started_at = 100
        db.commit()
    assert queued_id in pending_job_ids(now=1000, stale_after_seconds=900)
    assert queued_id not in pending_job_ids(now=1000, stale_after_seconds=901)


def test_worker_batch_exit_code_signals_execution_failure(monkeypatch):
    import scripts.run_paid_order_worker as worker
    monkeypatch.setattr(worker, "pending_job_ids", lambda **kwargs: ["job-failed"])
    monkeypatch.setattr(worker, "execute_paid_order_job", lambda *args, **kwargs: {"status": "FAILED"})
    assert worker.run_once(now=1000) == 1


def test_worker_batch_exit_code_is_zero_for_empty_queue(monkeypatch):
    import scripts.run_paid_order_worker as worker
    monkeypatch.setattr(worker, "pending_job_ids", lambda **kwargs: [])
    assert worker.run_once(now=1000) == 0


def test_worker_once_mode_propagates_failed_batch_exit_code(monkeypatch):
    import sys
    import scripts.run_paid_order_worker as worker
    monkeypatch.setattr(sys, "argv", ["run_paid_order_worker.py", "--once"])
    monkeypatch.setattr(worker, "prepare_runtime_schema", lambda: None)
    monkeypatch.setattr(worker, "run_once", lambda **kwargs: 1)
    assert worker.main() == 1


def test_concurrent_worker_invocations_claim_one_execution_only(monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from sqlalchemy import select
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(CheckoutExecutionJob.order_id == ctx["order_id"]))
        job_id = job.id

    started = threading.Event()
    release = threading.Event()
    calls = []

    def blocked_runner(tenant_id, requester_id, task, requested_tools, *, execution_context=None):
        calls.append(job_id)
        started.set()
        assert release.wait(timeout=5), "test runner was not released"
        return _invoice_runner_result(
            tenant_id, requester_id, task, requested_tools,
            execution_context=execution_context,
        )

    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(execute_paid_order_job, job_id, runner=blocked_runner)
        assert started.wait(timeout=5), "first worker did not claim the job"
        with pytest.raises(PaidOrderExecutionRejected) as exc:
            execute_paid_order_job(job_id, runner=blocked_runner)
        assert exc.value.code == 409
        assert "already running" in str(exc.value)
        release.set()
        result = first.result(timeout=10)

    assert result["status"] == "BUSINESS_RESULT_READY"
    assert len(calls) == 1


def test_worker_rechecks_execution_approver_role_before_running_nina(monkeypatch):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import ApiKey, CheckoutExecutionJob, CheckoutOrder
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve(ctx)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        approver = db.get(ApiKey, ctx["approver_id"])
        approver.role = "tenant"
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
        db.commit()

    calls = []
    def forbidden_runner(*args, **kwargs):
        calls.append(True)
        return {"status": "SHOULD_NOT_RUN"}

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(job_id, runner=forbidden_runner)
    assert exc.value.code == 409
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
    assert job.status == "BLOCKED"
    assert order.status == "BLOCKED"


def test_legacy_api_key_approval_cannot_execute_queued_job(monkeypatch):
    from app import paid_order_execution as execution_module
    from app.human_gate import require_human_gate_v1
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, CheckoutOrder, CheckoutOrderControl, EvidenceRecord
    from sqlalchemy import select
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve(ctx)
    assert approved.status_code == 200, approved.text
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id

    # Restore the production guard: a legacy queued job must not be executable.
    monkeypatch.setattr(execution_module, "require_human_gate_v1", require_human_gate_v1)
    calls = []
    def forbidden_runner(*args, **kwargs):
        calls.append(True)
        raise AssertionError("runner must not be reached")

    with pytest.raises(execution_module.PaidOrderExecutionRejected) as exc:
        execution_module.execute_paid_order_job(job_id, runner=forbidden_runner)
    assert exc.value.code == 503
    assert "OIDC subject verification" in str(exc.value)
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ctx["order_id"]
        ))
        events = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type.in_([
                "revenue.execution_started", "revenue.execution_completed"
            ]),
        )).all()
    assert job.status == "QUEUED"
    assert job.attempt_count == 0
    assert order.status == "PAID_PENDING_REVIEW"
    assert control.status == "APPROVED_FOR_EXECUTION"
    assert events == []


@pytest.mark.parametrize("identity_field", ["requester_id", "approver_id"])
@pytest.mark.parametrize("lifecycle_field", ["revoked_at", "expires_at"])
def test_worker_rejects_revoked_or_expired_requester_and_approver(monkeypatch, identity_field, lifecycle_field):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import ApiKey, CheckoutExecutionJob
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    approved = _approve(ctx)
    assert approved.status_code == 200, approved.text
    key_id = ctx[identity_field]
    with SessionLocal() as db:
        key = db.get(ApiKey, key_id)
        setattr(key, lifecycle_field, 1)
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
        db.commit()

    calls = []
    def forbidden_runner(*args, **kwargs):
        calls.append(True)
        raise AssertionError("revoked or expired identity must block worker execution")

    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(job_id, runner=forbidden_runner)
    assert exc.value.code == 409
    assert calls == []


@pytest.mark.parametrize("invalid_task", [
    "not-json",
    '{"service_id":"invoice.verify","service_version":"9.9.9","invoice_text":"invoice"}',
    '{"service_id":"invoice.verify","service_version":"1.0.0"}',
    '{"service_id":"invoice.other","service_version":"1.0.0","invoice_text":"invoice"}',
])
def test_worker_blocks_invalid_invoice_contract_before_runner_and_attempt(monkeypatch, invalid_task):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, CheckoutOrder
    from app.paid_order_execution import execute_paid_order_job, PaidOrderExecutionRejected
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch, task=invalid_task)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
    calls = []
    def forbidden_runner(*args, **kwargs):
        calls.append(True)
        raise AssertionError("invalid invoice task must be blocked before dispatch")
    with pytest.raises(PaidOrderExecutionRejected) as exc:
        execute_paid_order_job(job_id, runner=forbidden_runner)
    assert exc.value.code == 409
    assert calls == []
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
    assert job.status == "BLOCKED"
    assert job.attempt_count == 0
    assert order.status == "BLOCKED"
    assert job.status != "EXECUTED_REVIEW_REQUIRED"


def test_worker_invalid_model_invoice_output_never_becomes_review_required(monkeypatch):
    from sqlalchemy import select
    from fastapi.testclient import TestClient
    from app.main import app
    from app.database import SessionLocal
    from app.models import CheckoutExecutionJob, CheckoutOrder
    from app.paid_order_execution import execute_paid_order_job
    import app.agent_runtime as agent_runtime
    from test_paid_order_approval import _seed_paid_order, _approve

    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
    monkeypatch.setattr(agent_runtime, "_invoke_llm", lambda *args: {
        "provider": "ollama", "model": "qwen2.5:7b-instruct",
        "invocation_type": "real_llm", "prompt_digest": "a" * 64,
        "response_id": "ollama:" + "b" * 64, "response_id_kind": "body_sha256_reference",
        "output": "not-json",
    })
    result = execute_paid_order_job(job_id)
    assert result["status"] == "FAILED"
    assert result["status"] != "EXECUTED_REVIEW_REQUIRED"
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
    assert job.status == "FAILED"
    assert job.attempt_count == 1
    assert order.status == "FAILED"



def test_worker_igor_rejects_tampered_invoice_arithmetic_even_with_recomputed_digest(monkeypatch):
    import hashlib
    from fastapi.testclient import TestClient
    from sqlalchemy import select
    from app.main import app
    from app.database import SessionLocal
    from app.invoice_verify import canonical_json
    from app.models import CheckoutExecutionJob, CheckoutOrder, EvidenceRecord
    from test_paid_order_approval import _seed_paid_order, _approve
    import app.business_runtime as business_runtime

    ctx = _seed_paid_order(monkeypatch)
    assert _approve(ctx).status_code == 200
    with SessionLocal() as db:
        job = db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        ))
        job_id = job.id
    token = "worker-secret-" + "w" * 40
    monkeypatch.setenv("OLA_EXECUTION_WORKER_TOKEN", token)

    def tampering_runner(tenant_id, requester_id, task, requested_tools, *, execution_context=None):
        output = _invoice_runner_result(
            tenant_id, requester_id, task, requested_tools,
            execution_context=execution_context,
        )
        output["business_result"]["calculation"]["gross"] = "999.99"
        output["business_result_sha256"] = hashlib.sha256(
            canonical_json(output["business_result"]).encode("utf-8")
        ).hexdigest()
        return output

    monkeypatch.setattr(business_runtime, "run_invoice_verify_task", tampering_runner)
    response = TestClient(app).post(
        f"/internal/checkout-execution/{job_id}/run",
        headers={"X-OLA-Worker-Token": token},
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "FAILED"
    with SessionLocal() as db:
        job = db.get(CheckoutExecutionJob, job_id)
        order = db.get(CheckoutOrder, ctx["order_id"])
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"]
        )).all()
    assert job.status == "FAILED"
    assert job.attempt_count == 1
    assert order.status == "FAILED"
    assert sum(row.record_type == "provenance.runtime" for row in records) == 0
    assert sum(row.record_type == "revenue.execution_failed" for row in records) == 1
