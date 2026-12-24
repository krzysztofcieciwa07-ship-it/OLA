import hashlib
import json
import os
import re
import uuid
import time
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, Header, HTTPException, Request
from starlette.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from .runtime_provenance import runtime_source_commit
from .database import Base, engine, SessionLocal, append_evidence_atomic, begin_write_transaction, prepare_runtime_schema, verify_postgres_schema, verify_sqlite_evidence_guards, verify_sqlite_human_gate_membership_guards
from .models import Tenant, ApiKey, EvidenceRecord, CheckoutOrder, CheckoutOrderControl, CheckoutExecutionJob
from .api_key_hashing import api_key_fingerprint
from .hashchain import canonical_json
from .igor_evidence_verifier import verify_chain
from .agent_runtime import run_agent_task
from .agent_registry import build_agent_registry
from .execution_safety_gate import ExecutionDecision, ExecutionSafetyGate
from .business_runtime import run_invoice_task
from .nina import NinaOrchestrator, NinaTask, REGISTERED_TOOLS
from .nina_workflow import run_nina_workflow
from .nina_workflow_gate import approve_workflow, approve_nina_candidate, WorkflowApprovalRejected
from .workflow_engine import WorkflowPlanError
from .chat_runtime import chat
from .revenue import create_checkout, retrieve_checkout, payment_verified
from .stripe_webhook import process_checkout_event
from .order_approval import approve_paid_order, PaidOrderApprovalRejected
from .paid_order_execution import execute_paid_order_job, verify_worker_token, PaidOrderExecutionRejected
from .report_review import approve_paid_order_report, deliver_paid_order_report, PaidReportReviewRejected
from .revolut_merchant import (
    create_revolut_order, process_revolut_event, validate_revolut_configuration,
    reconcile_pending_revolut_refunds, reconcile_revolut_payment_order,
    _discover_missing_revolut_refunds,
)

_SIGNED_APPROVAL_MAX_REQUEST_BYTES = 66_128
_SIGNED_APPROVAL_PATH = re.compile(r"^/checkout-orders/[^/]+/(?:signed-approval|report-approval)(?:/challenge)?$")


class SignedApprovalRequestBodyLimitMiddleware:
    """Bound signed-approval HTTP bytes before FastAPI parses the JSON body."""

    def __init__(self, app, *, max_body_bytes: int = _SIGNED_APPROVAL_MAX_REQUEST_BYTES):
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be a positive integer")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def _reject(self, send, status: int, detail: str):
        body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope, receive, send):
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or _SIGNED_APPROVAL_PATH.fullmatch(scope.get("path", "")) is None
        ):
            await self.app(scope, receive, send)
            return

        content_lengths = [
            value for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(content_lengths) > 1:
            await self._reject(send, 400, "ambiguous Content-Length header")
            return
        if content_lengths:
            raw_length = content_lengths[0].strip()
            if not raw_length or not raw_length.isdigit() or len(raw_length) > 20:
                await self._reject(send, 400, "invalid Content-Length header")
                return
            if int(raw_length) > self.max_body_bytes:
                await self._reject(send, 413, "signed approval request body exceeds size limit")
                return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(chunk) > self.max_body_bytes - len(body):
                await self._reject(send, 413, "signed approval request body exceeds size limit")
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        buffered_body = bytes(body)
        delivered = False

        async def replay_bounded_body():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {
                    "type": "http.request",
                    "body": buffered_body,
                    "more_body": False,
                }
            return await receive()

        await self.app(scope, replay_bounded_body, send)



app = FastAPI(title="OLA Execution Gate")
app.add_middleware(
    SignedApprovalRequestBodyLimitMiddleware,
    max_body_bytes=_SIGNED_APPROVAL_MAX_REQUEST_BYTES,
)
REVOLUT_WEBHOOK_MAX_BODY_BYTES = 256 * 1024
REGISTERED_AGENT_IDS = frozenset(agent.agent_id for agent in build_agent_registry(391))
AGENT_RUN_GATE = ExecutionSafetyGate(allowed_actions={"run_agent_task"})
prepare_runtime_schema()


def identity_from_key(raw_key, *, required_role: str | None = None):
    if not raw_key:
        raise HTTPException(status_code=401, detail="missing API key")
    try:
        key_hash = api_key_fingerprint(raw_key)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="invalid API key") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="API key verification unavailable") from exc
    with SessionLocal() as db:
        key = db.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))
        if key is None:
            raise HTTPException(status_code=401, detail="invalid API key")
        if required_role is not None and key.role != required_role:
            raise HTTPException(
                status_code=403,
                detail=f"API key role {required_role!r} is required for this operation",
            )
        return key.tenant_id, key.id


def tenant_from_key(raw_key):
    tenant_id, _ = identity_from_key(raw_key)
    return tenant_id


def bearer_identity(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    return identity_from_key(token)


def append_record(tenant_id, record_type, payload, *, deduplicate=False):
    return append_evidence_atomic(tenant_id, record_type, payload, deduplicate=deduplicate)


def read_tenant_evidence(tenant_id):
    """Read the complete tenant chain, not only current-run rows."""
    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    return [{
        "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
        "record_type": row.record_type, "prev_hash": row.prev_hash,
        "record_hash": row.record_hash, "payload_json": row.payload_json,
    } for row in rows]


def run_controlled_audit(tenant_id, task, scenario):
    if scenario != "fault_then_recovery":
        raise HTTPException(status_code=400, detail="unsupported scenario")

    audit_id = str(uuid.uuid4())
    events = [
        ("task.received", {"audit_id": audit_id, "task": task}),
        ("execution.started", {"audit_id": audit_id, "mode": "controlled"}),
        ("fault.detected", {"audit_id": audit_id, "fault": "controlled_fault"}),
        ("recovery.applied", {"audit_id": audit_id, "action": "controlled_recovery"}),
        ("verification.passed", {"audit_id": audit_id, "assertion": "recovered_and_verified"}),
    ]
    evidence_ids = []
    for record_type, payload in events:
        evidence_ids.append(append_record(tenant_id, record_type, payload)["id"])

    with SessionLocal() as db:
        # Verify the complete tenant chain, not a selected suffix whose first
        # sequence may be nonzero after earlier activity.
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()

    chain = [
        {
            "id": row.id,
            "tenant_id": row.tenant_id,
            "seq": row.seq,
            "prev_hash": row.prev_hash,
            "record_hash": row.record_hash,
            "record_type": row.record_type,
            "payload_json": row.payload_json,
        }
        for row in rows
    ]
    chain_ok, reason = verify_chain(chain)
    if not chain_ok:
        return {
            "audit_id": audit_id,
            "status": "FAILED",
            "outcome": "evidence_chain_invalid",
            "evidence_count": len(evidence_ids),
            "evidence_ids": evidence_ids,
            "reason": reason,
        }

    return {
        "audit_id": audit_id,
        "status": "VERIFIED",
        "outcome": "recovered_and_verified",
        "evidence_count": len(evidence_ids),
        "evidence_ids": evidence_ids,
        "reason": reason,
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/readyz")
def core_readiness():
    """Read-only local CORE readiness, never whole-system production acceptance.

    /health is liveness only. /readyz requires source provenance, an active
    authentication pepper, a responsive supported database and append-only
    evidence triggers. No secrets or database paths enter the response.
    """
    failed = []
    source = runtime_source_commit() or ""
    if re.fullmatch(r"[a-fA-F0-9]{40}", source) is None:
        failed.append("source_commit")

    if os.getenv("OLA_REQUIRE_BUILD_INFO", "0") == "1":
        build_path = Path(os.getenv("OLA_BUILD_INFO_PATH", "/app/ola-build-info.json"))
        try:
            file_mode = build_path.stat().st_mode
            parent_mode = build_path.parent.stat().st_mode
            if (file_mode & 0o222) or (parent_mode & 0o222):
                failed.append("build_info_mutable")
        except OSError:
            failed.append("build_info_missing")

    pepper = os.getenv("OLA_API_KEY_PEPPER", "")
    if len(pepper.encode("utf-8")) < 32:
        failed.append("api_key_pepper")

    try:
        with engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1").scalar_one()
        if engine.dialect.name == "sqlite":
            # Validate the exact persisted append-only and V5 anti-downgrade
            # guards, not merely their names. This detects post-startup drift.
            try:
                verify_sqlite_evidence_guards(engine)
            except RuntimeError:
                failed.append("evidence_append_only")
        elif engine.dialect.name == "postgresql":
            verify_postgres_schema(engine)
        else:
            failed.append("database_dialect")
    except Exception:
        # Never surface exception details: they may disclose internal paths.
        failed.append("evidence_store")

    return JSONResponse(
        status_code=503 if failed else 200,
        content={
            "core_status": "BLOCKED" if failed else "READY",
            "system_acceptance": "NOT_VERIFIED",
            "source_commit": source if "source_commit" not in failed else None,
            "failed_checks": failed,
            "scope": "local_core_only",
        },
    )


@app.get("/")
def home():
    web_path = Path(__file__).resolve().parent.parent / "web" / "index.html"
    return FileResponse(web_path, media_type="text/html")


_HUMAN_GATE_ASSET_ROOT = Path(__file__).resolve().parent.parent / "web"
_HUMAN_GATE_HTML_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
_HUMAN_GATE_ASSET_HEADERS = {
    "Cache-Control": "no-store, private",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@app.get("/human-gate", include_in_schema=False)
def human_gate_workbench():
    asset = _HUMAN_GATE_ASSET_ROOT / "human-gate.html"
    if not asset.is_file():
        raise HTTPException(status_code=503, detail="Human Gate operator workbench is unavailable")
    return FileResponse(
        asset,
        media_type="text/html",
        headers={
            **_HUMAN_GATE_ASSET_HEADERS,
            "Content-Security-Policy": _HUMAN_GATE_HTML_CSP,
        },
    )


@app.get("/human-gate.js", include_in_schema=False)
def human_gate_workbench_script():
    asset = _HUMAN_GATE_ASSET_ROOT / "human-gate.js"
    if not asset.is_file():
        raise HTTPException(status_code=503, detail="Human Gate operator workbench is unavailable")
    return FileResponse(
        asset,
        media_type="application/javascript",
        headers=_HUMAN_GATE_ASSET_HEADERS,
    )


@app.get("/human-gate.css", include_in_schema=False)
def human_gate_workbench_styles():
    asset = _HUMAN_GATE_ASSET_ROOT / "human-gate.css"
    if not asset.is_file():
        raise HTTPException(status_code=503, detail="Human Gate operator workbench is unavailable")
    return FileResponse(
        asset,
        media_type="text/css",
        headers=_HUMAN_GATE_ASSET_HEADERS,
    )



@app.post("/chat")
def chat_endpoint(body: dict, x_api_key: str | None = Header(default=None)):
    tenant_id = tenant_from_key(x_api_key)
    messages = body.get("messages", [])
    if not isinstance(messages, list) or not messages:
        raise HTTPException(status_code=400, detail="messages list is required")
    clean = []
    for item in messages:
        if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"} or not isinstance(item.get("content"), str):
            raise HTTPException(status_code=400, detail="invalid message")
        clean.append({"role": item["role"], "content": item["content"]})
    return chat(tenant_id, clean)


@app.post("/checkout")
def create_checkout_session(
    body: dict,
    x_api_key: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    tenant_id, requester_id = identity_from_key(x_api_key, required_role="tenant")
    task = body.get("task")
    if not isinstance(task, str) or not task.strip():
        raise HTTPException(status_code=400, detail="task is required")
    task = task.strip()
    if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", idempotency_key):
        raise HTTPException(status_code=400, detail="a valid Idempotency-Key header is required")

    public_base_url = os.getenv("OLA_PUBLIC_BASE_URL", "").rstrip("/")
    try:
        parsed_base_url = urlsplit(public_base_url)
        parsed_port = parsed_base_url.port
    except ValueError:
        raise HTTPException(status_code=503, detail="a valid HTTPS OLA_PUBLIC_BASE_URL is required") from None
    local_http = parsed_base_url.scheme == "http" and parsed_base_url.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        not public_base_url
        or parsed_base_url.scheme not in {"https", "http"}
        or not parsed_base_url.netloc
        or parsed_base_url.username
        or parsed_base_url.password
        or parsed_base_url.path not in {"", "/"}
        or parsed_base_url.query
        or parsed_base_url.fragment
        or (parsed_port is not None and not 1 <= parsed_port <= 65535)
        or (parsed_base_url.scheme != "https" and not local_http)
    ):
        raise HTTPException(status_code=503, detail="a valid HTTPS OLA_PUBLIC_BASE_URL is required")
    success_url = public_base_url + "/payment-success"
    cancel_url = public_base_url + "/"

    key_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
    request_hash = hashlib.sha256(task.encode("utf-8")).hexdigest()
    order_id = None
    reused_order = None
    existing_payment_state = None
    with SessionLocal() as db:
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.tenant_id == tenant_id,
            CheckoutOrder.idempotency_key_hash == key_hash,
        ))
        if order is None:
            order = CheckoutOrder(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                idempotency_key_hash=key_hash,
                request_hash=request_hash,
                task=task,
                status="CREATING",
            )
            db.add(order)
            try:
                db.flush()
                db.add(CheckoutOrderControl(
                    id=str(uuid.uuid4()),
                    order_id=order.id,
                    tenant_id=tenant_id,
                    requester_id=requester_id,
                    status="CREATING",
                ))
                db.commit()
            except IntegrityError:
                db.rollback()
                order = db.scalar(select(CheckoutOrder).where(
                    CheckoutOrder.tenant_id == tenant_id,
                    CheckoutOrder.idempotency_key_hash == key_hash,
                ))
                if order is None:
                    raise HTTPException(status_code=503, detail="checkout order could not be reserved") from None
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order.id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if order.payment_provider != "stripe":
            raise HTTPException(status_code=409, detail="Idempotency-Key is already bound to another payment provider")
        if control is None or not control.requester_id:
            raise HTTPException(
                status_code=409,
                detail="legacy checkout order has no verified requester identity; manual reconciliation required",
            )
        if control.requester_id != requester_id:
            raise HTTPException(status_code=403, detail="checkout order belongs to another API-key identity")
        if order.request_hash != request_hash:
            raise HTTPException(status_code=409, detail="Idempotency-Key was already used for a different task")
        if not order.task:
            # Existing reservations may be backfilled only by the original
            # requester and only when the caller's request matches the stored hash.
            order.task = task
            db.commit()
        if hashlib.sha256(order.task.encode("utf-8")).hexdigest() != order.request_hash:
            raise HTTPException(status_code=409, detail="private checkout task does not match its request hash")
        # Stripe may prune idempotency keys after its retention window. Never
        # blindly retry a stale CREATING reservation and risk a second session.
        if order.status == "CREATING" and int(time.time()) - order.created_at >= 23 * 60 * 60:
            raise HTTPException(
                status_code=409,
                detail="checkout requires manual Stripe reconciliation; safe retry window expired",
            )
        if order.status == "CHECKOUT_CREATED" and order.stripe_session_id and order.checkout_url:
            reused_order = {
                "order_id": order.id,
                "session_id": order.stripe_session_id,
                "checkout_url": order.checkout_url,
                "task": task,
            }
        elif order.status in {
            "PAID_PENDING_REVIEW", "COMPLETED", "EXECUTED_REVIEW_REQUIRED",
            "EXECUTED_BLOCKED", "FAILED", "INTERRUPTED", "BLOCKED",
            "REPORT_APPROVED", "REPORT_DELIVERED",
        }:
            if not order.payment_result_json:
                raise HTTPException(status_code=503, detail="durable payment result is unavailable")
            control = db.scalar(select(CheckoutOrderControl).where(
                CheckoutOrderControl.order_id == order.id,
                CheckoutOrderControl.tenant_id == tenant_id,
            ))
            approved = bool(
                order.status == "PAID_PENDING_REVIEW"
                and control
                and control.status == "APPROVED_FOR_EXECUTION"
            )
            execution_job = db.scalar(select(CheckoutExecutionJob).where(
                CheckoutExecutionJob.order_id == order.id,
                CheckoutExecutionJob.tenant_id == tenant_id,
            ))
            existing_payment_state = {
                "status": "APPROVED_FOR_EXECUTION" if approved else order.status,
                "order_id": order.id,
                "session_id": order.stripe_session_id,
                "payment": "CONFIRMED",
                "execution": (
                    "QUEUED" if approved else
                    "NOT_STARTED" if order.status == "PAID_PENDING_REVIEW" else
                    execution_job.status if execution_job else "UNKNOWN"
                ),
                "next_gate": (
                    "EXECUTION_DISPATCH" if approved else
                    "HUMAN_REVIEW" if order.status == "PAID_PENDING_REVIEW" else
                    "CUSTOMER_REPORT_REVIEW" if order.status == "EXECUTED_REVIEW_REQUIRED" else
                    "CUSTOMER_DELIVERY" if order.status == "REPORT_APPROVED" else
                    "NONE" if order.status == "REPORT_DELIVERED" else
                    "MANUAL_RECONCILIATION" if order.status in {"EXECUTED_BLOCKED", "FAILED", "INTERRUPTED", "BLOCKED"} else "NONE"
                ),
            }
            if approved:
                existing_payment_state["approval_record_hash"] = control.approval_record_hash
            if execution_job is not None:
                existing_payment_state["execution_job_id"] = execution_job.id
                existing_payment_state["execution_job_status"] = execution_job.status
                if execution_job.result_json:
                    try:
                        stored_execution = json.loads(execution_job.result_json)
                    except (ValueError, TypeError):
                        raise HTTPException(status_code=503, detail="durable execution status is invalid") from None
                    existing_payment_state["report_review_status"] = (
                        "PENDING_REVIEW" if stored_execution.get("status") == "EXECUTED_REVIEW_REQUIRED" else "NOT_REVIEWABLE"
                    )
                    existing_payment_state["report_sha256"] = stored_execution.get("decision_report_sha256")
                    existing_payment_state["customer_delivery"] = "NOT_DELIVERED"
            if order.payment_result_json:
                try:
                    existing_payment_state["payment_result"] = json.loads(order.payment_result_json)
                except (ValueError, TypeError):
                    raise HTTPException(status_code=503, detail="durable payment result is invalid") from None
        elif order.status == "CREATING":
            order_id = order.id
            db.commit()
        else:
            raise HTTPException(status_code=409, detail="checkout order is already being processed or is not reusable")

    if existing_payment_state is not None:
        return existing_payment_state

    if reused_order is not None:
        append_record(tenant_id, "stripe.checkout_created", {
            "ola_order_id": reused_order["order_id"],
            "tenant_id": tenant_id,
            "requester_id": requester_id,
            "checkout_session_id": reused_order["session_id"],
            "request_hash": request_hash,
        }, deduplicate=True)
        append_record(
            tenant_id, "revenue.checkout_created", reused_order,
            deduplicate=True,
        )
        return {
            "status": "READY_FOR_PAYMENT",
            "order_id": reused_order["order_id"],
            "session_id": reused_order["session_id"],
            "checkout_url": reused_order["checkout_url"],
        }

    provider_idempotency_key = f"ola-checkout-{order_id}"
    try:
        session = create_checkout(
            task, success_url, cancel_url, tenant_id,
            idempotency_key=provider_idempotency_key,
            order_id=order_id,
        )
        session_id = session.get("id") if isinstance(session, dict) else None
        checkout_url = session.get("url") if isinstance(session, dict) else None
        if not isinstance(session_id, str) or not session_id.startswith("cs_test_") or not isinstance(checkout_url, str) or not checkout_url.startswith("https://"):
            raise RuntimeError("Stripe returned an invalid Checkout Session")
    except Exception as exc:
        # Leave the durable order in CREATING. A retry with the same key
        # reuses the same Stripe idempotency key and safely recovers the result.
        raise HTTPException(status_code=502, detail="checkout unavailable; retry with the same Idempotency-Key") from exc

    with SessionLocal() as db:
        order = db.get(CheckoutOrder, order_id)
        if order is None:
            raise HTTPException(status_code=503, detail="checkout order state unavailable")
        if order.stripe_session_id not in (None, session_id):
            raise HTTPException(status_code=409, detail="checkout order is bound to a different Stripe session")
        order.stripe_session_id = session_id
        order.checkout_url = checkout_url
        order.status = "CHECKOUT_CREATED"
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if control is not None and control.status == "CREATING":
            control.status = "CHECKOUT_CREATED"
        db.commit()

    append_record(tenant_id, "stripe.checkout_created", {
        "ola_order_id": order_id,
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "checkout_session_id": session_id,
        "request_hash": request_hash,
    }, deduplicate=True)
    append_record(
        tenant_id, "revenue.checkout_created",
        {"order_id": order_id, "session_id": session_id, "request_hash": request_hash},
        deduplicate=True,
    )
    return {
        "status": "READY_FOR_PAYMENT",
        "order_id": order_id,
        "session_id": session_id,
        "checkout_url": checkout_url,
    }

@app.post("/revolut/checkout")
def create_revolut_checkout_session(
    body: dict,
    x_api_key: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    tenant_id, requester_id = identity_from_key(x_api_key, required_role="tenant")
    task = body.get("task")
    if not isinstance(task, str) or not task.strip():
        raise HTTPException(status_code=400, detail="task is required")
    task = task.strip()
    if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", idempotency_key):
        raise HTTPException(status_code=400, detail="a valid Idempotency-Key header is required")

    try:
        amount_minor, currency = validate_revolut_configuration()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Revolut checkout configuration is unavailable") from exc

    public_base_url = os.getenv("OLA_PUBLIC_BASE_URL", "").rstrip("/")
    try:
        parsed_base_url = urlsplit(public_base_url)
        parsed_port = parsed_base_url.port
    except ValueError:
        raise HTTPException(status_code=503, detail="a valid HTTPS OLA_PUBLIC_BASE_URL is required") from None
    if (
        not public_base_url
        or parsed_base_url.scheme != "https"
        or not parsed_base_url.netloc
        or parsed_base_url.username
        or parsed_base_url.password
        or parsed_base_url.path not in {"", "/"}
        or parsed_base_url.query
        or parsed_base_url.fragment
        or (parsed_port is not None and not 1 <= parsed_port <= 65535)
    ):
        raise HTTPException(status_code=503, detail="a valid HTTPS OLA_PUBLIC_BASE_URL is required")

    key_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
    request_hash = hashlib.sha256(task.encode("utf-8")).hexdigest()
    order_id = None
    created_now = False
    reused_order = None
    existing_payment_state = None
    with SessionLocal() as db:
        order = db.scalar(select(CheckoutOrder).where(
            CheckoutOrder.tenant_id == tenant_id,
            CheckoutOrder.idempotency_key_hash == key_hash,
        ))
        if order is None:
            order = CheckoutOrder(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                idempotency_key_hash=key_hash,
                request_hash=request_hash,
                task=task,
                status="CREATING",
                payment_provider="revolut",
                provider_amount_minor=amount_minor,
                provider_currency=currency,
            )
            db.add(order)
            try:
                db.flush()
                db.add(CheckoutOrderControl(
                    id=str(uuid.uuid4()),
                    order_id=order.id,
                    tenant_id=tenant_id,
                    requester_id=requester_id,
                    status="CREATING",
                ))
                db.commit()
                created_now = True
            except IntegrityError:
                db.rollback()
                order = db.scalar(select(CheckoutOrder).where(
                    CheckoutOrder.tenant_id == tenant_id,
                    CheckoutOrder.idempotency_key_hash == key_hash,
                ))
                if order is None:
                    raise HTTPException(status_code=503, detail="checkout order could not be reserved") from None

        if order.payment_provider != "revolut":
            raise HTTPException(status_code=409, detail="Idempotency-Key is already bound to another payment provider")
        if order.provider_amount_minor != amount_minor or (order.provider_currency or "").upper() != currency:
            raise HTTPException(status_code=409, detail="Revolut offer price changed; manual reconciliation is required")
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order.id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        if control is None or not control.requester_id:
            raise HTTPException(status_code=409, detail="checkout order requester identity is not proven")
        if control.requester_id != requester_id:
            raise HTTPException(status_code=403, detail="checkout order belongs to another API-key identity")
        if order.request_hash != request_hash:
            raise HTTPException(status_code=409, detail="Idempotency-Key was already used for a different task")
        if not isinstance(order.task, str) or hashlib.sha256(order.task.encode("utf-8")).hexdigest() != order.request_hash:
            raise HTTPException(status_code=409, detail="private checkout task does not match its request hash")

        if order.status == "CHECKOUT_CREATED" and order.provider_order_id and order.checkout_url:
            reused_order = {
                "order_id": order.id,
                "provider_order_id": order.provider_order_id,
                "checkout_url": order.checkout_url,
                "amount_minor": order.provider_amount_minor,
                "currency": order.provider_currency,
            }
        elif order.status in {
            "PAID_PENDING_REVIEW", "COMPLETED", "EXECUTED_REVIEW_REQUIRED",
            "EXECUTED_BLOCKED", "FAILED", "INTERRUPTED", "BLOCKED",
            "REPORT_APPROVED", "REPORT_DELIVERED",
            "REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED",
        }:
            if not order.payment_result_json:
                raise HTTPException(status_code=503, detail="durable Revolut payment result is unavailable")
            try:
                stored_payment = json.loads(order.payment_result_json)
            except (ValueError, TypeError):
                raise HTTPException(status_code=503, detail="durable Revolut payment result is invalid") from None
            if not isinstance(stored_payment, dict):
                raise HTTPException(status_code=503, detail="durable Revolut payment result must be an object")
            refund_state = order.status in {"REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED"}
            payment_state = order.status if refund_state else "CONFIRMED"
            next_gate = (
                "REFUND_RECONCILIATION" if order.status == "REFUND_PENDING"
                else "MANUAL_RECONCILIATION" if order.status in {"PARTIALLY_REFUNDED", "REFUNDED"}
                else stored_payment.get("next_gate")
            )
            existing_payment_state = {
                "status": order.status,
                "provider": "revolut",
                "order_id": order.id,
                "provider_order_id": order.provider_order_id,
                "payment": payment_state,
                "payment_result": stored_payment,
                "execution_authorized": False if refund_state else stored_payment.get("execution_authorized", False),
                "next_gate": next_gate,
            }
        elif order.status == "CREATING" and created_now:
            order_id = order.id
        elif order.status == "CREATING":
            raise HTTPException(
                status_code=409,
                detail="Revolut order creation outcome is ambiguous; automatic retry is blocked and manual reconciliation is required",
            )
        else:
            raise HTTPException(status_code=409, detail="Revolut checkout order is already being processed or is not reusable")

    # A previous checkout link may already have been paid while its webhook was lost.
    # Reconcile this exact order before ever returning a reusable payment URL.
    if reused_order is not None:
        # Read the exact provider order before any list scan or checkout-link reuse.
        # This catches a completed payment even when it is older than the backfill window.
        try:
            provider_state = reconcile_revolut_payment_order(
                reused_order["provider_order_id"],
                expected_ola_order_id=reused_order["order_id"],
            )
        except HTTPException as exc:
            raise HTTPException(
                status_code=503,
                detail="Revolut reports a completed/refunded or unverifiable order; checkout link reuse is blocked for manual reconciliation",
            ) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail="Revolut order state is unavailable; checkout link reuse is blocked",
            ) from exc
        if provider_state.get("status") in {"CHECKOUT_CANCELLED", "CHECKOUT_FAILED"}:
            raise HTTPException(
                status_code=409,
                detail="Revolut order is terminal; create a new checkout with a new Idempotency-Key",
            )
        if provider_state.get("status") == "PAYMENT_NOT_COMPLETED":
            current_provider_state = provider_state.get("provider_state")
            if current_provider_state == "pending":
                pass
            elif current_provider_state in {"processing", "authorised"}:
                raise HTTPException(
                    status_code=409,
                    detail="Revolut order is still processing or authorised; retry only after its state becomes final",
                )
            elif current_provider_state in {"cancelled", "failed"}:
                raise HTTPException(
                    status_code=409,
                    detail="Revolut order is terminal; create a new checkout with a new Idempotency-Key",
                )
            else:
                raise HTTPException(
                    status_code=503,
                    detail="Revolut order has an unknown state; checkout link reuse is blocked",
                )
        elif provider_state.get("status") != "PAID_PENDING_REVIEW":
            raise HTTPException(
                status_code=503,
                detail="Revolut order state is not safe for checkout link reuse",
            )

        try:
            discovery = _discover_missing_revolut_refunds(
                now=int(time.time()),
                limit=5,
                only_provider_order_id=reused_order["provider_order_id"],
            )
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail="Revolut checkout state could not be verified; payment link reuse is blocked",
            ) from exc
        if (
            discovery.get("scan_complete") is not True
            or discovery.get("backlog", 0) > 0
            or any(item.get("status") == "RETRY_REQUIRED" for item in discovery.get("results", []))
        ):
            raise HTTPException(
                status_code=503,
                detail="Revolut checkout reconciliation is incomplete; payment link reuse is blocked",
            )

        with SessionLocal() as db:
            refreshed_order = db.get(CheckoutOrder, reused_order["order_id"])
            if refreshed_order is None or refreshed_order.payment_provider != "revolut":
                raise HTTPException(status_code=503, detail="Revolut checkout reservation is unavailable")
            if refreshed_order.status != "CHECKOUT_CREATED":
                if refreshed_order.status in {
                    "PAID_PENDING_REVIEW", "COMPLETED", "EXECUTED_REVIEW_REQUIRED",
                    "EXECUTED_BLOCKED", "FAILED", "INTERRUPTED", "BLOCKED",
                    "REPORT_APPROVED", "REPORT_DELIVERED",
                    "REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED",
                }:
                    if not refreshed_order.payment_result_json:
                        raise HTTPException(status_code=503, detail="durable Revolut payment result is unavailable")
                    try:
                        stored_payment = json.loads(refreshed_order.payment_result_json)
                    except (ValueError, TypeError):
                        raise HTTPException(status_code=503, detail="durable Revolut payment result is invalid") from None
                    if not isinstance(stored_payment, dict):
                        raise HTTPException(status_code=503, detail="durable Revolut payment result must be an object")
                    refund_state = refreshed_order.status in {
                        "REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED",
                    }
                    next_gate = (
                        "REFUND_RECONCILIATION" if refreshed_order.status == "REFUND_PENDING"
                        else "MANUAL_RECONCILIATION" if refund_state
                        else stored_payment.get("next_gate")
                    )
                    existing_payment_state = {
                        "status": refreshed_order.status,
                        "provider": "revolut",
                        "order_id": refreshed_order.id,
                        "provider_order_id": refreshed_order.provider_order_id,
                        "payment": refreshed_order.status if refund_state else "CONFIRMED",
                        "payment_result": stored_payment,
                        "execution_authorized": False if refund_state else stored_payment.get("execution_authorized", False),
                        "next_gate": next_gate,
                    }
                    reused_order = None
                else:
                    raise HTTPException(
                        status_code=409,
                        detail="Revolut checkout state is being processed; payment link reuse is blocked",
                    )
            else:
                reused_order = {
                    "order_id": refreshed_order.id,
                    "provider_order_id": refreshed_order.provider_order_id,
                    "checkout_url": refreshed_order.checkout_url,
                    "amount_minor": refreshed_order.provider_amount_minor,
                    "currency": refreshed_order.provider_currency,
                }

    if existing_payment_state is not None:
        return existing_payment_state

    if reused_order is None and order_id is None:
        raise HTTPException(status_code=503, detail="Revolut checkout state is unavailable")

    if reused_order is None:
        redirect_url = public_base_url + "/revolut/payment-success?order_id=" + order_id
        try:
            created = create_revolut_order(
                order_id=order_id,
                tenant_id=tenant_id,
                request_hash=request_hash,
                redirect_url=redirect_url,
            )
        except Exception as exc:
            # Merchant order creation has no create-order idempotency contract.
            # Leave CREATING and require reconciliation rather than risk a second charge/order.
            raise HTTPException(status_code=502, detail="Revolut checkout creation failed or is ambiguous; manual reconciliation is required") from exc
        # A webhook may win the race between the provider create response and
        # this local persistence step. Lock the reservation and only advance
        # CREATING -> CHECKOUT_CREATED; never overwrite a later payment/refund state.
        with SessionLocal() as db:
            # SQLite serializes writers with BEGIN IMMEDIATE; PostgreSQL takes
            # the tenant advisory lock. The provider call has finished, so the
            # short local transaction can now safely fence checkout/webhook races.
            begin_write_transaction(db, tenant_id=tenant_id)
            order = db.scalar(
                select(CheckoutOrder)
                .where(
                    CheckoutOrder.id == order_id,
                    CheckoutOrder.tenant_id == tenant_id,
                    CheckoutOrder.payment_provider == "revolut",
                )
                .with_for_update()
            )
            if order is None:
                raise HTTPException(status_code=503, detail="Revolut checkout reservation is unavailable")
            if order.provider_order_id not in (None, created["provider_order_id"]):
                raise HTTPException(status_code=409, detail="OLA order is already bound to another Revolut order")

            if order.status == "CREATING":
                order.provider_order_id = created["provider_order_id"]
                order.checkout_url = created["checkout_url"]
                order.provider_amount_minor = created["amount_minor"]
                order.provider_currency = created["currency"]
                order.status = "CHECKOUT_CREATED"
                control = db.scalar(select(CheckoutOrderControl).where(
                    CheckoutOrderControl.order_id == order_id,
                    CheckoutOrderControl.tenant_id == tenant_id,
                ).with_for_update())
                if control is not None and control.status == "CREATING":
                    control.status = "CHECKOUT_CREATED"
                db.commit()
                reused_order = {
                    "order_id": order_id,
                    "provider_order_id": created["provider_order_id"],
                    "checkout_url": created["checkout_url"],
                    "amount_minor": created["amount_minor"],
                    "currency": created["currency"],
                }
            elif order.status in {
                "PAID_PENDING_REVIEW", "COMPLETED", "EXECUTED_REVIEW_REQUIRED",
                "EXECUTED_BLOCKED", "FAILED", "INTERRUPTED", "BLOCKED",
                "REPORT_APPROVED", "REPORT_DELIVERED",
                "REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED",
            }:
                if order.provider_order_id != created["provider_order_id"]:
                    raise HTTPException(status_code=409, detail="advanced Revolut order is bound to another provider order")
                try:
                    stored_payment = json.loads(order.payment_result_json or "")
                except (ValueError, TypeError):
                    raise HTTPException(status_code=503, detail="advanced Revolut payment result is invalid") from None
                if not isinstance(stored_payment, dict):
                    raise HTTPException(status_code=503, detail="advanced Revolut payment result must be an object")
                refund_state = order.status in {"REFUND_PENDING", "PARTIALLY_REFUNDED", "REFUNDED"}
                existing_payment_state = {
                    "status": order.status,
                    "provider": "revolut",
                    "order_id": order.id,
                    "provider_order_id": order.provider_order_id,
                    "payment": order.status if refund_state else "CONFIRMED",
                    "payment_result": stored_payment,
                    "execution_authorized": False if refund_state else stored_payment.get("execution_authorized", False),
                    "next_gate": (
                        "REFUND_RECONCILIATION" if order.status == "REFUND_PENDING"
                        else "MANUAL_RECONCILIATION" if refund_state
                        else stored_payment.get("next_gate")
                    ),
                }
            else:
                raise HTTPException(
                    status_code=503,
                    detail="Revolut checkout is being reconciled; payment link is withheld until its state is final",
                )
        if existing_payment_state is not None:
            return existing_payment_state
