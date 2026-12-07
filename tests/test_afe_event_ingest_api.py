from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api_key_hashing import api_key_fingerprint
from app.afe_event_ingest import AFEEventRequestBodyMiddleware
from app.database import SessionLocal
from app.evidence_v4 import V4_META_KEY
from app.main import app
from app.models import ApiKey, EvidenceRecord, Tenant


CLIENT = TestClient(app)
SOURCE_COMMIT = "991445100a3ddfae85bef0d0f9f7680373658d5f"


def _tenant_with_key(*, role="afe_producer"):
    tenant_id = str(uuid.uuid4())
    raw_key = "afe-ingress-" + uuid.uuid4().hex
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name=f"afe-ingress-{tenant_id}"))
        db.add(
            ApiKey(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                key_hash=api_key_fingerprint(raw_key),
                role=role,
            )
        )
        db.commit()
    return tenant_id, raw_key


def _event(tenant_id: str, **overrides):
    event = {
        "schema_version": "afe.event.v1",
        "event_id": str(uuid.uuid4()),
        "event_type": "decision.issued",
        "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "producer": {
            "system": "Vantage",
            "component": "VantageGate",
            "version": "prototype-test",
            "source_commit": SOURCE_COMMIT,
        },
        "tenant_id": tenant_id,
        "trace_id": uuid.uuid4().hex,
        "decision": {
            "gate": "vantage-prototype-policy",
            "outcome": "ALLOW",
            "reason_codes": ["TEST_FIXTURE"],
        },
        "verification": {"status": "NOT_ASSESSED", "verifier": "none"},
        "execution": {"state": "NOT_AUTHORIZED"},
        "sandbox": {"assertion": "SIMULATION_ONLY"},
        "payload": {"fixture": True},
    }
    event.update(overrides)
    return event


def _headers(api_key: str, idem: str = "afe-ingress-idempotency-0001"):
    return {"X-API-Key": api_key, "Idempotency-Key": idem}



def test_regular_tenant_key_cannot_ingest_vantage_afe_events(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key(role="tenant")
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": _event(tenant_id)},
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "API key role is not permitted for this endpoint"
    assert _record_count(tenant_id) == 0


def test_afe_producer_key_cannot_access_general_tenant_evidence_api():
    _tenant_id, api_key = _tenant_with_key(role="afe_producer")
    response = CLIENT.get("/evidence/tip", headers={"X-API-Key": api_key})
    assert response.status_code == 403
    assert response.json()["detail"] == "API key role is not permitted for this endpoint"


def _record_count(tenant_id: str, record_type: str = "afe.event.received") -> int:
    with SessionLocal() as db:
        return len(
            db.scalars(
                select(EvidenceRecord).where(
                    EvidenceRecord.tenant_id == tenant_id,
                    EvidenceRecord.record_type == record_type,
                )
            ).all()
        )


def test_afe_ingress_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("OLA_AFE_EVENT_INGEST_ENABLED", raising=False)
    tenant_id, api_key = _tenant_with_key()
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": _event(tenant_id)},
    )
    assert response.status_code == 404
    assert _record_count(tenant_id) == 0


def test_afe_ingress_appends_to_the_existing_v4_tenant_chain(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    event = _event(tenant_id)
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": event},
    )
    assert response.status_code == 201, response.text
    result = response.json()
    assert result["status"] == "stored"
    assert result["tenant_id"] == tenant_id
    assert result["record_type"] == "afe.event.received"
    assert result["producer"] == "ola_runtime"
    assert result["source_authentication"] == "TENANT_API_KEY_ONLY"
    assert result["original_producer_verified"] is False
    assert result["decision_verified"] is False
    assert result["approval_verified"] is False
    assert result["sandbox_isolation_verified"] is False
    assert len(result["record_hash"]) == 64
    assert _record_count(tenant_id) == 1

    with SessionLocal() as db:
        row = db.scalars(
            select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == tenant_id,
                EvidenceRecord.record_type == "afe.event.received",
            )
        ).one()
        stored = json.loads(row.payload_json)
    assert stored[V4_META_KEY]["version"] == 4
    assert stored[V4_META_KEY]["producer"] == "ola_runtime"
    assert stored["event"]["event_id"] == event["event_id"]
    assert stored["event"]["decision"]["outcome"] == "ALLOW"
    assert stored["trust"]["tenant_api_key_authenticated"] is True
    assert stored["trust"]["original_producer_identity_verified"] is False
    assert stored["trust"]["decision_verified"] is False
    assert stored["trust"]["approval_verified"] is False
    assert stored["trust"]["sandbox_isolation_verified"] is False


def test_afe_event_retry_is_idempotent_and_same_id_changed_body_conflicts(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "1")
    tenant_id, api_key = _tenant_with_key()
    event = _event(tenant_id)
    headers = _headers(api_key, "afe-ingress-retry-key-0001")
    first = CLIENT.post("/afe/events", headers=headers, json={"event": event})
    second = CLIENT.post("/afe/events", headers=headers, json={"event": event})
    assert first.status_code == 201, first.text
    assert second.status_code == 200, second.text
    assert second.json()["duplicate"] is True
    assert first.json()["record_id"] == second.json()["record_id"]
    assert _record_count(tenant_id) == 1

    changed = dict(event)
    changed["payload"] = {"fixture": "changed"}
    conflict = CLIENT.post("/afe/events", headers=headers, json={"event": changed})
    assert conflict.status_code == 409
    assert _record_count(tenant_id) == 1


def test_afe_event_idempotency_key_cannot_be_reused_for_another_event(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "1")
    tenant_id, api_key = _tenant_with_key()
    headers = _headers(api_key, "afe-ingress-key-reuse-0001")
    first = CLIENT.post("/afe/events", headers=headers, json={"event": _event(tenant_id)})
    second = CLIENT.post("/afe/events", headers=headers, json={"event": _event(tenant_id)})
    assert first.status_code == 201
    assert second.status_code == 409
    assert _record_count(tenant_id) == 1


def test_afe_event_tenant_must_match_api_key_tenant(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    other_tenant, _ = _tenant_with_key()
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": _event(other_tenant)},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "TENANT_SCOPE_MISMATCH"
    assert _record_count(tenant_id) == 0
    assert _record_count(other_tenant) == 0


def test_afe_execution_events_are_not_evidence_ingress_events(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": _event(tenant_id, event_type="execution.permit.issued")},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "EVENT_TYPE_NOT_PERMITTED"
    assert _record_count(tenant_id) == 0


def test_afe_execution_permit_states_are_rejected(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    execution = {
        "state": "AUTHORIZED",
        "permit_ref": "permit:must-not-be-ingested",
        "action": "EXECUTE_PAID_ORDER",
        "resource_ref": "order:123",
        "request_digest_sha256": "a" * 64,
        "permit_digest_sha256": "b" * 64,
        "policy_digest_sha256": "c" * 64,
        "nonce": str(uuid.uuid4()),
        "issued_at": "2026-12-05T20:30:00Z",
        "expires_at": "2026-12-05T20:35:00Z",
        "idempotency_key": "permit-idempotency-key-001",
    }
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": _event(tenant_id, execution=execution)},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "EXECUTION_AUTHORIZATION_NOT_ACCEPTED"
    assert _record_count(tenant_id) == 0


def test_afe_secret_bearing_fields_are_rejected(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key),
        json={"event": _event(tenant_id, payload={"private_key": "test-not-a-secret"})},
    )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "SECRET_FIELD_REJECTED"
    assert _record_count(tenant_id) == 0


def test_afe_subject_idempotency_key_is_checked_then_redacted(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    raw_key = "raw-body-idempotency-key-0001"
    event = _event(tenant_id, subject={"task_id": str(uuid.uuid4()), "idempotency_key": raw_key})
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key, raw_key),
        json={"event": event},
    )
    assert response.status_code == 201, response.text
    with SessionLocal() as db:
        row = db.scalars(
            select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == tenant_id,
                EvidenceRecord.record_type == "afe.event.received",
            )
        ).one()
    assert raw_key not in row.payload_json
    stored = json.loads(row.payload_json)
    assert "idempotency_key" not in stored["event"]["subject"]


def test_afe_subject_idempotency_mismatch_is_rejected(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    event = _event(
        tenant_id,
        subject={"task_id": str(uuid.uuid4()), "idempotency_key": "different-subject-key-0001"},
    )
    response = CLIENT.post(
        "/afe/events",
        headers=_headers(api_key, "afe-ingress-header-key-0001"),
        json={"event": event},
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    assert _record_count(tenant_id) == 0


def test_afe_record_namespace_is_reserved_from_tenant_evidence_api():
    tenant_id, api_key = _tenant_with_key(role="tenant")
    response = CLIENT.post(
        "/evidence",
        headers={"X-API-Key": api_key},
        json={"record_type": "afe.event.received", "payload": {"fake": True}},
    )
    assert response.status_code == 403
    assert _record_count(tenant_id) == 0


@pytest.mark.parametrize(
    ("body", "expected_code"),
    [
        (b'{"event":{"schema_version":"afe.event.v1"},"event":{"schema_version":"afe.event.v1"}}', "INVALID_JSON"),
        (b'{"event":{"payload":{"value":1e999}}}', "INVALID_JSON"),
    ],
)
def test_afe_strict_json_parser_rejects_ambiguous_and_non_finite_numbers(monkeypatch, body, expected_code):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    _tenant_id, api_key = _tenant_with_key()
    response = CLIENT.post(
        "/afe/events",
        headers={
            "X-API-Key": api_key,
            "Idempotency-Key": "afe-ingress-strict-json-0001",
            "Content-Type": "application/json",
        },
        content=body,
    )
    assert response.status_code == 400
    assert response.json()["code"] == expected_code


def test_afe_ingress_requires_an_idempotency_header(monkeypatch):
    monkeypatch.setenv("OLA_AFE_EVENT_INGEST_ENABLED", "true")
    tenant_id, api_key = _tenant_with_key()
    response = CLIENT.post(
        "/afe/events",
        headers={"X-API-Key": api_key},
        json={"event": _event(tenant_id)},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "IDEMPOTENCY_KEY_REQUIRED"


def _invoke_afe_middleware_without_consuming_body(api_key: str):
    body = b'{"event":{"schema_version":"afe.event.v1"}}'
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/afe/events",
        "headers": [
            (b"x-api-key", api_key.encode("ascii")),
            (b"idempotency-key", b"afe-middleware-auth-order-0001"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ],
    }
    reads = {"count": 0}
    sent = []

    async def receive():
        reads["count"] += 1
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)

    async def downstream(_scope, _receive, _send):
        raise AssertionError("unauthenticated request must not reach the application")

    middleware = AFEEventRequestBodyMiddleware(downstream)
    asyncio.run(middleware(scope, receive, send))

    status = next(message["status"] for message in sent if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    )
    return status, reads["count"], json.loads(response_body.decode("utf-8"))


def test_afe_middleware_rejects_unknown_api_key_before_reading_body():
    invalid_key = "afe-ingress-unknown-" + uuid.uuid4().hex

    status, body_reads, response = _invoke_afe_middleware_without_consuming_body(invalid_key)

    assert status == 401
    assert body_reads == 0
    assert response["code"] == "API_KEY_INVALID"


def test_afe_middleware_rejects_wrong_role_before_reading_body():
    _tenant_id, tenant_key = _tenant_with_key(role="tenant")

    status, body_reads, response = _invoke_afe_middleware_without_consuming_body(tenant_key)

    assert status == 403
    assert body_reads == 0
    assert response["code"] == "API_KEY_ROLE_FORBIDDEN"
