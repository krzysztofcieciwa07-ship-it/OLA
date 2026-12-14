"""Read-only, tenant-scoped verification of the complete Evidence chain."""
import json
import uuid

from fastapi.testclient import TestClient
from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal
from app.main import app
from app.models import ApiKey, Tenant


CLIENT = TestClient(app)


def _tenant_with_key():
    tenant_id = str(uuid.uuid4())
    raw_key = "evidence-verify-" + uuid.uuid4().hex
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name=f"evidence-verify-{tenant_id}"))
        db.add(ApiKey(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            key_hash=api_key_fingerprint(raw_key),
            role="tenant",
        ))
        db.commit()
    return tenant_id, raw_key


def _append(api_key, label):
    response = CLIENT.post(
        "/evidence",
        headers={"X-API-Key": api_key},
        json={"record_type": "customer.note", "payload": {"value": label}},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_verify_returns_integrity_summary_for_only_authenticated_tenant():
    tenant_a, key_a = _tenant_with_key()
    tenant_b, key_b = _tenant_with_key()
    first = _append(key_a, "alpha")
    last = _append(key_a, "beta")
    _append(key_b, "other-tenant")

    before = CLIENT.get("/evidence", headers={"X-API-Key": key_a}).json()["count"]
    response = CLIENT.get("/evidence/verify", headers={"X-API-Key": key_a})

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "VERIFIED"
    assert body["integrity"] == "VERIFIED"
    assert body["record_count"] == 2
    assert body["tip_hash"] == last["record_hash"]
    assert body["trust_scope"] == "TENANT_CHAIN_INTEGRITY_ONLY"
    assert body["event_authenticity"] == "NOT_VERIFIED"
    assert body["production_authorized"] is False
    assert "payload" not in body and "records" not in body
    assert CLIENT.get("/evidence", headers={"X-API-Key": key_a}).json()["count"] == before
    assert first["tenant_id"] == last["tenant_id"] == tenant_a != tenant_b

    other = CLIENT.get("/evidence/verify", headers={"X-API-Key": key_b})
    assert other.status_code == 200
    assert other.json()["record_count"] == 1
    assert other.json()["tip_hash"] != body["tip_hash"]


def test_verify_fails_closed_after_payload_tampering(monkeypatch):
    tenant_id, key = _tenant_with_key()
    _append(key, "untampered")
    _append(key, "second")

    # Simulate storage corruption at the read boundary. Do not mutate SQLite:
    # its append-only trigger must continue to reject direct UPDATE statements.
    from app import main as main_module

    original_read = main_module.read_tenant_evidence

    def corrupted_read(requested_tenant_id):
        records = original_read(requested_tenant_id)
        assert requested_tenant_id == tenant_id
        payload = json.loads(records[0]["payload_json"])
        payload["value"] = "tampered"
        records[0]["payload_json"] = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return records

    monkeypatch.setattr(main_module, "read_tenant_evidence", corrupted_read)
    response = CLIENT.get("/evidence/verify", headers={"X-API-Key": key})
    assert response.status_code == 409, response.text
    body = response.json()
    assert body["status"] == "BLOCK"
    assert body["integrity"] == "INVALID"
    assert body["reason"] == "record hash mismatch"
    assert body["event_authenticity"] == "NOT_VERIFIED"
    assert body["production_authorized"] is False


def test_empty_chain_is_unknown_not_verified():
    _, key = _tenant_with_key()
    response = CLIENT.get("/evidence/verify", headers={"X-API-Key": key})

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "EMPTY"
    assert response.json()["integrity"] == "UNKNOWN"
    assert response.json()["record_count"] == 0
    assert response.json()["production_authorized"] is False


def test_verify_requires_tenant_authentication():
    assert CLIENT.get("/evidence/verify").status_code == 401
    assert CLIENT.get(
        "/evidence/verify", headers={"X-API-Key": "not-a-valid-key"}
    ).status_code == 401
