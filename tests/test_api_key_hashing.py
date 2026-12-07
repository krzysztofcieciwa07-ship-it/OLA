import hashlib
import time
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api_key_hashing import api_key_fingerprint, api_key_lifecycle_state
from app.database import SessionLocal
from app.main import app, identity_from_key
from app.models import ApiKey, Tenant


def test_hash_is_keyed_and_not_raw_sha256(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    result = api_key_fingerprint("abc")
    assert len(result) == 64
    assert result != hashlib.sha256(b"abc").hexdigest()
    assert result == hashlib.scrypt(b"abc", salt=b"test-only-secret-0123456789abcdef-abcdefgh",
                                   n=1 << 14, r=8, p=1, maxmem=64 * 1024 * 1024,
                                   dklen=32).hex()


def test_pepper_required_fail_closed(monkeypatch):
    monkeypatch.delenv("OLA_API_KEY_PEPPER", raising=False)
    with pytest.raises(RuntimeError, match="not configured"):
        api_key_fingerprint("key")


def test_pepper_change_invalidates_old_fingerprint(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    first = api_key_fingerprint("test-key")
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "another-test-secret-0123456789abcdef-abcdefgh")
    assert api_key_fingerprint("test-key") != first


def test_unkeyed_legacy_key_is_not_accepted(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    legacy_key = f"old-key-{uuid.uuid4()}"
    tenant_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="legacy-rejection"))
        db.commit()
        db.add(ApiKey(id=str(uuid.uuid4()), tenant_id=tenant_id,
                      key_hash=hashlib.sha256(legacy_key.encode()).hexdigest()))
        db.commit()
    with pytest.raises(HTTPException) as exc:
        identity_from_key(legacy_key)
    assert exc.value.status_code == 401


def test_missing_pepper_rejects_api_auth_even_if_db_has_key(monkeypatch):
    monkeypatch.delenv("OLA_API_KEY_PEPPER", raising=False)
    with pytest.raises(HTTPException) as exc:
        identity_from_key("any-key")
    assert exc.value.status_code == 503


def test_oversized_key_rejected_before_expensive_hash(monkeypatch):
    from app import api_key_hashing as hashing
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    def fail_if_hashed(*args, **kwargs):
        raise AssertionError("scrypt must not run for oversized key")
    monkeypatch.setattr(hashing.hashlib, "scrypt", fail_if_hashed)
    with pytest.raises(ValueError, match="too long"):
        hashing.api_key_fingerprint("A" * 513)
    with pytest.raises(HTTPException) as exc:
        identity_from_key("A" * 513)
    assert exc.value.status_code == 401


def test_scrypt_capacity_fails_closed_without_waiting(monkeypatch):
    from app import api_key_hashing as hashing
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    class BusySlots:
        def acquire(self, *, blocking):
            assert blocking is False
            return False
        def release(self):
            raise AssertionError("unacquired slot must never be released")
    monkeypatch.setattr(hashing, "_SCRYPT_SLOTS", BusySlots())
    with pytest.raises(RuntimeError, match="capacity"):
        hashing.api_key_fingerprint("candidate")


def test_scrypt_slot_released_on_hash_error(monkeypatch):
    from app import api_key_hashing as hashing
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    class Slots:
        released = False
        def acquire(self, *, blocking):
            assert blocking is False
            return True
        def release(self):
            self.released = True
    slots = Slots()
    monkeypatch.setattr(hashing, "_SCRYPT_SLOTS", slots)
    def fail(*args, **kwargs):
        raise RuntimeError("cryptographic failure")
    monkeypatch.setattr(hashing.hashlib, "scrypt", fail)
    with pytest.raises(RuntimeError, match="cryptographic failure"):
        hashing.api_key_fingerprint("candidate")
    assert slots.released is True


def _store_key(raw_key, *, role="tenant", revoked_at=None, expires_at=None):
    tenant_id = str(uuid.uuid4())
    key_id = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="api-key-lifecycle-test"))
        db.commit()
        db.add(ApiKey(
            id=key_id,
            tenant_id=tenant_id,
            key_hash=api_key_fingerprint(raw_key),
            role=role,
            revoked_at=revoked_at,
            expires_at=expires_at,
        ))
        db.commit()
    return tenant_id, key_id


def test_cockpit_reader_is_allowed_only_when_explicitly_requested(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    raw_key = "cockpit-reader-" + uuid.uuid4().hex
    tenant_id, key_id = _store_key(raw_key, role="cockpit_reader")

    with pytest.raises(HTTPException) as exc:
        identity_from_key(raw_key)
    assert exc.value.status_code == 403
    assert identity_from_key(raw_key, allow_cockpit_reader=True) == (tenant_id, key_id)


def test_cockpit_reader_can_read_evidence_but_cannot_write_or_run_nina(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    raw_key = "cockpit-reader-http-" + uuid.uuid4().hex
    _store_key(raw_key, role="cockpit_reader")
    client = TestClient(app)
    headers = {"X-API-Key": raw_key}

    assert client.get("/evidence", headers=headers).status_code == 200
    assert client.get("/evidence/tip", headers=headers).status_code == 200
    missing_record = client.get("/evidence/" + str(uuid.uuid4()), headers=headers)
    assert missing_record.status_code == 404
    assert client.post("/evidence", headers=headers, json={"record_type": "blocked"}).status_code == 403
    assert client.post("/nina-run", headers=headers, json={"task": "must not run"}).status_code == 403


def test_revoked_api_key_is_rejected(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    raw_key = "revoked-key-" + uuid.uuid4().hex
    _store_key(raw_key, role="cockpit_reader", revoked_at=int(time.time()) - 1)

    with pytest.raises(HTTPException) as exc:
        identity_from_key(raw_key, allow_cockpit_reader=True)
    assert exc.value.status_code == 401
    assert exc.value.detail == "API key revoked"


def test_expired_api_key_is_rejected(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    raw_key = "expired-key-" + uuid.uuid4().hex
    _store_key(raw_key, role="cockpit_reader", expires_at=int(time.time()) - 1)

    with pytest.raises(HTTPException) as exc:
        identity_from_key(raw_key, allow_cockpit_reader=True)
    assert exc.value.status_code == 401
    assert exc.value.detail == "API key expired"


def test_active_non_reader_roles_keep_existing_authentication_behavior(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    raw_key = "tenant-key-" + uuid.uuid4().hex
    tenant_id, key_id = _store_key(raw_key, role="tenant")
    assert identity_from_key(raw_key) == (tenant_id, key_id)



def test_api_key_lifecycle_state_is_fail_closed_for_invalid_expiry():
    now = 1_800_000_000
    assert api_key_lifecycle_state(SimpleNamespace(revoked_at=None, expires_at=None), now=now) == "ACTIVE"
    assert api_key_lifecycle_state(SimpleNamespace(revoked_at=None, expires_at=now + 1), now=now) == "ACTIVE"
    assert api_key_lifecycle_state(SimpleNamespace(revoked_at=None, expires_at=now), now=now) == "EXPIRED"
    assert api_key_lifecycle_state(SimpleNamespace(revoked_at=now, expires_at=now + 1), now=now) == "REVOKED"
    assert api_key_lifecycle_state(SimpleNamespace(revoked_at=None, expires_at=True), now=now) == "INVALID"


def test_unknown_api_key_role_is_rejected_fail_closed(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    raw_key = "unknown-role-" + uuid.uuid4().hex
    _store_key(raw_key, role="unexpected_admin")
    with pytest.raises(HTTPException) as exc:
        identity_from_key(raw_key)
    assert exc.value.status_code == 403
    assert exc.value.detail == "API key role is not recognized"
