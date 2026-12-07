import time
import uuid

import pytest
from sqlalchemy import create_engine, text

from app.api_key_hashing import api_key_fingerprint
from scripts.manage_cockpit_reader_key import issue_reader_key


def _key_management_db():
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE tenants (id VARCHAR(36) PRIMARY KEY)"
        )
        connection.exec_driver_sql(
            """
            CREATE TABLE api_keys (
                id VARCHAR(36) PRIMARY KEY,
                tenant_id VARCHAR(36) NOT NULL,
                key_hash VARCHAR(64) NOT NULL UNIQUE,
                role VARCHAR(32) NOT NULL,
                revoked_at BIGINT,
                expires_at BIGINT
            )
            """
        )
    return engine


def test_cockpit_reader_issuance_persists_only_scrypt_fingerprint(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    tenant_id = str(uuid.uuid4())
    try:
        with engine.begin() as connection:
            connection.execute(
                text("INSERT INTO tenants (id) VALUES (:tenant_id)"),
                {"tenant_id": tenant_id},
            )

        before = int(time.time())
        issued = issue_reader_key(engine, tenant_id, 3600)
        after = int(time.time())

        assert issued["role"] == "cockpit_reader"
        assert issued["delivery"] == "ONE_TIME_OUTPUT_DO_NOT_LOG"
        assert len(issued["api_key"]) >= 43
        assert before + 3600 <= issued["expires_at"] <= after + 3600

        with engine.connect() as connection:
            stored = connection.execute(
                text("""
                    SELECT key_hash, role, revoked_at, expires_at
                    FROM api_keys
                    WHERE id = :key_id
                """),
                {"key_id": issued["key_id"]},
            ).one()

        assert stored.key_hash == api_key_fingerprint(issued["api_key"])
        assert stored.key_hash != issued["api_key"]
        assert stored.role == "cockpit_reader"
        assert stored.revoked_at is None
        assert stored.expires_at == issued["expires_at"]
    finally:
        engine.dispose()


@pytest.mark.parametrize("ttl", [0, 3599, 7776001, -1])
def test_cockpit_reader_issuance_rejects_unbounded_ttl(monkeypatch, ttl):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    try:
        with pytest.raises(SystemExit, match="expires-in-seconds"):
            issue_reader_key(engine, str(uuid.uuid4()), ttl)
    finally:
        engine.dispose()
