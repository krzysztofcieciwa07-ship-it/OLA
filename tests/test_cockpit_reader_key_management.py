import time
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.api_key_hashing import api_key_fingerprint
from scripts.manage_cockpit_reader_key import (
    MAX_TTL_SECONDS,
    issue_reader_key,
    key_admin_engine,
    revoke_reader_key,
    _require_postgres_key_admin,
)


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


def _insert_tenant(engine):
    tenant_id = str(uuid.uuid4())
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO tenants (id) VALUES (:tenant_id)"),
            {"tenant_id": tenant_id},
        )
    return tenant_id


def test_key_admin_connection_requires_dedicated_url(monkeypatch):
    monkeypatch.delenv("OLA_DATABASE_KEY_ADMIN_URL", raising=False)
    monkeypatch.setenv("OLA_DATABASE_MIGRATION_URL", "postgresql+psycopg://migration:secret@db/ola")

    with pytest.raises(SystemExit, match="OLA_DATABASE_KEY_ADMIN_URL is required"):
        key_admin_engine()


def test_postgres_key_admin_cli_requires_authenticated_key_admin_login():
    class FakeResult:
        def __init__(self, row):
            self.row = row

        def one(self):
            return self.row

    class FakeConnection:
        dialect = type("Dialect", (), {"name": "postgresql"})()

        def __init__(self, current_user, session_user):
            self.current_user = current_user
            self.session_user = session_user

        def exec_driver_sql(self, statement):
            assert statement == "SELECT current_user, session_user"
            return FakeResult((self.current_user, self.session_user))

    # A migration/session identity must not pass merely by SET ROLE'ing to
    # ola_key_admin: the authenticated PostgreSQL login must be the same role.
    with pytest.raises(SystemExit, match="database identity must authenticate directly as ola_key_admin"):
        _require_postgres_key_admin(FakeConnection("ola_schema_owner", "ola_schema_owner"))

    with pytest.raises(SystemExit, match="database identity must authenticate directly as ola_key_admin"):
        _require_postgres_key_admin(FakeConnection("ola_key_admin", "ola_schema_owner"))

    _require_postgres_key_admin(FakeConnection("ola_key_admin", "ola_key_admin"))


def test_key_admin_connection_uses_only_dedicated_url(monkeypatch):
    calls = []
    sentinel = object()

    def fake_create_engine(url, **kwargs):
        calls.append((url, kwargs))
        return sentinel

    monkeypatch.setattr("scripts.manage_cockpit_reader_key.create_engine", fake_create_engine)
    monkeypatch.setenv("OLA_DATABASE_KEY_ADMIN_URL", "postgresql+psycopg://ola_key_admin:secret@db/ola")
    monkeypatch.setenv("OLA_DATABASE_MIGRATION_URL", "postgresql+psycopg://migration:secret@db/ola")

    assert key_admin_engine() is sentinel
    assert calls == [(
        "postgresql+psycopg://ola_key_admin:secret@db/ola",
        {"pool_pre_ping": True},
    )]


def test_cockpit_reader_issuance_persists_only_scrypt_fingerprint(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    tenant_id = _insert_tenant(engine)
    try:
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


def test_cockpit_reader_issuance_accepts_maximum_30_day_ttl(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    tenant_id = _insert_tenant(engine)
    try:
        before = int(time.time())
        issued = issue_reader_key(engine, tenant_id, MAX_TTL_SECONDS)
        assert before + MAX_TTL_SECONDS <= issued["expires_at"] <= int(time.time()) + MAX_TTL_SECONDS
    finally:
        engine.dispose()


@pytest.mark.parametrize("ttl", [0, 3599, MAX_TTL_SECONDS + 1, -1, 90 * 24 * 60 * 60])
def test_cockpit_reader_issuance_rejects_unbounded_ttl(monkeypatch, ttl):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    try:
        with pytest.raises(SystemExit, match="expires-in-seconds"):
            issue_reader_key(engine, str(uuid.uuid4()), ttl)
    finally:
        engine.dispose()


def test_cockpit_reader_issuance_rejects_unknown_tenant(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    try:
        with pytest.raises(SystemExit, match="tenant does not exist"):
            issue_reader_key(engine, str(uuid.uuid4()), 3600)
        with engine.connect() as connection:
            count = connection.execute(text("SELECT COUNT(*) FROM api_keys")).scalar_one()
        assert count == 0
    finally:
        engine.dispose()


def test_cockpit_reader_revoke_is_idempotent_and_preserves_first_timestamp(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    tenant_id = _insert_tenant(engine)
    try:
        issued = issue_reader_key(engine, tenant_id, 3600)
        first = revoke_reader_key(engine, issued["key_id"])
        second = revoke_reader_key(engine, issued["key_id"])

        assert first["status"] == "REVOKED"
        assert second["status"] == "ALREADY_REVOKED"
        assert first["revoked_at"] == second["revoked_at"]
        with engine.connect() as connection:
            row = connection.execute(
                text("SELECT revoked_at, role FROM api_keys WHERE id = :key_id"),
                {"key_id": issued["key_id"]},
            ).one()
        assert row.role == "cockpit_reader"
        assert row.revoked_at == first["revoked_at"]
    finally:
        engine.dispose()


def test_cockpit_reader_revoke_rejects_missing_key_id():
    engine = _key_management_db()
    try:
        with pytest.raises(SystemExit, match="API key id not found"):
            revoke_reader_key(engine, str(uuid.uuid4()))
    finally:
        engine.dispose()


def test_cockpit_reader_revoke_refuses_other_key_roles(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    tenant_id = _insert_tenant(engine)
    key_id = str(uuid.uuid4())
    try:
        with engine.begin() as connection:
            connection.execute(
                text("""
                    INSERT INTO api_keys (id, tenant_id, key_hash, role, revoked_at, expires_at)
                    VALUES (:id, :tenant_id, :key_hash, 'tenant', NULL, NULL)
                """),
                {
                    "id": key_id,
                    "tenant_id": tenant_id,
                    "key_hash": api_key_fingerprint("non-reader-" + uuid.uuid4().hex),
                },
            )
        with pytest.raises(SystemExit, match="not cockpit_reader"):
            revoke_reader_key(engine, key_id)
        with engine.connect() as connection:
            revoked_at = connection.execute(
                text("SELECT revoked_at FROM api_keys WHERE id = :key_id"),
                {"key_id": key_id},
            ).scalar_one()
        assert revoked_at is None
    finally:
        engine.dispose()


def test_revocation_blocks_authentication_on_the_next_request(monkeypatch):
    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    engine = _key_management_db()
    tenant_id = _insert_tenant(engine)
    from app import main

    monkeypatch.setattr(main, "SessionLocal", sessionmaker(bind=engine, autocommit=False, autoflush=False))
    try:
        issued = issue_reader_key(engine, tenant_id, 3600)
        assert main.identity_from_key(issued["api_key"], allow_cockpit_reader=True) == (
            tenant_id, issued["key_id"],
        )

        revoked = revoke_reader_key(engine, issued["key_id"])
        assert revoked["status"] == "REVOKED"
        with pytest.raises(HTTPException) as exc:
            main.identity_from_key(issued["api_key"], allow_cockpit_reader=True)
        assert exc.value.status_code == 401
        assert exc.value.detail == "API key revoked"
    finally:
        engine.dispose()
