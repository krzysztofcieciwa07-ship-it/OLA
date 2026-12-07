#!/usr/bin/env python3
"""Issue or revoke short-lived OLA cockpit_reader keys using a restricted key-admin role.

Raw credentials are emitted once on stdout only after their keyed fingerprint
has been committed. Never redirect output to CI logs, tickets, or shared files.
"""
import argparse
import json
import os
import secrets
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, text

from app.api_key_hashing import api_key_fingerprint
from app.database import database_url_from_env


MIN_TTL_SECONDS = 3600
MAX_TTL_SECONDS = 30 * 24 * 60 * 60
KEY_ADMIN_ROLE = "ola_key_admin"


def _require_postgres_key_admin(connection):
    if connection.dialect.name != "postgresql":
        return
    actual_role, authenticated_role = connection.exec_driver_sql(
        "SELECT current_user, session_user"
    ).one()
    if actual_role != KEY_ADMIN_ROLE or authenticated_role != KEY_ADMIN_ROLE:
        raise SystemExit(
            f"database identity must authenticate directly as {KEY_ADMIN_ROLE}; "
            f"current_user={actual_role}, session_user={authenticated_role}"
        )


def key_admin_engine():
    """Connect only with the restricted key-administration identity, never migration credentials."""
    raw_url = os.getenv("OLA_DATABASE_KEY_ADMIN_URL", "").strip()
    if not raw_url:
        raise SystemExit("OLA_DATABASE_KEY_ADMIN_URL is required")
    url = database_url_from_env({"OLA_DATABASE_URL": raw_url})
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit("key-admin URL must use PostgreSQL with Psycopg 3")
    return create_engine(url, pool_pre_ping=True)


def issue_reader_key(engine, tenant_id, expires_in_seconds):
    if not MIN_TTL_SECONDS <= expires_in_seconds <= MAX_TTL_SECONDS:
        raise SystemExit("expires-in-seconds must be between 3600 and 2592000")
    raw_key = secrets.token_urlsafe(32)
    key_hash = api_key_fingerprint(raw_key)
    key_id = str(uuid.uuid4())
    expires_at = None
    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            _require_postgres_key_admin(connection)
            schema = connection.exec_driver_sql("SELECT current_schema()").scalar_one()
            if not schema:
                raise SystemExit("key-admin PostgreSQL schema is unavailable")
            quoted_schema = connection.dialect.identifier_preparer.quote_schema(schema)
            expires_at = connection.execute(
                text(f"""
                    SELECT {quoted_schema}.ola_issue_cockpit_reader_key(
                        :key_id, :tenant_id, :key_hash, :ttl_seconds
                    )
                """),
                {
                    "key_id": key_id,
                    "tenant_id": tenant_id,
                    "key_hash": key_hash,
                    "ttl_seconds": expires_in_seconds,
                },
            ).scalar_one()
        elif connection.dialect.name == "sqlite":
            tenant = connection.execute(
                text("SELECT 1 FROM tenants WHERE id = :tenant_id"),
                {"tenant_id": tenant_id},
            ).first()
            if tenant is None:
                raise SystemExit("tenant does not exist")
            expires_at = int(time.time()) + expires_in_seconds
            connection.execute(
                text("""
                    INSERT INTO api_keys
                        (id, tenant_id, key_hash, role, revoked_at, expires_at)
                    VALUES
                        (:id, :tenant_id, :key_hash, 'cockpit_reader', NULL, :expires_at)
                """),
                {
                    "id": key_id,
                    "tenant_id": tenant_id,
                    "key_hash": key_hash,
                    "expires_at": expires_at,
                },
            )
        else:
            raise SystemExit("unsupported key-admin database dialect")
    return {
        "key_id": key_id,
        "role": "cockpit_reader",
        "expires_at": expires_at,
        "api_key": raw_key,
        "delivery": "ONE_TIME_OUTPUT_DO_NOT_LOG",
    }


def revoke_reader_key(engine, key_id):
    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            _require_postgres_key_admin(connection)
            schema = connection.exec_driver_sql("SELECT current_schema()").scalar_one()
            if not schema:
                raise SystemExit("key-admin PostgreSQL schema is unavailable")
            quoted_schema = connection.dialect.identifier_preparer.quote_schema(schema)
            row = connection.execute(
                text(f"""
                    SELECT status, revoked_at
                    FROM {quoted_schema}.ola_revoke_cockpit_reader_key(:key_id)
                """),
                {"key_id": key_id},
            ).one()
            return {"key_id": key_id, "revoked_at": row.revoked_at, "status": row.status}
        if connection.dialect.name != "sqlite":
            raise SystemExit("unsupported key-admin database dialect")

        now = int(time.time())
        row = connection.execute(
            text("SELECT role, revoked_at FROM api_keys WHERE id = :key_id"),
            {"key_id": key_id},
        ).first()
        if row is None:
            raise SystemExit("API key id not found")
        if row[0] != "cockpit_reader":
            raise SystemExit("refusing to revoke a key that is not cockpit_reader")
        if row[1] is not None:
            return {"key_id": key_id, "revoked_at": row[1], "status": "ALREADY_REVOKED"}
        connection.execute(
            text("UPDATE api_keys SET revoked_at = :revoked_at WHERE id = :key_id AND revoked_at IS NULL"),
            {"revoked_at": now, "key_id": key_id},
        )
    return {"key_id": key_id, "revoked_at": now, "status": "REVOKED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    issue.add_argument("--tenant-id", required=True)
    issue.add_argument("--expires-in-seconds", required=True, type=int)
    revoke = commands.add_parser("revoke")
    revoke.add_argument("--key-id", required=True)
    args = parser.parse_args()

    engine = key_admin_engine()
    try:
        if args.command == "issue":
            result = issue_reader_key(engine, args.tenant_id, args.expires_in_seconds)
        else:
            result = revoke_reader_key(engine, args.key_id)
    finally:
        engine.dispose()
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
