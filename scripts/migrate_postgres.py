#!/usr/bin/env python3
"""Apply the additive OLA PostgreSQL schema using a dedicated migration role.

Set OLA_DATABASE_MIGRATION_URL to a PostgreSQL URL whose role owns the OLA
schema. Before running this migration, provision the NOLOGIN role
ola_cockpit_key_admin_owner and grant it SET-only membership to the migration
role, then provision the isolated LOGIN role ola_key_admin with no role
memberships or direct table privileges; see docs/COCKPIT_READER_CREDENTIALS.md.
The migrator assigns the two cockpit_reader SECURITY DEFINER functions to the
isolated owner, revokes PUBLIC/key-admin EXECUTE on the three fixed trigger
functions and on the two lifecycle functions, and grants ola_key_admin only
schema USAGE plus EXECUTE on those two lifecycle functions. Runtime verification
rejects additional PUBLIC, direct, or inherited EXECUTE ACLs on any routine.
The API and worker must use OLA_DATABASE_URL with a separate runtime role.
This script is an explicit deployment step; application startup never runs
PostgreSQL DDL.
"""
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine

from app.database import database_url_from_env, migrate_postgres_schema


def main() -> int:
    raw_url = os.getenv("OLA_DATABASE_MIGRATION_URL", "").strip()
    if not raw_url:
        raise SystemExit("OLA_DATABASE_MIGRATION_URL is required")
    url = database_url_from_env({"OLA_DATABASE_URL": raw_url})
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit("migration URL must use PostgreSQL with Psycopg 3")
    migration_engine = create_engine(url, pool_pre_ping=True)
    try:
        migrate_postgres_schema(migration_engine)
    finally:
        migration_engine.dispose()
    print("OLA_POSTGRES_SCHEMA=VERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
