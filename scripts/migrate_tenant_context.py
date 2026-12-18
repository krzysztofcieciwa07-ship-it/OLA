#!/usr/bin/env python3
"""Install the PostgreSQL signed tenant-context verifier (does not enable RLS)."""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine

from app.database import database_url_from_env
from app.tenant_isolation import migrate_signed_tenant_context
from app.worker_isolation import migrate_worker_queue_capabilities


def main() -> int:
    raw_url = os.getenv("OLA_DATABASE_MIGRATION_URL", "").strip()
    secret = os.getenv("OLA_TENANT_CONTEXT_SECRET", "")
    key_id = os.getenv("OLA_TENANT_CONTEXT_KEY_ID", "")
    runtime_role = os.getenv("OLA_DATABASE_RUNTIME_ROLE", "ola_runtime")
    if not raw_url:
        raise SystemExit("OLA_DATABASE_MIGRATION_URL is required")
    if len(secret.encode("utf-8")) < 32 or not key_id:
        raise SystemExit("OLA_TENANT_CONTEXT_SECRET (>=32 bytes) and OLA_TENANT_CONTEXT_KEY_ID are required")
    url = database_url_from_env({"OLA_DATABASE_URL": raw_url})
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit("migration URL must use PostgreSQL with Psycopg 3")
    migration_engine = create_engine(url, pool_pre_ping=True)
    try:
        result = migrate_signed_tenant_context(
            migration_engine,
            secret=secret,
            key_id=key_id,
            runtime_role=runtime_role,
        )
        worker_role = os.getenv("OLA_DATABASE_WORKER_ROLE", "").strip()
        if worker_role:
            result["worker_capability"] = migrate_worker_queue_capabilities(
                migration_engine,
                runtime_role=runtime_role,
                worker_role=worker_role,
            )
        else:
            result["worker_capability"] = "NOT_INSTALLED"
    finally:
        migration_engine.dispose()
    print(json.dumps({"status": "VERIFIED", **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
