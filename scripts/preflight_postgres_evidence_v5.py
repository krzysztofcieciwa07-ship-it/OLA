#!/usr/bin/env python3
"""Read-only operator preflight for the PostgreSQL Evidence V5 monotonic cache."""
import json
import os
from pathlib import Path
import sys

from sqlalchemy import create_engine

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.database import database_url_from_env, preflight_postgres_evidence_v5_migration


def main() -> int:
    raw_url = (
        os.getenv("OLA_DATABASE_PREFLIGHT_URL")
        or os.getenv("OLA_DATABASE_MIGRATION_URL")
        or os.getenv("OLA_DATABASE_URL")
        or os.getenv("DATABASE_URL")
        or ""
    ).strip()
    if not raw_url:
        raise SystemExit(
            "Set OLA_DATABASE_PREFLIGHT_URL (preferred), OLA_DATABASE_MIGRATION_URL, "
            "or OLA_DATABASE_URL."
        )

    url = database_url_from_env({"OLA_DATABASE_URL": raw_url})
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit("Evidence V5 preflight requires PostgreSQL with Psycopg 3.")

    engine = create_engine(url, pool_pre_ping=True)
    try:
        try:
            with engine.connect() as connection:
                with connection.begin():
                    # Enforce read-only behavior at the PostgreSQL transaction level.
                    connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                    report = preflight_postgres_evidence_v5_migration(connection)
        except Exception as exc:
            print(json.dumps({
                "read_only": True,
                "status": "UNKNOWN",
                "ready_for_operator_review": False,
                "mode_cache_mismatch": None,
                "blockers": ["preflight_query_failed"],
                "error_type": type(exc).__name__,
            }, sort_keys=True))
            return 2

        print(json.dumps(report, sort_keys=True))
        return 0 if report["ready_for_operator_review"] else 2
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
