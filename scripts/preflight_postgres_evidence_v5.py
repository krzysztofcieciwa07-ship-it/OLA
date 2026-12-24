#!/usr/bin/env python3
"""Read-only PostgreSQL preflight for the Evidence Chain V5 migration.

This command never applies DDL and never accepts the migration credential.
It checks persisted schema objects in a repeatable-read, read-only
transaction and emits bounded machine-readable status.
"""
from __future__ import annotations

import json
import os
import sys
from sqlalchemy import create_engine


def _emit(payload):
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def preflight_postgres_evidence_v5_migration(connection):
    """Inspect persisted PostgreSQL objects required by Evidence Chain V5."""
    tables = connection.exec_driver_sql(
        """
        SELECT
            to_regclass('public.evidence_records') IS NOT NULL,
            to_regclass('public.ola_evidence_chain_modes') IS NOT NULL
        """
    ).one()
    blockers = []
    evidence_table, mode_table = bool(tables[0]), bool(tables[1])
    if not evidence_table:
        blockers.append("evidence_records_missing")
    if not mode_table:
        blockers.append("chain_mode_table_missing")

    trigger_names = set()
    if evidence_table:
        rows = connection.exec_driver_sql(
            """
            SELECT tgname
            FROM pg_trigger
            WHERE tgrelid = to_regclass('public.evidence_records')
              AND NOT tgisinternal
            """
        ).all()
        trigger_names = {str(row[0]) for row in rows}
        required = {
            "evidence_no_update",
            "evidence_no_delete",
            "evidence_no_v5_downgrade",
            "evidence_advance_v5_chain_mode",
        }
        if required - trigger_names:
            blockers.append("evidence_v5_trigger_inventory_incomplete")

    has_migrations = connection.exec_driver_sql(
        """
        SELECT EXISTS (
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = 'public'
              AND table_name = 'ola_schema_migrations'
        )
        """
    ).scalar_one()
    if not has_migrations:
        blockers.append("schema_migrations_table_missing")
    else:
        migrated = connection.exec_driver_sql(
            "SELECT EXISTS (SELECT 1 FROM ola_schema_migrations WHERE version = 'ola_evidence_v5_monotonic_writer_v1')"
        ).scalar_one()
        if not migrated:
            blockers.append("evidence_v5_migration_record_missing")

    return {
        "read_only": True,
        "status": "READY_FOR_OPERATOR_REVIEW" if not blockers else "BLOCKED",
        "ready_for_operator_review": not blockers,
        "mode_cache_mismatch": None,
        "blockers": blockers,
        "observed_trigger_count": len(trigger_names),
    }


def main():
    url = os.environ.get("OLA_DATABASE_PREFLIGHT_URL", "").strip()
    if not url:
        print("OLA_DATABASE_PREFLIGHT_URL is required", file=sys.stderr)
        _emit({
            "read_only": True, "status": "UNKNOWN",
            "ready_for_operator_review": False, "mode_cache_mismatch": None,
            "blockers": ["preflight_url_missing"], "error_type": "ValueError",
        })
        return 2
    if not url.startswith(("postgresql://", "postgresql+psycopg://")):
        _emit({
            "read_only": True, "status": "UNKNOWN",
            "ready_for_operator_review": False, "mode_cache_mismatch": None,
            "blockers": ["preflight_query_failed"], "error_type": "ValueError",
        })
        return 2

    engine = None
    try:
        engine = create_engine(url, pool_pre_ping=True)
        with engine.connect() as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                result = preflight_postgres_evidence_v5_migration(connection)
        _emit(result)
        return 0 if result["ready_for_operator_review"] else 1
    except Exception as exc:
        _emit({
            "read_only": True, "status": "UNKNOWN",
            "ready_for_operator_review": False, "mode_cache_mismatch": None,
            "blockers": ["preflight_query_failed"],
            "error_type": type(exc).__name__,
        })
        return 2
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
