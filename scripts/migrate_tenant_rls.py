#!/usr/bin/env python3
"""Explicit opt-in command to enable FORCE RLS across tenant-owned tables."""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, text

from app.database import database_url_from_env
from app.tenant_rls import migrate_tenant_wide_rls
from app.tenant_context import sign_tenant_context


def _service_engine(raw_url: str):
    url = database_url_from_env({"OLA_DATABASE_URL": raw_url})
    if not url.startswith("postgresql+psycopg://"):
        raise SystemExit("runtime and worker URLs must use PostgreSQL with Psycopg 3")
    return create_engine(url, pool_pre_ping=True)


def _verify_service_engine(engine, expected_role: str, *, worker: bool) -> None:
    with engine.connect() as conn:
        actual_role = conn.execute(text("SELECT current_user")).scalar_one()
        if actual_role != expected_role:
            raise RuntimeError(f"database URL authenticated as {actual_role!r}, expected {expected_role!r}")
        flags = conn.execute(
            text("""
                SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb,
                       rolreplication, rolcanlogin
                FROM pg_roles WHERE rolname = current_user
            """)
        ).one()
        if any(flags[index] for index in range(5)) or flags[5] is not True:
            raise RuntimeError(f"service role {expected_role!r} has unsafe PostgreSQL attributes")
        if conn.execute(
            text("SELECT has_table_privilege(current_user, 'public.api_keys', 'SELECT')")
        ).scalar_one():
            raise RuntimeError(f"service role {expected_role!r} has direct api_keys SELECT")
        if conn.execute(
            text("SELECT NULLIF(current_setting('ola.tenant_id', TRUE), '')")
        ).scalar_one() is not None:
            raise RuntimeError(f"service role {expected_role!r} inherited a tenant context")
        queue_scan = conn.execute(
            text("SELECT has_function_privilege(current_user, 'ola_worker.pending_job_ids(bigint,integer,integer)', 'EXECUTE')")
        ).scalar_one()
        order_scan = conn.execute(
            text("SELECT has_function_privilege(current_user, 'ola_worker.revolut_order_candidates(text,integer)', 'EXECUTE')")
        ).scalar_one()
        refund_scan = conn.execute(
            text("SELECT has_function_privilege(current_user, 'ola_worker.pending_revolut_refund_events(integer)', 'EXECUTE')")
        ).scalar_one()
        if worker and not (queue_scan and order_scan and refund_scan):
            raise RuntimeError("worker URL is missing one or more worker-only scanner capabilities")
        if not worker and (queue_scan or order_scan or refund_scan):
            raise RuntimeError("API runtime URL must not execute cross-tenant worker scanners")
        job_resolver = conn.execute(
            text("SELECT has_function_privilege(current_user, 'ola_worker.resolve_job_tenant(text)', 'EXECUTE')")
        ).scalar_one()
        if worker and not job_resolver:
            raise RuntimeError("worker URL cannot resolve exact job tenant")
        if not worker and job_resolver:
            raise RuntimeError("API runtime URL must not resolve cross-tenant job IDs")


def _verify_signed_tenant_access(engine, tenant_id: str, *, secret: str, key_id: str, role: str) -> None:
    with engine.begin() as conn:
        txid, session_user = conn.execute(
            text("SELECT txid_current(), session_user")
        ).one()
        signature = sign_tenant_context(
            tenant_id=tenant_id,
            transaction_id=int(txid),
            session_user=str(session_user),
            key_id=key_id,
            secret=secret.encode("utf-8"),
        )
        conn.execute(
            text("""
                SELECT
                    set_config('ola.tenant_id', :tenant_id, TRUE),
                    set_config('ola.tenant_txid', :txid, TRUE),
                    set_config('ola.tenant_key_id', :key_id, TRUE),
                    set_config('ola.tenant_sig', :signature, TRUE)
            """),
            {
                "tenant_id": tenant_id,
                "txid": str(int(txid)),
                "key_id": key_id,
                "signature": signature,
            },
        )
        visible_tenant = conn.execute(
            text("SELECT id FROM public.tenants WHERE id = :tenant_id"),
            {"tenant_id": tenant_id},
        ).scalar_one_or_none()
        visible_count = conn.execute(
            text("SELECT count(*) FROM public.tenants")
        ).scalar_one()
        if visible_tenant != tenant_id or visible_count != 1:
            raise RuntimeError(f"{role} cannot read exactly its signed tenant row")
        conn.execute(
            text("SELECT set_config('ola.tenant_id', :other_tenant, TRUE)"),
            {"other_tenant": "00000000-0000-4000-8000-000000000000"},
        )
        if conn.execute(
            text("SELECT ola_private.trusted_tenant_id()")
        ).scalar_one() is not None:
            raise RuntimeError(f"{role} accepted a tenant switch without a new signature")
        if conn.execute(
            text("SELECT count(*) FROM public.tenants")
        ).scalar_one() != 0:
            raise RuntimeError(f"{role} can read tenant rows after a signed-context switch")


def main() -> int:
    if os.getenv("OLA_ENABLE_TENANT_RLS", "").strip() != "CONFIRM":
        raise SystemExit(
            "Refusing to enable RLS: set OLA_ENABLE_TENANT_RLS=CONFIRM only after "
            "reviewing backups, webhook/worker capabilities and negative PostgreSQL tests"
        )
    raw_migration_url = os.getenv("OLA_DATABASE_MIGRATION_URL", "").strip()
    raw_runtime_url = os.getenv("OLA_DATABASE_RUNTIME_URL", "").strip()
    raw_worker_url = os.getenv("OLA_DATABASE_WORKER_URL", "").strip()
    secret = os.getenv("OLA_TENANT_CONTEXT_SECRET", "")
    key_id = os.getenv("OLA_TENANT_CONTEXT_KEY_ID", "")
    runtime_role = os.getenv("OLA_DATABASE_RUNTIME_ROLE", "ola_runtime")
    worker_role = os.getenv("OLA_DATABASE_WORKER_ROLE", "ola_worker_runtime")
    if not raw_migration_url or not raw_runtime_url or not raw_worker_url:
        raise SystemExit(
            "OLA_DATABASE_MIGRATION_URL, OLA_DATABASE_RUNTIME_URL and "
            "OLA_DATABASE_WORKER_URL are required"
        )
    if len(secret.encode("utf-8")) < 32 or not key_id:
        raise SystemExit("OLA_TENANT_CONTEXT_SECRET (>=32 bytes) and OLA_TENANT_CONTEXT_KEY_ID are required")

    migration_url = database_url_from_env({"OLA_DATABASE_URL": raw_migration_url})
    if not migration_url.startswith("postgresql+psycopg://"):
        raise SystemExit("migration URL must use PostgreSQL with Psycopg 3")
    migration_engine = create_engine(migration_url, pool_pre_ping=True)
    runtime_engine = _service_engine(raw_runtime_url)
    worker_engine = _service_engine(raw_worker_url)
    try:
        # Validate both service credentials and role separation before changing
        # any table policy; a missing worker login must never strand the API.
        _verify_service_engine(runtime_engine, runtime_role, worker=False)
        _verify_service_engine(worker_engine, worker_role, worker=True)
        result = migrate_tenant_wide_rls(
            migration_engine,
            secret=secret,
            key_id=key_id,
            runtime_role=runtime_role,
            worker_role=worker_role,
        )
        _verify_service_engine(runtime_engine, runtime_role, worker=False)
        _verify_service_engine(worker_engine, worker_role, worker=True)
        verifier_tenant_id = result["verifier_tenant_id"]
        _verify_signed_tenant_access(
            runtime_engine, verifier_tenant_id, secret=secret, key_id=key_id, role=runtime_role
        )
        _verify_signed_tenant_access(
            worker_engine, verifier_tenant_id, secret=secret, key_id=key_id, role=worker_role
        )
        _verify_service_engine(runtime_engine, runtime_role, worker=False)
        _verify_service_engine(worker_engine, worker_role, worker=True)
        # Verify the committed policy defaults fail closed for both service URLs.
        for engine, role in ((runtime_engine, runtime_role), (worker_engine, worker_role)):
            with engine.connect() as conn:
                visible = conn.execute(
                    text("SELECT count(*) FROM public.checkout_orders")
                ).scalar_one()
                if visible != 0:
                    raise RuntimeError(
                        f"{role} can see checkout rows without tenant context after FORCE RLS"
                    )
    finally:
        migration_engine.dispose()
        runtime_engine.dispose()
        worker_engine.dispose()
    print(json.dumps({"status": "VERIFIED", **result}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
