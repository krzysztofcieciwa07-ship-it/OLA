"""Least-privilege PostgreSQL queue capabilities for the paid-order worker."""
import re

from sqlalchemy import text


_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_MIGRATION_VERSION = "ola_worker_queue_capability_v1"


def migrate_worker_queue_capabilities(bind, *, runtime_role="ola_runtime", worker_role="ola_worker_runtime"):
    """Install a worker-only queue scanner and a narrow job-to-tenant resolver."""
    if bind.dialect.name != "postgresql":
        raise RuntimeError("worker queue capability migration requires PostgreSQL")
    if (
        not isinstance(runtime_role, str)
        or not _ROLE_NAME.fullmatch(runtime_role)
        or not isinstance(worker_role, str)
        or not _ROLE_NAME.fullmatch(worker_role)
        or runtime_role == worker_role
    ):
        raise ValueError("distinct valid runtime and worker role names are required")

    with bind.begin() as conn:
        for role_name in (runtime_role, worker_role):
            role = conn.execute(
                text(
                    "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                    "rolreplication, rolcanlogin FROM pg_roles WHERE rolname = :role"
                ),
                {"role": role_name},
            ).one_or_none()
            if role is None:
                raise RuntimeError(f"configured PostgreSQL role {role_name!r} does not exist")
            if any(role[index] for index in range(5)) or role[5] is not True:
                raise RuntimeError(f"role {role_name!r} must be LOGIN without elevated attributes")

        migration_info = conn.execute(
            text(
                "SELECT current_user, rolsuper, rolcreaterole "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).one()
        migration_role = str(migration_info[0])
        if (
            not _ROLE_NAME.fullmatch(migration_role)
            or migration_role in {runtime_role, worker_role, "ola_worker_owner"}
        ):
            raise RuntimeError("a distinct dedicated migration role is required")
        if not migration_info[1] and not migration_info[2]:
            raise RuntimeError("migration role must have CREATEROLE or SUPERUSER")

        owner = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                "rolreplication, rolcanlogin FROM pg_roles WHERE rolname = 'ola_worker_owner'"
            )
        ).one_or_none()
        if owner is None:
            conn.exec_driver_sql(
                "CREATE ROLE ola_worker_owner NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION BYPASSRLS"
            )
        elif (
            any(owner[index] for index in (0, 2, 3, 4))
            or owner[1] is not True
            or owner[5] is not False
        ):
            raise RuntimeError("ola_worker_owner exists with unsafe role attributes")

        memberships = conn.execute(
            text("""
                SELECT
                    pg_has_role(:runtime_role, 'ola_worker_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_worker_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_context_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_auth_owner', 'MEMBER'),
                    pg_has_role(:worker_role, :runtime_role, 'MEMBER'),
                    CASE WHEN to_regrole('ola_migrator') IS NULL THEN FALSE
                         ELSE pg_has_role(:worker_role, 'ola_migrator', 'MEMBER') END
            """),
            {"runtime_role": runtime_role, "worker_role": worker_role},
        ).one()
        if any(memberships):
            raise RuntimeError("runtime and worker roles must not inherit owner or migration privileges")
        for role_name in (runtime_role, worker_role):
            role_memberships = conn.execute(
                text("""
                    SELECT count(*) FROM pg_auth_members
                    WHERE member = (SELECT oid FROM pg_roles WHERE rolname = :role_name)
                """),
                {"role_name": role_name},
            ).scalar_one()
            if role_memberships:
                raise RuntimeError(f"{role_name} must not inherit privileges through role memberships")
        if conn.execute(
            text("SELECT pg_has_role(:runtime_role, :worker_role, 'MEMBER')"),
            {"runtime_role": runtime_role, "worker_role": worker_role},
        ).scalar_one():
            raise RuntimeError("API runtime role must not inherit worker privileges")
        inherited_bypass = conn.execute(
            text("""
                SELECT count(*) FROM pg_roles r
                WHERE r.rolbypassrls
                  AND (
                    pg_has_role(:runtime_role, r.rolname, 'MEMBER')
                    OR pg_has_role(:worker_role, r.rolname, 'MEMBER')
                  )
            """),
            {"runtime_role": runtime_role, "worker_role": worker_role},
        ).scalar_one()
        if inherited_bypass:
            raise RuntimeError("runtime or worker role inherits an unapproved BYPASSRLS role")
        owner_memberships = conn.execute(
            text("""
                SELECT count(*) FROM pg_auth_members
                WHERE member = (SELECT oid FROM pg_roles WHERE rolname = 'ola_worker_owner')
            """)
        ).scalar_one()
        if owner_memberships:
            raise RuntimeError("ola_worker_owner must not inherit other role memberships")

        tenant_tables = (
            "tenants", "api_keys", "checkout_orders", "checkout_order_controls",
            "checkout_execution_jobs", "checkout_report_reviews", "evidence_records",
            "ola_evidence_chain_modes", "stripe_events", "revolut_events",
        )
        rls_flags = []
        for table_name in tenant_tables:
            flags = conn.execute(
                text("""
                    SELECT relrowsecurity, relforcerowsecurity
                    FROM pg_class WHERE oid = ('public.' || :table_name)::regclass
                """),
                {"table_name": table_name},
            ).one()
            rls_flags.append(bool(flags[0] and flags[1]))
        if any(rls_flags) and not all(rls_flags):
            raise RuntimeError("partial tenant RLS state detected; reconcile before worker capability migration")
        rls_active = all(rls_flags)
        allowed_worker_tables = {
            "tenants", "checkout_orders", "checkout_order_controls",
            "checkout_execution_jobs", "evidence_records", "revolut_events",
        }
        for role_name in (runtime_role, worker_role):
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                if conn.execute(
                    text("SELECT has_table_privilege(:role, 'public.ola_schema_migrations', :privilege)"),
                    {"role": role_name, "privilege": privilege},
                ).scalar_one():
                    raise RuntimeError(f"{role_name} must not access ola_schema_migrations")
        for table_name in tenant_tables:
            if not rls_active:
                for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                    if conn.execute(
                        text("SELECT has_table_privilege(:role, :table_name, :privilege)"),
                        {
                            "role": worker_role,
                            "table_name": "public." + table_name,
                            "privilege": privilege,
                        },
                    ).scalar_one():
                        raise RuntimeError(
                            f"worker role must have no direct table privileges before FORCE RLS: public.{table_name}"
                        )
            elif table_name not in allowed_worker_tables:
                if conn.execute(
                    text("SELECT has_table_privilege(:role, :table_name, 'SELECT')"),
                    {"role": worker_role, "table_name": "public." + table_name},
                ).scalar_one():
                    raise RuntimeError(f"worker role has excess access to public.{table_name}")

        conn.exec_driver_sql("GRANT ola_worker_owner TO " + migration_role)
        conn.exec_driver_sql("GRANT ola_context_owner TO " + migration_role)
        conn.exec_driver_sql("GRANT ola_auth_owner TO " + migration_role)
        conn.exec_driver_sql("CREATE SCHEMA IF NOT EXISTS ola_worker AUTHORIZATION ola_worker_owner")
        conn.exec_driver_sql("ALTER SCHEMA ola_worker OWNER TO ola_worker_owner")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO ola_worker_owner")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO " + worker_role)
        conn.exec_driver_sql("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM ola_worker_owner")
        conn.exec_driver_sql(
            "GRANT SELECT ON TABLE public.checkout_execution_jobs TO ola_worker_owner"
        )

        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_worker.resolve_job_tenant(p_job_id TEXT)
            RETURNS TEXT
            LANGUAGE SQL
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
                SELECT j.tenant_id::TEXT
                FROM public.checkout_execution_jobs AS j
                WHERE p_job_id ~ '^[0-9a-fA-F-]{36}$'
                  AND j.id::TEXT = p_job_id
                LIMIT 1
            $ola$
        """)
        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_worker.pending_job_ids(
                p_now BIGINT, p_stale_after_seconds INTEGER, p_limit INTEGER
            )
            RETURNS TABLE (job_id TEXT)
            LANGUAGE SQL
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
                SELECT j.id::TEXT
                FROM public.checkout_execution_jobs AS j
                WHERE j.status = 'QUEUED'
                   OR (
                       j.status = 'RUNNING'
                       AND (j.started_at <= p_now - GREATEST(60, LEAST(p_stale_after_seconds, 86400))
                            OR j.started_at IS NULL)
                   )
                ORDER BY j.created_at ASC
                LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 20), 100))
            $ola$
        """)
        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_worker.revolut_order_candidates(
                p_only_provider_order_id TEXT, p_limit INTEGER
            )
            RETURNS TABLE (provider_order_id TEXT, order_id TEXT, order_status TEXT)
            LANGUAGE SQL
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
                SELECT o.provider_order_id::TEXT, o.id::TEXT, o.status::TEXT
                FROM public.checkout_orders AS o
                WHERE o.payment_provider = 'revolut'
                  AND o.provider_order_id IS NOT NULL
                  AND (p_only_provider_order_id IS NULL OR o.provider_order_id = p_only_provider_order_id)
                ORDER BY o.created_at DESC
                LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 5000), 5000))
            $ola$
        """)
        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_worker.pending_revolut_refund_events(p_limit INTEGER)
            RETURNS TABLE (event_key TEXT, provider_order_id TEXT, event_type TEXT, tenant_id TEXT)
            LANGUAGE SQL
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
                SELECT e.event_key::TEXT, e.provider_order_id::TEXT, e.event_type::TEXT, e.tenant_id::TEXT
                FROM public.revolut_events AS e
                WHERE e.status IN ('PENDING', 'PROCESSING')
                  AND e.event_key LIKE 'revolut:%:REFUND_FINAL'
                ORDER BY e.created_at ASC
                LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 10), 20))
            $ola$
        """)
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_worker.resolve_job_tenant(text) OWNER TO ola_worker_owner"
        )
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_worker.pending_job_ids(bigint, integer, integer) OWNER TO ola_worker_owner"
        )
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_worker.revolut_order_candidates(text, integer) OWNER TO ola_worker_owner"
        )
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_worker.pending_revolut_refund_events(integer) OWNER TO ola_worker_owner"
        )

        conn.exec_driver_sql("REVOKE ALL ON SCHEMA ola_worker FROM PUBLIC")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_worker TO " + runtime_role)
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_worker TO " + worker_role)
        conn.exec_driver_sql("REVOKE ALL ON FUNCTION ola_worker.resolve_job_tenant(text) FROM PUBLIC")
        conn.exec_driver_sql(
            "REVOKE ALL ON FUNCTION ola_worker.resolve_job_tenant(text) FROM " + runtime_role
        )
        if conn.execute(
            text("SELECT has_function_privilege(:role, 'ola_worker.resolve_job_tenant(text)', 'EXECUTE')"),
            {"role": runtime_role},
        ).scalar_one():
            raise RuntimeError("API runtime must not resolve cross-tenant job IDs")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_worker.resolve_job_tenant(text) TO " + worker_role
        )
        conn.exec_driver_sql("REVOKE ALL ON FUNCTION ola_worker.pending_job_ids(bigint, integer, integer) FROM PUBLIC")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_worker.pending_job_ids(bigint, integer, integer) TO " + worker_role
        )
        for function_signature in (
            "ola_worker.revolut_order_candidates(text, integer)",
            "ola_worker.pending_revolut_refund_events(integer)",
        ):
            conn.exec_driver_sql("REVOKE ALL ON FUNCTION " + function_signature + " FROM PUBLIC")
            conn.exec_driver_sql("REVOKE ALL ON FUNCTION " + function_signature + " FROM " + runtime_role)
            conn.exec_driver_sql("GRANT EXECUTE ON FUNCTION " + function_signature + " TO " + worker_role)
            if conn.execute(
                text("SELECT has_function_privilege(:role, :signature, 'EXECUTE')"),
                {"role": runtime_role, "signature": function_signature},
            ).scalar_one():
                raise RuntimeError(f"API runtime must not execute cross-tenant scanner {function_signature}")

        # The worker must use signed tenant context and the same narrow identity
        # checks as the API; it must never read API-key secrets directly.
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_private TO " + worker_role)
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_private.trusted_tenant_id() TO " + worker_role
        )
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_auth TO " + worker_role)
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_auth.api_key_identity_matches(text, text, text) TO " + worker_role
        )
        conn.exec_driver_sql("REVOKE ALL PRIVILEGES ON TABLE public.api_keys FROM " + worker_role)
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
            if conn.execute(
                text("SELECT has_table_privilege(:role, 'public.api_keys', :privilege)"),
                {"role": worker_role, "privilege": privilege},
            ).scalar_one():
                raise RuntimeError("worker role must not have direct privileges on api_keys")

        for table_name in (
            "tenants",
            "checkout_order_controls",
            "checkout_report_reviews",
            "evidence_records",
            "ola_evidence_chain_modes",
            "stripe_events",
            "api_keys",
            "ola_schema_migrations",
        ):
            if conn.execute(
                text("SELECT has_table_privilege('ola_worker_owner', :table_name, 'SELECT')"),
                {"table_name": "public." + table_name},
            ).scalar_one():
                raise RuntimeError("ola_worker_owner must not read application tables outside its job/order/refund scanners")

        if conn.execute(
            text("SELECT has_table_privilege(:role, 'public.api_keys', 'SELECT')"),
            {"role": worker_role},
        ).scalar_one():
            raise RuntimeError("worker role must not have direct SELECT on api_keys")
        conn.exec_driver_sql("REVOKE ola_worker_owner FROM " + migration_role)
        conn.exec_driver_sql("REVOKE ola_context_owner FROM " + migration_role)
        conn.exec_driver_sql("REVOKE ola_auth_owner FROM " + migration_role)
        marker = conn.execute(
            text("SELECT to_regclass(current_schema() || '.ola_schema_migrations')")
        ).scalar_one_or_none()
        if marker is None:
            raise RuntimeError("ola_schema_migrations must exist; run base and tenant-context migrations first")
        conn.execute(
            text("""
                INSERT INTO ola_schema_migrations(version, description)
                VALUES (:version, :description)
                ON CONFLICT (version) DO UPDATE SET description = EXCLUDED.description
            """),
            {
                "version": _MIGRATION_VERSION,
                "description": "Install worker-only queue scanner, provider reconciliation candidates and job tenant resolver; no RLS policies enabled",
            },
        )

    return {
        "migration": _MIGRATION_VERSION,
        "runtime_role": runtime_role,
        "worker_role": worker_role,
        "rls_enabled": False,
    }
