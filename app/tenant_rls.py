"""Explicit tenant-wide PostgreSQL RLS enforcement migration.

This is a separate, opt-in step after signed tenant context, provider inbox
ownership and worker queue capabilities are installed and independently tested.
"""
import re

from sqlalchemy import text

from .tenant_context import sign_tenant_context


_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_MIGRATION_VERSION = "ola_tenant_wide_rls_v1"
_TENANT_TABLES = (
    "api_keys",
    "checkout_execution_jobs",
    "checkout_order_controls",
    "checkout_orders",
    "checkout_report_reviews",
    "evidence_records",
    "ola_evidence_chain_modes",
    "stripe_events",
    "revolut_events",
)
_ALL_TABLES = ("tenants",) + _TENANT_TABLES


def _role_is_safe(conn, role_name):
    row = conn.execute(
        text("""
            SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb,
                   rolreplication, rolcanlogin
            FROM pg_roles WHERE rolname = :role
        """),
        {"role": role_name},
    ).one_or_none()
    if row is None:
        raise RuntimeError(f"required PostgreSQL role {role_name!r} does not exist")
    if any(row[index] for index in range(5)) or row[5] is not True:
        raise RuntimeError(f"role {role_name!r} must be LOGIN without elevated PostgreSQL attributes")


def _ensure_policy(conn, table_name, tenant_column):
    policy_name = "ola_tenant_isolation_v1"
    existing = conn.execute(
        text("""
            SELECT policyname, permissive, roles, cmd, qual, with_check
            FROM pg_policies
            WHERE schemaname = 'public' AND tablename = :table_name
        """),
        {"table_name": table_name},
    ).all()
    if existing:
        if len(existing) != 1 or existing[0][0] != policy_name:
            raise RuntimeError(f"unexpected pre-existing RLS policies on public.{table_name}")
        if existing[0][1] is not True or list(existing[0][2] or []) != ["public"] or existing[0][3] != "ALL":
            raise RuntimeError(f"tenant policy on public.{table_name} must be permissive FOR ALL TO PUBLIC")
        qual = (existing[0][4] or "").lower()
        check = (existing[0][5] or "").lower()
        if (
            "trusted_tenant_id" not in qual
            or tenant_column not in qual
            or "trusted_tenant_id" not in check
            or tenant_column not in check
        ):
            raise RuntimeError(f"existing tenant policy on public.{table_name} is not the expected policy")
    else:
        conn.exec_driver_sql(
            f"CREATE POLICY {policy_name} ON public.{table_name} "
            f"USING ({tenant_column} = ola_private.trusted_tenant_id()) "
            f"WITH CHECK ({tenant_column} = ola_private.trusted_tenant_id())"
        )
    conn.exec_driver_sql(f"ALTER TABLE public.{table_name} ENABLE ROW LEVEL SECURITY")
    conn.exec_driver_sql(f"ALTER TABLE public.{table_name} FORCE ROW LEVEL SECURITY")


def _verify_definer(conn, signature, expected_owner):
    row = conn.execute(
        text("""
            SELECT pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig,
                   EXISTS (
                       SELECT 1
                       FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
                       WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
                   ) AS public_execute
            FROM pg_proc p
            WHERE p.oid = to_regprocedure(:signature)
        """),
        {"signature": signature},
    ).one_or_none()
    if row is None or row[0] != expected_owner or row[1] is not True:
        raise RuntimeError(f"{signature} must be SECURITY DEFINER owned by {expected_owner}")
    if row[3] is True:
        raise RuntimeError(f"{signature} must not grant EXECUTE to PUBLIC")
    settings = row[2] or []
    if not any("search_path=pg_catalog" in str(setting).replace(" ", "") for setting in settings):
        raise RuntimeError(f"{signature} must pin search_path to pg_catalog")


def migrate_tenant_wide_rls(
    bind,
    *,
    secret,
    key_id,
    runtime_role="ola_runtime",
    worker_role="ola_worker_runtime",
):
    """Enable and force tenant RLS only after all tenant/system capabilities exist."""
    if bind.dialect.name != "postgresql":
        raise RuntimeError("tenant-wide RLS migration requires PostgreSQL")
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("tenant context secret must contain at least 32 bytes")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("tenant context key id is required")
    if (
        not isinstance(runtime_role, str)
        or not _ROLE_NAME.fullmatch(runtime_role)
        or not isinstance(worker_role, str)
        or not _ROLE_NAME.fullmatch(worker_role)
        or runtime_role == worker_role
    ):
        raise ValueError("distinct valid runtime and worker roles are required")

    with bind.begin() as conn:
        _role_is_safe(conn, runtime_role)
        _role_is_safe(conn, worker_role)
        migration_info = conn.execute(
            text("""
                SELECT current_user, rolsuper, rolcreaterole, rolbypassrls
                FROM pg_roles WHERE rolname = current_user
            """)
        ).one()
        migration_role = str(migration_info[0])
        if (
            not _ROLE_NAME.fullmatch(migration_role)
            or migration_role in {runtime_role, worker_role, "ola_context_owner", "ola_auth_owner", "ola_worker_owner", "ola_evidence_owner"}
        ):
            raise RuntimeError("a dedicated, safely named migration role is required")
        if not migration_info[1] and not migration_info[2]:
            raise RuntimeError("migration role must have CREATEROLE or SUPERUSER")
        if not migration_info[1] and not migration_info[3]:
            raise RuntimeError("migration role must have BYPASSRLS or SUPERUSER for controlled schema verification")

        evidence_owner_exists = conn.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = 'ola_evidence_owner'")
        ).scalar_one_or_none()
        if evidence_owner_exists is None:
            conn.exec_driver_sql(
                "CREATE ROLE ola_evidence_owner NOLOGIN NOSUPERUSER NOCREATEROLE "
                "NOCREATEDB NOREPLICATION NOBYPASSRLS"
            )

        required_functions = (
            "ola_private.trusted_tenant_id()",
            "ola_auth.resolve_api_key(text)",
            "ola_auth.api_key_identity_matches(text, text, text)",
            "ola_worker.resolve_job_tenant(text)",
            "ola_worker.pending_job_ids(bigint, integer, integer)",
            "ola_worker.revolut_order_candidates(text, integer)",
            "ola_worker.pending_revolut_refund_events(integer)",
        )
        for signature in required_functions:
            if conn.execute(
                text("SELECT to_regprocedure(:signature)"),
                {"signature": signature},
            ).scalar_one_or_none() is None:
                raise RuntimeError(f"required signed tenant capability is missing: {signature}")

        evidence_trigger_rows = conn.execute(
            text("""
                SELECT t.tgname, n_func.nspname || '.' || p.proname, t.tgtype, t.tgenabled, p.prosecdef
                FROM pg_trigger t
                JOIN pg_class c ON c.oid = t.tgrelid
                JOIN pg_proc p ON p.oid = t.tgfoid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_namespace n_func ON n_func.oid = p.pronamespace
                WHERE n.nspname = 'public' AND c.relname = 'evidence_records'
                  AND NOT t.tgisinternal
            """)
        ).all()
        expected_old_evidence_triggers = {
            ("evidence_advance_v5_chain_mode", "public.ola_advance_evidence_chain_mode", 5, "O", True),
            ("evidence_no_v5_downgrade", "public.ola_reject_evidence_version_downgrade", 7, "O", True),
            ("evidence_no_delete", "public.ola_reject_evidence_mutation", 11, "O", False),
            ("evidence_no_update", "public.ola_reject_evidence_mutation", 19, "O", False),
        }
        expected_final_evidence_triggers = {
            ("evidence_advance_v5_chain_mode", "ola_evidence.ola_advance_evidence_chain_mode", 5, "O", True),
            ("evidence_no_v5_downgrade", "ola_evidence.ola_reject_evidence_version_downgrade", 7, "O", True),
            ("evidence_no_delete", "public.ola_reject_evidence_mutation", 11, "O", False),
            ("evidence_no_update", "public.ola_reject_evidence_mutation", 19, "O", False),
        }
        actual_evidence_triggers = set(tuple(row) for row in evidence_trigger_rows)
        if actual_evidence_triggers not in (expected_old_evidence_triggers, expected_final_evidence_triggers):
            raise RuntimeError("evidence integrity trigger inventory changed; classify before RLS")
        evidence_triggers_hardened = actual_evidence_triggers == expected_final_evidence_triggers

        # Move evidence SECURITY DEFINER trigger logic into a dedicated schema
        # owned by a non-login, non-BYPASSRLS role. The old public definers are
        # replaced so they cannot continue running as ola_migrator.
        conn.exec_driver_sql("GRANT ola_evidence_owner TO " + migration_role)
        conn.exec_driver_sql("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ola_evidence_owner")
        conn.exec_driver_sql("REVOKE ALL ON SCHEMA ola_private FROM ola_evidence_owner")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_private TO ola_evidence_owner")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_private.trusted_tenant_id() TO ola_evidence_owner"
        )
        conn.exec_driver_sql("GRANT SELECT ON public.evidence_records TO ola_evidence_owner")
        conn.exec_driver_sql(
            "GRANT SELECT, INSERT, UPDATE ON public.ola_evidence_chain_modes TO ola_evidence_owner"
        )
        conn.exec_driver_sql(
            "CREATE SCHEMA IF NOT EXISTS ola_evidence AUTHORIZATION ola_evidence_owner"
        )
        conn.exec_driver_sql("ALTER SCHEMA ola_evidence OWNER TO ola_evidence_owner")
        conn.exec_driver_sql("REVOKE ALL ON SCHEMA ola_evidence FROM PUBLIC")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_evidence TO " + runtime_role)
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_evidence TO " + worker_role)

        if not evidence_triggers_hardened:
            evidence_definitions = {}
            for function_name in (
                "ola_advance_evidence_chain_mode",
                "ola_reject_evidence_version_downgrade",
            ):
                definition = conn.execute(
                    text("SELECT pg_get_functiondef(to_regprocedure(:signature))"),
                    {"signature": "public." + function_name + "()"},
                ).scalar_one()
                old_header = "FUNCTION public." + function_name + "()"
                new_header = "FUNCTION ola_evidence." + function_name + "()"
                if old_header not in definition:
                    raise RuntimeError(f"unexpected definition header for {function_name}")
                evidence_definitions[function_name] = definition.replace(old_header, new_header, 1)

            conn.exec_driver_sql("SET ROLE ola_evidence_owner")
            try:
                for definition in evidence_definitions.values():
                    conn.exec_driver_sql(definition)
            finally:
                conn.exec_driver_sql("RESET ROLE")

            conn.exec_driver_sql(
                "DROP TRIGGER evidence_advance_v5_chain_mode ON public.evidence_records"
            )
            conn.exec_driver_sql(
                "CREATE TRIGGER evidence_advance_v5_chain_mode AFTER INSERT ON public.evidence_records "
                "FOR EACH ROW EXECUTE FUNCTION ola_evidence.ola_advance_evidence_chain_mode()"
            )
            conn.exec_driver_sql(
                "DROP TRIGGER evidence_no_v5_downgrade ON public.evidence_records"
            )
            conn.exec_driver_sql(
                "CREATE TRIGGER evidence_no_v5_downgrade BEFORE INSERT ON public.evidence_records "
                "FOR EACH ROW EXECUTE FUNCTION ola_evidence.ola_reject_evidence_version_downgrade()"
            )
            conn.exec_driver_sql("DROP FUNCTION public.ola_advance_evidence_chain_mode()")
            conn.exec_driver_sql("DROP FUNCTION public.ola_reject_evidence_version_downgrade()")

        conn.exec_driver_sql("DROP FUNCTION IF EXISTS public.ola_advance_evidence_chain_mode()")
        conn.exec_driver_sql("DROP FUNCTION IF EXISTS public.ola_reject_evidence_version_downgrade()")
        for function_name in (
            "ola_advance_evidence_chain_mode",
            "ola_reject_evidence_version_downgrade",
        ):
            new_signature = "ola_evidence." + function_name + "()"
            conn.exec_driver_sql("REVOKE ALL ON FUNCTION " + new_signature + " FROM PUBLIC")
            conn.exec_driver_sql("GRANT EXECUTE ON FUNCTION " + new_signature + " TO " + runtime_role)
            conn.exec_driver_sql("GRANT EXECUTE ON FUNCTION " + new_signature + " TO " + worker_role)
        conn.exec_driver_sql(
            "REVOKE ALL ON FUNCTION public.ola_reject_evidence_mutation() FROM PUBLIC"
        )
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION public.ola_reject_evidence_mutation() TO " + runtime_role
        )
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION public.ola_reject_evidence_mutation() TO " + worker_role
        )
        final_evidence_triggers = conn.execute(
            text("""
                SELECT t.tgname, n_func.nspname || '.' || p.proname, t.tgtype, t.tgenabled, p.prosecdef
                FROM pg_trigger t
                JOIN pg_class c ON c.oid = t.tgrelid
                JOIN pg_proc p ON p.oid = t.tgfoid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_namespace n_func ON n_func.oid = p.pronamespace
                WHERE n.nspname = 'public' AND c.relname = 'evidence_records'
                  AND NOT t.tgisinternal
            """)
        ).all()
        expected_final_evidence_triggers = {
            ("evidence_advance_v5_chain_mode", "ola_evidence.ola_advance_evidence_chain_mode", 5, "O", True),
            ("evidence_no_v5_downgrade", "ola_evidence.ola_reject_evidence_version_downgrade", 7, "O", True),
            ("evidence_no_delete", "public.ola_reject_evidence_mutation", 11, "O", False),
            ("evidence_no_update", "public.ola_reject_evidence_mutation", 19, "O", False),
        }
        if set(tuple(row) for row in final_evidence_triggers) != expected_final_evidence_triggers:
            raise RuntimeError("evidence trigger rebinding verification failed")

        for signature, owner_name in (
            ("ola_private.trusted_tenant_id()", "ola_context_owner"),
            ("ola_auth.resolve_api_key(text)", "ola_auth_owner"),
            ("ola_auth.api_key_identity_matches(text, text, text)", "ola_auth_owner"),
            ("ola_worker.resolve_job_tenant(text)", "ola_worker_owner"),
            ("ola_worker.pending_job_ids(bigint, integer, integer)", "ola_worker_owner"),
            ("ola_worker.revolut_order_candidates(text, integer)", "ola_worker_owner"),
            ("ola_worker.pending_revolut_refund_events(integer)", "ola_worker_owner"),
            ("ola_evidence.ola_advance_evidence_chain_mode()", "ola_evidence_owner"),
            ("ola_evidence.ola_reject_evidence_version_downgrade()", "ola_evidence_owner"),
        ):
            _verify_definer(conn, signature, owner_name)

        required_grants = (
            (runtime_role, "ola_private.trusted_tenant_id()"),
            (runtime_role, "ola_auth.resolve_api_key(text)"),
            (runtime_role, "ola_auth.api_key_identity_matches(text, text, text)"),
            (runtime_role, "ola_worker.resolve_job_tenant(text)"),
            (worker_role, "ola_private.trusted_tenant_id()"),
            (worker_role, "ola_auth.api_key_identity_matches(text, text, text)"),
            (worker_role, "ola_worker.resolve_job_tenant(text)"),
            (worker_role, "ola_worker.pending_job_ids(bigint, integer, integer)"),
            (worker_role, "ola_worker.revolut_order_candidates(text, integer)"),
            (worker_role, "ola_worker.pending_revolut_refund_events(integer)"),
        )
        required_grants = required_grants + (
            ("ola_auth_owner", "ola_private.trusted_tenant_id()"),
            ("ola_evidence_owner", "ola_private.trusted_tenant_id()"),
            (runtime_role, "ola_evidence.ola_advance_evidence_chain_mode()"),
            (runtime_role, "ola_evidence.ola_reject_evidence_version_downgrade()"),
            (worker_role, "ola_evidence.ola_advance_evidence_chain_mode()"),
            (worker_role, "ola_evidence.ola_reject_evidence_version_downgrade()"),
            (runtime_role, "public.ola_reject_evidence_mutation()"),
            (worker_role, "public.ola_reject_evidence_mutation()"),
        )
        for role_name, signature in required_grants:
            if not conn.execute(
                text("SELECT has_function_privilege(:role_name, :signature, 'EXECUTE')"),
                {"role_name": role_name, "signature": signature},
            ).scalar_one():
                raise RuntimeError(f"{role_name} lacks EXECUTE on {signature}")
        for signature in (
            "ola_worker.pending_job_ids(bigint, integer, integer)",
            "ola_worker.revolut_order_candidates(text, integer)",
            "ola_worker.pending_revolut_refund_events(integer)",
        ):
            if conn.execute(
                text("SELECT has_function_privilege(:role_name, :signature, 'EXECUTE')"),
                {"role_name": runtime_role, "signature": signature},
            ).scalar_one():
                raise RuntimeError(f"API runtime must not execute cross-tenant scanner {signature}")
        schema_usage = {
            runtime_role: ("public", "ola_private", "ola_auth", "ola_worker", "ola_evidence"),
            worker_role: ("public", "ola_private", "ola_auth", "ola_worker", "ola_evidence"),
            "ola_auth_owner": ("ola_private", "ola_auth"),
            "ola_worker_owner": ("ola_worker",),
            "ola_context_owner": ("ola_private",),
            "ola_evidence_owner": ("public", "ola_private", "ola_evidence"),
        }
        for role_name, schemas in schema_usage.items():
            for schema_name in schemas:
                if not conn.execute(
                    text("SELECT has_schema_privilege(:role_name, :schema_name, 'USAGE')"),
                    {"role_name": role_name, "schema_name": schema_name},
                ).scalar_one():
                    raise RuntimeError(f"{role_name} lacks USAGE on {schema_name} schema")

        membership_rows = conn.execute(
            text("""
                SELECT
                    pg_has_role(:runtime_role, 'ola_migrator', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_migrator', 'MEMBER'),
                    pg_has_role(:runtime_role, 'ola_context_owner', 'MEMBER'),
                    pg_has_role(:runtime_role, 'ola_auth_owner', 'MEMBER'),
                    pg_has_role(:runtime_role, 'ola_worker_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_context_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_auth_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_worker_owner', 'MEMBER'),
                    pg_has_role(:runtime_role, 'ola_evidence_owner', 'MEMBER'),
                    pg_has_role(:worker_role, 'ola_evidence_owner', 'MEMBER')
            """),
            {"runtime_role": runtime_role, "worker_role": worker_role},
        ).one()
        if any(membership_rows):
            raise RuntimeError("runtime and worker roles must not inherit migration or SECURITY DEFINER owner roles")
        for owner_role in ("ola_context_owner", "ola_auth_owner", "ola_worker_owner", "ola_evidence_owner"):
            owner_memberships = conn.execute(
                text("""
                    SELECT count(*) FROM pg_auth_members
                    WHERE member = (SELECT oid FROM pg_roles WHERE rolname = :role_name)
                """),
                {"role_name": owner_role},
            ).scalar_one()
            if owner_memberships:
                raise RuntimeError(f"{owner_role} must not inherit privileges through role memberships")
        for role_name in (runtime_role, worker_role):
            memberships = conn.execute(
                text("""
                    SELECT count(*) FROM pg_auth_members
                    WHERE member = (SELECT oid FROM pg_roles WHERE rolname = :role_name)
                """),
                {"role_name": role_name},
            ).scalar_one()
            if memberships:
                raise RuntimeError(f"{role_name} must not inherit privileges through role memberships")
        inherited_bypass = conn.execute(
            text("""
                SELECT count(*)
                FROM pg_roles r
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
        if conn.execute(
            text("SELECT pg_has_role(:worker_role, :runtime_role, 'MEMBER')"),
            {"worker_role": worker_role, "runtime_role": runtime_role},
        ).scalar_one():
            raise RuntimeError("worker role must not inherit API runtime privileges")
        for role_name in (runtime_role, worker_role):
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                if conn.execute(
                    text("SELECT has_table_privilege(:role, 'public.api_keys', :privilege)"),
                    {"role": role_name, "privilege": privilege},
                ).scalar_one():
                    raise RuntimeError(f"{role_name} must not have direct privileges on api_keys")
        conn.exec_driver_sql(
            "REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER "
            "ON public.tenants FROM " + runtime_role
        )
        runtime_expected_privileges = {
            "tenants": {"SELECT"},
            "api_keys": set(),
            "checkout_orders": {"SELECT", "INSERT", "UPDATE"},
            "checkout_order_controls": {"SELECT", "INSERT", "UPDATE"},
            "checkout_execution_jobs": {"SELECT", "INSERT", "UPDATE"},
            "checkout_report_reviews": {"SELECT", "INSERT", "UPDATE"},
            "evidence_records": {"SELECT", "INSERT"},
            "ola_evidence_chain_modes": {"SELECT"},
            "stripe_events": {"SELECT", "INSERT", "UPDATE"},
            "revolut_events": {"SELECT", "INSERT", "UPDATE"},
            "ola_schema_migrations": set(),
        }
        for table_name, expected in runtime_expected_privileges.items():
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                actual = conn.execute(
                    text("SELECT has_table_privilege(:role, :table_name, :privilege)"),
                    {
                        "role": runtime_role,
                        "table_name": "public." + table_name,
                        "privilege": privilege,
                    },
                ).scalar_one()
                if actual != (privilege in expected):
                    raise RuntimeError(
                        f"runtime role privilege mismatch for {privilege} on public.{table_name}"
                    )

        actual_public_tables = set(
            conn.execute(
                text("""
                    SELECT c.relname
                    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
                """)
            ).scalars().all()
        )
        expected_public_tables = set(_ALL_TABLES) | {"ola_schema_migrations"}
        if actual_public_tables != expected_public_tables:
            unexpected = sorted(actual_public_tables - expected_public_tables)
            missing = sorted(expected_public_tables - actual_public_tables)
            raise RuntimeError(
                f"public table inventory changed; classify before RLS (unexpected={unexpected}, missing={missing})"
            )
        public_definers = set(
            conn.execute(
                text("""
                    SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')'
                    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public' AND p.prosecdef
                """)
            ).scalars().all()
        )
        expected_public_definers = set()
        if public_definers != expected_public_definers:
            raise RuntimeError(
                f"public SECURITY DEFINER inventory changed: {sorted(public_definers)}"
            )
        evidence_definers = set(
            conn.execute(
                text("""
                    SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')'
                    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'ola_evidence' AND p.prosecdef
                """)
            ).scalars().all()
        )
        expected_evidence_definers = {
            "ola_advance_evidence_chain_mode()",
            "ola_reject_evidence_version_downgrade()",
        }
        if evidence_definers != expected_evidence_definers:
            raise RuntimeError(
                f"ola_evidence SECURITY DEFINER inventory changed: {sorted(evidence_definers)}"
            )
        evidence_functions = set(
            conn.execute(
                text("""
                    SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')'
                    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'ola_evidence'
                """)
            ).scalars().all()
        )
        if evidence_functions != expected_evidence_definers:
            raise RuntimeError(
                f"ola_evidence function inventory changed: {sorted(evidence_functions)}"
            )
        evidence_relations = conn.execute(
            text("""
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'ola_evidence' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
            """)
        ).scalar_one()
        if evidence_relations:
            raise RuntimeError("ola_evidence schema must not contain tables or views")

        for table_name in _ALL_TABLES:
            table = conn.execute(
                text("""
                    SELECT c.relrowsecurity, c.relforcerowsecurity,
                           pg_get_userbyid(c.relowner) AS owner
                    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relname = :table_name AND c.relkind = 'r'
                """),
                {"table_name": table_name},
            ).one_or_none()
            if table is None:
                raise RuntimeError(f"required tenant table public.{table_name} does not exist")
            if table[2] in {runtime_role, worker_role}:
                raise RuntimeError(f"runtime or worker role owns public.{table_name}")

        owner_roles = conn.execute(
            text("""
                SELECT
                    (SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin FROM pg_roles WHERE rolname='ola_context_owner'),
                    (SELECT rolsuper OR NOT rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin FROM pg_roles WHERE rolname='ola_auth_owner'),
                    (SELECT rolsuper OR NOT rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin FROM pg_roles WHERE rolname='ola_worker_owner'),
                    (SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin FROM pg_roles WHERE rolname='ola_evidence_owner')
            """)
        ).one()
        if any(value is not False for value in owner_roles):
            raise RuntimeError("SECURITY DEFINER owner roles have unsafe attributes")
        evidence_owned_relations = conn.execute(
            text("""
                SELECT count(*) FROM pg_class
                WHERE relowner = (SELECT oid FROM pg_roles WHERE rolname = 'ola_evidence_owner')
                  AND relkind IN ('r', 'p', 'v', 'm', 'f')
            """)
        ).scalar_one()
        evidence_owned_schemas = conn.execute(
            text("""
                SELECT count(*) FROM pg_namespace
                WHERE nspowner = (SELECT oid FROM pg_roles WHERE rolname = 'ola_evidence_owner')
                  AND nspname <> 'ola_evidence'
            """)
        ).scalar_one()
        evidence_schema_owner = conn.execute(
            text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'ola_evidence'")
        ).scalar_one_or_none()
        if evidence_owned_relations or evidence_owned_schemas or evidence_schema_owner != "ola_evidence_owner":
            raise RuntimeError("ola_evidence_owner may own only the dedicated ola_evidence schema")
        all_public_tables = _ALL_TABLES + ("ola_schema_migrations",)
        privileges = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
        for table_name in all_public_tables:
            for privilege in privileges:
                if conn.execute(
                    text("SELECT has_table_privilege('ola_context_owner', :table_name, :privilege)"),
                    {"table_name": "public." + table_name, "privilege": privilege},
                ).scalar_one():
                    raise RuntimeError("ola_context_owner must not access application tables")

        worker_owner_expected = {
            "checkout_execution_jobs": {"SELECT"},
            "checkout_orders": {"SELECT"},
            "revolut_events": {"SELECT"},
        }
        for table_name in all_public_tables:
            expected = worker_owner_expected.get(table_name, set())
            for privilege in privileges:
                actual = conn.execute(
                    text("SELECT has_table_privilege('ola_worker_owner', :table_name, :privilege)"),
                    {"table_name": "public." + table_name, "privilege": privilege},
                ).scalar_one()
                if actual != (privilege in expected):
                    raise RuntimeError(
                        f"ola_worker_owner privilege mismatch for {privilege} on public.{table_name}"
                    )

        auth_owner_expected = {"api_keys": {"SELECT"}}
        for table_name in all_public_tables:
            expected = auth_owner_expected.get(table_name, set())
            for privilege in privileges:
                actual = conn.execute(
                    text("SELECT has_table_privilege('ola_auth_owner', :table_name, :privilege)"),
                    {"table_name": "public." + table_name, "privilege": privilege},
                ).scalar_one()
                if actual != (privilege in expected):
                    raise RuntimeError(
                        f"ola_auth_owner privilege mismatch for {privilege} on public.{table_name}"
                    )

        evidence_owner_expected = {
            "evidence_records": {"SELECT"},
            "ola_evidence_chain_modes": {"SELECT", "INSERT", "UPDATE"},
        }
        for table_name in all_public_tables:
            expected = evidence_owner_expected.get(table_name, set())
            for privilege in privileges:
                actual = conn.execute(
                    text("SELECT has_table_privilege('ola_evidence_owner', :table_name, :privilege)"),
                    {"table_name": "public." + table_name, "privilege": privilege},
                ).scalar_one()
                if actual != (privilege in expected):
                    raise RuntimeError(
                        f"ola_evidence_owner privilege mismatch for {privilege} on public.{table_name}"
                    )

        # Every tenant reference must be present and resolve to an existing tenant.
        for table_name in _TENANT_TABLES:
            null_count = conn.execute(
                text(f"SELECT count(*) FROM public.{table_name} WHERE tenant_id IS NULL")
            ).scalar_one()
            orphan_count = conn.execute(
                text(
                    f"SELECT count(*) FROM public.{table_name} t "
                    "LEFT JOIN public.tenants tenant ON tenant.id = t.tenant_id "
                    "WHERE tenant.id IS NULL"
                )
            ).scalar_one()
            if null_count or orphan_count:
                raise RuntimeError(
                    f"public.{table_name} contains {null_count} null and {orphan_count} orphan tenant references"
                )
            conn.exec_driver_sql(
                f"ALTER TABLE public.{table_name} ALTER COLUMN tenant_id SET NOT NULL"
            )
            conn.exec_driver_sql(
                f"CREATE INDEX IF NOT EXISTS ix_{table_name}_tenant_id ON public.{table_name}(tenant_id)"
            )
            has_tenant_fk = conn.execute(
                text("""
                    SELECT 1 FROM pg_constraint
                    WHERE conrelid = ('public.' || :table_name)::regclass
                      AND confrelid = 'public.tenants'::regclass
                      AND contype = 'f'
                      AND convalidated
                      AND conkey = ARRAY[(
                          SELECT attnum FROM pg_attribute
                          WHERE attrelid = ('public.' || :table_name)::regclass
                            AND attname = 'tenant_id' AND NOT attisdropped
                      )]
                """),
                {"table_name": table_name},
            ).scalar_one_or_none()
            if has_tenant_fk is None:
                conn.exec_driver_sql(
                    f"ALTER TABLE public.{table_name} ADD CONSTRAINT fk_{table_name}_tenant_id "
                    "FOREIGN KEY (tenant_id) REFERENCES public.tenants(id)"
                )
            verified_shape = conn.execute(
                text("""
                    SELECT a.attnotnull,
                           EXISTS (
                               SELECT 1 FROM pg_constraint fk
                               WHERE fk.conrelid = c.oid
                                 AND fk.confrelid = 'public.tenants'::regclass
                                 AND fk.contype = 'f' AND fk.convalidated
                                 AND fk.conkey = ARRAY[a.attnum]
                           ),
                           EXISTS (
                               SELECT 1 FROM pg_index i
                               WHERE i.indrelid = c.oid AND i.indisvalid AND i.indisready
                                 AND i.indkey[0] = a.attnum
                           )
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    JOIN pg_attribute a ON a.attrelid = c.oid
                    WHERE n.nspname = 'public' AND c.relname = :table_name
                      AND a.attname = 'tenant_id' AND NOT a.attisdropped
                """),
                {"table_name": table_name},
            ).one()
            if verified_shape[0] is not True or verified_shape[1] is not True or verified_shape[2] is not True:
                raise RuntimeError(f"tenant_id schema hardening failed for public.{table_name}")

        # Prove the installed HMAC verifier works in this exact database/session
        # before creating policies that depend on it.
        test_tenant = conn.execute(
            text("SELECT id FROM public.tenants ORDER BY id LIMIT 1")
        ).scalar_one_or_none()
        if not test_tenant:
            raise RuntimeError("at least one tenant row is required for RLS verifier acceptance")
        conn.exec_driver_sql("GRANT ola_context_owner TO " + migration_role)
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_private.trusted_tenant_id() TO " + migration_role
        )
        txid, session_user = conn.execute(
            text("SELECT txid_current(), session_user")
        ).one()
        signature = sign_tenant_context(
            tenant_id=str(test_tenant),
            transaction_id=int(txid),
            session_user=str(session_user),
            key_id=key_id,
            secret=secret,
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
                "tenant_id": str(test_tenant),
                "txid": str(int(txid)),
                "key_id": key_id,
                "signature": signature,
            },
        )
        verified_tenant = conn.execute(
            text("SELECT ola_private.trusted_tenant_id()")
        ).scalar_one()
        if verified_tenant != test_tenant:
            raise RuntimeError("database HMAC verifier failed its live transaction acceptance check")
        conn.execute(
            text("SELECT set_config('ola.tenant_txid', :replayed_txid, TRUE)"),
            {"replayed_txid": str(int(txid) + 1)},
        )
        if conn.execute(
            text("SELECT ola_private.trusted_tenant_id()")
        ).scalar_one() is not None:
            raise RuntimeError("database HMAC verifier accepted a replayed transaction id")
        conn.execute(
            text("SELECT set_config('ola.tenant_txid', :txid, TRUE)"),
            {"txid": str(int(txid))},
        )
        conn.execute(
            text("SELECT set_config('ola.tenant_sig', :bad_signature, TRUE)"),
            {"bad_signature": "0" * 64},
        )
        if conn.execute(
            text("SELECT ola_private.trusted_tenant_id()")
        ).scalar_one() is not None:
            raise RuntimeError("database HMAC verifier accepted a tampered signature")
        conn.execute(
            text("SELECT set_config('ola.tenant_sig', :signature, TRUE)"),
            {"signature": signature},
        )

        for table_name in _TENANT_TABLES:
            _ensure_policy(conn, table_name, "tenant_id")
        _ensure_policy(conn, "tenants", "id")

        # Worker DML is granted only after FORCE RLS is active; row visibility is
        # then constrained by the same signed tenant policy as the API runtime.
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO " + worker_role)
        # The worker may touch only its documented tenant-scoped data path.
        worker_denied_tables = (
            "api_keys", "checkout_report_reviews", "ola_evidence_chain_modes",
            "stripe_events", "ola_schema_migrations",
        )
        for table_name in worker_denied_tables:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                if conn.execute(
                    text("SELECT has_table_privilege(:role, :table_name, :privilege)"),
                    {
                        "role": worker_role,
                        "table_name": "public." + table_name,
                        "privilege": privilege,
                    },
                ).scalar_one():
                    raise RuntimeError(f"worker role has excess privileges on public.{table_name}")
        conn.exec_driver_sql(
            "GRANT SELECT, UPDATE ON public.checkout_orders, "
            "public.checkout_order_controls, public.checkout_execution_jobs TO " + worker_role
        )
        conn.exec_driver_sql(
            "GRANT SELECT, INSERT ON public.evidence_records TO " + worker_role
        )
        conn.exec_driver_sql(
            "GRANT SELECT, INSERT, UPDATE ON public.revolut_events TO " + worker_role
        )
        conn.exec_driver_sql(
            "GRANT SELECT ON public.tenants TO " + worker_role
        )
        worker_expected_privileges = {
            "tenants": {"SELECT"},
            "checkout_orders": {"SELECT", "UPDATE"},
            "checkout_order_controls": {"SELECT", "UPDATE"},
            "checkout_execution_jobs": {"SELECT", "UPDATE"},
            "evidence_records": {"SELECT", "INSERT"},
            "revolut_events": {"SELECT", "INSERT", "UPDATE"},
        }
        for table_name, expected in worker_expected_privileges.items():
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                actual = conn.execute(
                    text("SELECT has_table_privilege(:role, :table_name, :privilege)"),
                    {
                        "role": worker_role,
                        "table_name": "public." + table_name,
                        "privilege": privilege,
                    },
                ).scalar_one()
                if actual != (privilege in expected):
                    raise RuntimeError(
                        f"worker role privilege mismatch for {privilege} on public.{table_name}"
                    )

        for table_name in _ALL_TABLES:
            state = conn.execute(
                text("""
                    SELECT relrowsecurity, relforcerowsecurity
                    FROM pg_class
                    WHERE oid = ('public.' || :table_name)::regclass
                """),
                {"table_name": table_name},
            ).one()
            if state[0] is not True or state[1] is not True:
                raise RuntimeError(f"ENABLE + FORCE RLS verification failed for public.{table_name}")

        conn.exec_driver_sql(
            "REVOKE EXECUTE ON FUNCTION ola_private.trusted_tenant_id() FROM " + migration_role
        )
        conn.exec_driver_sql("REVOKE ALL ON FUNCTION public.ola_advance_evidence_chain_mode() FROM " + migration_role)
        conn.exec_driver_sql("REVOKE ALL ON FUNCTION public.ola_reject_evidence_version_downgrade() FROM " + migration_role)
        conn.exec_driver_sql("REVOKE ola_context_owner FROM " + migration_role)
        conn.exec_driver_sql("REVOKE ola_evidence_owner FROM " + migration_role)
        marker = conn.execute(
            text("SELECT to_regclass(current_schema() || '.ola_schema_migrations')")
        ).scalar_one_or_none()
        if marker is None:
            raise RuntimeError("ola_schema_migrations must exist")
        conn.execute(
            text("""
                INSERT INTO ola_schema_migrations(version, description)
                VALUES (:version, :description)
                ON CONFLICT (version) DO UPDATE SET description = EXCLUDED.description
            """),
            {
                "version": _MIGRATION_VERSION,
                "description": (
                    "Enable FORCE RLS for tenant, API key, checkout, evidence and provider inbox tables "
                    "using signed transaction-bound tenant identity"
                ),
            },
        )

    return {
        "migration": _MIGRATION_VERSION,
        "runtime_role": runtime_role,
        "worker_role": worker_role,
        "verifier_tenant_id": str(test_tenant),
        "rls_enabled": True,
        "tables": list(_ALL_TABLES),
    }
