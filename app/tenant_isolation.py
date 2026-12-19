"""Explicit PostgreSQL migration for signed tenant context and API-key resolution.

This installs the cryptographic identity layer only. It deliberately does NOT
enable RLS or alter application-table policies; webhook and worker capabilities
must be implemented and tested before tenant-wide enforcement.
"""
import re

from sqlalchemy import text

from .tenant_context import _KEY_ID


_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_MIGRATION_VERSION = "ola_signed_tenant_context_v1"


def api_key_has_role(db, *, key_id, tenant_id, role):
    """Check one API identity without granting runtime SELECT on api_keys."""
    if not all(isinstance(value, str) and value for value in (key_id, tenant_id, role)):
        return False
    if db.get_bind().dialect.name == "postgresql":
        return bool(
            db.execute(
                text("SELECT ola_auth.api_key_identity_matches(:key_id, :tenant_id, :role)"),
                {"key_id": key_id, "tenant_id": tenant_id, "role": role},
            ).scalar_one()
        )
    from .models import ApiKey

    row = db.get(ApiKey, key_id)
    return bool(row is not None and row.tenant_id == tenant_id and row.role == role)


def migrate_signed_tenant_context(bind, *, secret, key_id, runtime_role="ola_runtime"):
    """Install a restricted HMAC verifier and provision its key under a NOLOGIN owner."""
    if bind.dialect.name != "postgresql":
        raise RuntimeError("signed tenant context migration requires PostgreSQL")
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("tenant context secret must contain at least 32 bytes")
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise ValueError("tenant context key id has an invalid format")
    if not isinstance(runtime_role, str) or not _ROLE_NAME.fullmatch(runtime_role):
        raise ValueError("runtime role name has an invalid format")

    with bind.begin() as conn:
        runtime = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                "rolreplication, rolcanlogin "
                "FROM pg_roles WHERE rolname = :role"
            ),
            {"role": runtime_role},
        ).one_or_none()
        if runtime is None:
            raise RuntimeError("configured PostgreSQL runtime role does not exist")
        if any(runtime[index] for index in range(5)):
            raise RuntimeError(
                "runtime role must not have superuser, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION"
            )
        if runtime[5] is not True:
            raise RuntimeError("runtime role must be a LOGIN role")

        migration_info = conn.execute(
            text(
                "SELECT current_user, rolsuper, rolcreaterole "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).one()
        migration_role = str(migration_info[0])
        if (
            not _ROLE_NAME.fullmatch(migration_role)
            or migration_role in {runtime_role, "ola_context_owner", "ola_auth_owner"}
        ):
            raise RuntimeError("a distinct dedicated migration role is required")
        if not migration_info[1] and not migration_info[2]:
            raise RuntimeError("migration role must have CREATEROLE or SUPERUSER")

        context_owner = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                "rolreplication, rolcanlogin "
                "FROM pg_roles WHERE rolname = 'ola_context_owner'"
            )
        ).one_or_none()
        if context_owner is None:
            conn.exec_driver_sql(
                "CREATE ROLE ola_context_owner NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS"
            )
        elif any(context_owner[index] for index in range(5)) or context_owner[5] is not False:
            raise RuntimeError("ola_context_owner exists with unsafe role attributes")

        auth_owner = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                "rolreplication, rolcanlogin "
                "FROM pg_roles WHERE rolname = 'ola_auth_owner'"
            )
        ).one_or_none()
        if auth_owner is None:
            conn.exec_driver_sql(
                "CREATE ROLE ola_auth_owner NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION BYPASSRLS"
            )
        elif (
            any(auth_owner[index] for index in (0, 2, 3, 4))
            or auth_owner[1] is not True
            or auth_owner[5] is not False
        ):
            raise RuntimeError("ola_auth_owner exists with unsafe role attributes")

        runtime_memberships = conn.execute(
            text("""
                SELECT
                    pg_has_role(:runtime_role, 'ola_context_owner', 'MEMBER'),
                    pg_has_role(:runtime_role, 'ola_auth_owner', 'MEMBER'),
                    CASE WHEN to_regrole('ola_migrator') IS NULL THEN FALSE
                         ELSE pg_has_role(:runtime_role, 'ola_migrator', 'MEMBER') END
            """),
            {"runtime_role": runtime_role},
        ).one()
        if any(runtime_memberships):
            raise RuntimeError("runtime role must not inherit context-owner, auth-owner or migration privileges")
        owner_memberships = conn.execute(
            text("""
                SELECT count(*)
                FROM pg_auth_members
                WHERE member IN (
                    (SELECT oid FROM pg_roles WHERE rolname = 'ola_context_owner'),
                    (SELECT oid FROM pg_roles WHERE rolname = 'ola_auth_owner')
                )
            """)
        ).scalar_one()
        if owner_memberships:
            raise RuntimeError("security definer owner roles must not inherit other role memberships")

        conn.exec_driver_sql("GRANT ola_context_owner TO " + migration_role)
        conn.exec_driver_sql("GRANT ola_auth_owner TO " + migration_role)
        conn.exec_driver_sql("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public")
        extension_schema = conn.execute(
            text("""
                SELECT n.nspname
                FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
                WHERE e.extname = 'pgcrypto'
            """)
        ).scalar_one_or_none()
        if extension_schema != "public":
            raise RuntimeError("pgcrypto must be installed in the public schema for the pinned verifier")

        # Convert provider inboxes from global control-plane rows into
        # tenant-owned records before any RLS policy is enabled.
        conn.exec_driver_sql(
            "ALTER TABLE public.stripe_events ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(36)"
        )
        conn.execute(text("""
            UPDATE public.stripe_events AS e
            SET tenant_id = o.tenant_id
            FROM public.checkout_orders AS o
            WHERE e.tenant_id IS NULL AND o.payment_event_id = e.event_id
        """))
        stripe_orphans = conn.execute(
            text("SELECT count(*) FROM public.stripe_events WHERE tenant_id IS NULL")
        ).scalar_one()
        if stripe_orphans:
            raise RuntimeError(
                f"{stripe_orphans} Stripe inbox rows cannot be mapped to an OLA tenant; reconcile them before RLS"
            )
        conn.exec_driver_sql(
            "ALTER TABLE public.stripe_events ALTER COLUMN tenant_id SET NOT NULL"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_stripe_events_tenant_id ON public.stripe_events(tenant_id)"
        )
        if not conn.execute(
            text("SELECT 1 FROM pg_constraint WHERE conrelid = 'public.stripe_events'::regclass "
                 "AND confrelid = 'public.tenants'::regclass AND contype = 'f' AND convalidated "
                 "AND conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = 'public.stripe_events'::regclass "
                 "AND attname = 'tenant_id' AND NOT attisdropped)]")
        ).scalar_one_or_none():
            conn.exec_driver_sql(
                "ALTER TABLE public.stripe_events ADD CONSTRAINT fk_stripe_events_tenant_id "
                "FOREIGN KEY (tenant_id) REFERENCES public.tenants(id)"
            )

        conn.exec_driver_sql("""
            CREATE TABLE IF NOT EXISTS public.revolut_events (
                id VARCHAR(36) PRIMARY KEY,
                tenant_id VARCHAR(36),
                event_key VARCHAR(255) NOT NULL UNIQUE,
                provider_order_id VARCHAR(255) NOT NULL,
                event_type VARCHAR(64) NOT NULL,
                status VARCHAR(32) NOT NULL,
                result_json TEXT,
                created_at INTEGER NOT NULL
            )
        """)
        conn.exec_driver_sql(
            "ALTER TABLE public.revolut_events ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(36)"
        )
        conn.exec_driver_sql(
            "GRANT SELECT, INSERT, UPDATE ON TABLE public.revolut_events TO " + runtime_role
        )
        conn.execute(text("""
            UPDATE public.revolut_events AS e
            SET tenant_id = o.tenant_id
            FROM public.checkout_orders AS o
            WHERE e.tenant_id IS NULL AND o.provider_order_id = e.provider_order_id
        """))
        revolut_orphans = conn.execute(
            text("SELECT count(*) FROM public.revolut_events WHERE tenant_id IS NULL")
        ).scalar_one()
        if revolut_orphans:
            raise RuntimeError(
                f"{revolut_orphans} Revolut inbox rows cannot be mapped to an OLA tenant; reconcile them before RLS"
            )
        conn.exec_driver_sql(
            "ALTER TABLE public.revolut_events ALTER COLUMN tenant_id SET NOT NULL"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_revolut_events_tenant_id ON public.revolut_events(tenant_id)"
        )
        if not conn.execute(
            text("SELECT 1 FROM pg_constraint WHERE conrelid = 'public.revolut_events'::regclass "
                 "AND confrelid = 'public.tenants'::regclass AND contype = 'f' AND convalidated "
                 "AND conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = 'public.revolut_events'::regclass "
                 "AND attname = 'tenant_id' AND NOT attisdropped)]")
        ).scalar_one_or_none():
            conn.exec_driver_sql(
                "ALTER TABLE public.revolut_events ADD CONSTRAINT fk_revolut_events_tenant_id "
                "FOREIGN KEY (tenant_id) REFERENCES public.tenants(id)"
            )

        conn.exec_driver_sql("CREATE SCHEMA IF NOT EXISTS ola_private AUTHORIZATION ola_context_owner")
        conn.exec_driver_sql("ALTER SCHEMA ola_private OWNER TO ola_context_owner")
        conn.exec_driver_sql("""
            CREATE TABLE IF NOT EXISTS ola_private.tenant_context_keys (
                key_id TEXT PRIMARY KEY,
                key_material BYTEA NOT NULL CHECK (octet_length(key_material) >= 32),
                active BOOLEAN NOT NULL DEFAULT TRUE
            )
        """)
        conn.exec_driver_sql("ALTER TABLE ola_private.tenant_context_keys OWNER TO ola_context_owner")
        conn.execute(
            text("""
                INSERT INTO ola_private.tenant_context_keys(key_id, key_material, active)
                VALUES (:key_id, :key_material, TRUE)
                ON CONFLICT (key_id) DO UPDATE
                SET key_material = EXCLUDED.key_material, active = TRUE
            """),
            {"key_id": key_id, "key_material": secret},
        )

        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_private.trusted_tenant_id()
            RETURNS TEXT
            LANGUAGE plpgsql
            VOLATILE
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
            DECLARE
                v_tenant TEXT;
                v_txid TEXT;
                v_key_id TEXT;
                v_signature TEXT;
                v_secret BYTEA;
                v_material TEXT;
                v_expected TEXT;
            BEGIN
                v_tenant := pg_catalog.current_setting('ola.tenant_id', TRUE);
                v_txid := pg_catalog.current_setting('ola.tenant_txid', TRUE);
                v_key_id := pg_catalog.current_setting('ola.tenant_key_id', TRUE);
                v_signature := pg_catalog.current_setting('ola.tenant_sig', TRUE);

                IF v_tenant IS NULL OR v_tenant = ''
                   OR v_txid IS NULL OR v_txid !~ '^[1-9][0-9]{0,18}$'
                   OR v_key_id IS NULL OR v_key_id !~ '^[A-Za-z0-9._:-]{1,128}$'
                   OR v_signature IS NULL OR v_signature !~ '^[0-9a-f]{64}$'
                   OR v_txid::BIGINT <> pg_catalog.txid_current()
                THEN
                    RETURN NULL;
                END IF;

                SELECT key_material INTO v_secret
                FROM ola_private.tenant_context_keys
                WHERE key_id = v_key_id AND active = TRUE;
                IF v_secret IS NULL THEN
                    RETURN NULL;
                END IF;

                v_material := 'OLA-POSTGRES-TENANT-CONTEXT-V1' || pg_catalog.chr(10)
                    || pg_catalog.octet_length(pg_catalog.convert_to(v_key_id, 'UTF8'))::TEXT || ':' || v_key_id
                    || pg_catalog.octet_length(pg_catalog.convert_to(v_tenant, 'UTF8'))::TEXT || ':' || v_tenant
                    || pg_catalog.octet_length(pg_catalog.convert_to(v_txid, 'UTF8'))::TEXT || ':' || v_txid
                    || pg_catalog.octet_length(pg_catalog.convert_to(session_user::TEXT, 'UTF8'))::TEXT || ':' || session_user::TEXT;

                v_expected := pg_catalog.encode(
                    public.hmac(pg_catalog.convert_to(v_material, 'UTF8'), v_secret, 'sha256'),
                    'hex'
                );
                IF v_expected <> v_signature THEN
                    RETURN NULL;
                END IF;
                RETURN v_tenant;
            EXCEPTION WHEN OTHERS THEN
                RETURN NULL;
            END;
            $ola$
        """)
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_private.trusted_tenant_id() OWNER TO ola_context_owner"
        )
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO ola_context_owner")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION public.hmac(bytea, bytea, text) TO ola_context_owner"
        )

        conn.exec_driver_sql("CREATE SCHEMA IF NOT EXISTS ola_auth AUTHORIZATION ola_auth_owner")
        conn.exec_driver_sql("ALTER SCHEMA ola_auth OWNER TO ola_auth_owner")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO ola_auth_owner")
        conn.exec_driver_sql("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM ola_auth_owner")
        conn.exec_driver_sql("GRANT SELECT ON TABLE public.api_keys TO ola_auth_owner")
        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_auth.resolve_api_key(p_key_hash TEXT)
            RETURNS TABLE (tenant_id TEXT, api_key_id TEXT, api_role TEXT)
            LANGUAGE SQL
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
                SELECT k.tenant_id::TEXT, k.id::TEXT, k.role::TEXT
                FROM public.api_keys AS k
                WHERE p_key_hash ~ '^[0-9a-f]{64}$'
                  AND k.key_hash = p_key_hash
                LIMIT 1
            $ola$
        """)
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_auth.resolve_api_key(text) OWNER TO ola_auth_owner"
        )
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_private TO ola_auth_owner")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_private.trusted_tenant_id() TO ola_auth_owner"
        )
        conn.exec_driver_sql("""
            CREATE OR REPLACE FUNCTION ola_auth.api_key_identity_matches(
                p_key_id TEXT, p_tenant_id TEXT, p_role TEXT
            )
            RETURNS BOOLEAN
            LANGUAGE SQL
            SECURITY DEFINER
            SET search_path = pg_catalog
            AS $ola$
                SELECT COALESCE(
                    p_tenant_id = ola_private.trusted_tenant_id()
                    AND EXISTS (
                        SELECT 1 FROM public.api_keys AS k
                        WHERE k.id::TEXT = p_key_id
                          AND k.tenant_id::TEXT = p_tenant_id
                          AND k.role = p_role
                    ),
                    FALSE
                )
            $ola$
        """)
        conn.exec_driver_sql(
            "ALTER FUNCTION ola_auth.api_key_identity_matches(text, text, text) OWNER TO ola_auth_owner"
        )

        conn.exec_driver_sql("REVOKE ALL ON SCHEMA ola_private FROM PUBLIC")
        conn.exec_driver_sql("REVOKE ALL ON TABLE ola_private.tenant_context_keys FROM PUBLIC")
        conn.exec_driver_sql("REVOKE ALL ON TABLE ola_private.tenant_context_keys FROM " + runtime_role)
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_private TO " + runtime_role)
        conn.exec_driver_sql("REVOKE ALL ON FUNCTION ola_private.trusted_tenant_id() FROM PUBLIC")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_private.trusted_tenant_id() TO " + runtime_role
        )
        conn.exec_driver_sql("REVOKE ALL ON SCHEMA ola_auth FROM PUBLIC")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA ola_auth TO " + runtime_role)
        conn.exec_driver_sql("REVOKE ALL ON FUNCTION ola_auth.resolve_api_key(text) FROM PUBLIC")
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_auth.resolve_api_key(text) TO " + runtime_role
        )
        conn.exec_driver_sql(
            "REVOKE ALL ON FUNCTION ola_auth.api_key_identity_matches(text, text, text) FROM PUBLIC"
        )
        conn.exec_driver_sql(
            "GRANT EXECUTE ON FUNCTION ola_auth.api_key_identity_matches(text, text, text) TO " + runtime_role
        )
        conn.exec_driver_sql("REVOKE SELECT ON TABLE public.api_keys FROM " + runtime_role)

        effective_api_key_access = conn.execute(
            text("""
                SELECT has_table_privilege(:runtime_role, 'public.api_keys', 'SELECT'),
                       pg_get_userbyid(c.relowner) = :runtime_role
                FROM pg_class c
                WHERE c.oid = 'public.api_keys'::regclass
            """),
            {"runtime_role": runtime_role},
        ).one()
        if effective_api_key_access[0] or effective_api_key_access[1]:
            raise RuntimeError("runtime role must not have direct SELECT or ownership on api_keys")

        for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
            if conn.execute(
                text("SELECT has_table_privilege('ola_auth_owner', 'public.api_keys', :privilege)"),
                {"privilege": privilege},
            ).scalar_one():
                raise RuntimeError("ola_auth_owner must remain read-only on api_keys")
        for table_name in (
            "tenants",
            "checkout_orders",
            "checkout_order_controls",
            "checkout_execution_jobs",
            "checkout_report_reviews",
            "evidence_records",
            "ola_evidence_chain_modes",
            "stripe_events",
        ):
            if conn.execute(
                text("SELECT has_table_privilege('ola_auth_owner', :table_name, 'SELECT')"),
                {"table_name": "public." + table_name},
            ).scalar_one():
                raise RuntimeError("ola_auth_owner must not read application tables other than api_keys")

        conn.exec_driver_sql("REVOKE ola_context_owner FROM " + migration_role)
        conn.exec_driver_sql("REVOKE ola_auth_owner FROM " + migration_role)

        marker = conn.execute(
            text("SELECT to_regclass(current_schema() || '.ola_schema_migrations')")
        ).scalar_one_or_none()
        if marker is None:
            raise RuntimeError("ola_schema_migrations must exist; run the base PostgreSQL migration first")
        conn.execute(
            text("""
                INSERT INTO ola_schema_migrations(version, description)
                VALUES (:version, :description)
                ON CONFLICT (version) DO UPDATE SET description = EXCLUDED.description
            """),
            {
                "version": _MIGRATION_VERSION,
                "description": (
                    "Install signed tenant verifier, narrow API-key resolver and "
                    "tenant-bound role check; no RLS policies enabled"
                ),
            },
        )

    return {"migration": _MIGRATION_VERSION, "runtime_role": runtime_role, "rls_enabled": False}
