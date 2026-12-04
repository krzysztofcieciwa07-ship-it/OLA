import hashlib
import os
import re
import uuid

from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import declarative_base, sessionmaker


def database_url_from_env(environ=None):
    """Resolve the runtime URL while preserving the existing SQLite default."""
    env = os.environ if environ is None else environ
    configured = env.get("OLA_DATABASE_URL") or env.get("DATABASE_URL")
    if not configured:
        db_path = env.get("OLA_EG_DB_PATH", "ola.db")
        return f"sqlite:///{db_path}"

    url = configured.strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    if url.startswith(("postgresql+psycopg://", "sqlite:")):
        return url
    raise ValueError("OLA_DATABASE_URL must use PostgreSQL/psycopg or SQLite")


def tenant_advisory_lock_key(tenant_id):
    """Return a stable signed bigint for PostgreSQL's transaction advisory lock."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required for an evidence-chain lock")
    raw = hashlib.sha256(b"ola:evidence-chain:v1:" + tenant_id.encode("utf-8")).digest()[:8]
    value = int.from_bytes(raw, byteorder="big", signed=False)
    return value - (1 << 64) if value >= (1 << 63) else value


def lock_tenant_evidence_chain(db, tenant_id):
    """Serialize a tenant's evidence chain inside the current transaction."""
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        # BEGIN IMMEDIATE already serializes SQLite writers process-wide.
        return
    if dialect == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": tenant_advisory_lock_key(tenant_id)},
        )
        return
    raise RuntimeError(f"no evidence-chain lock policy for database dialect: {dialect}")


def lock_tenant_human_gate_memberships(db, tenant_id):
    """Serialize authorization reads with OLA-owned membership grants/revocations.

    PostgreSQL membership mutations take this same transaction advisory lock
    in a database trigger. Runtime keeps SELECT-only privileges on the
    membership table; it does not need row UPDATE or SELECT FOR UPDATE.
    """
    if not isinstance(tenant_id, str):
        raise ValueError("tenant_id is required for a Human Gate membership lock")
    try:
        normalized = str(uuid.UUID(tenant_id))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("tenant_id must be a canonical UUID for Human Gate membership locking") from None
    if normalized != tenant_id:
        raise ValueError("tenant_id must be a canonical UUID for Human Gate membership locking")
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        # BEGIN IMMEDIATE already serializes SQLite writers.
        return
    if dialect == "postgresql":
        db.execute(text("""
            SELECT pg_advisory_xact_lock(
                hashtextextended('ola:human-gate-membership:v1:' || :tenant_id, 0)
            )
        """), {"tenant_id": tenant_id})
        return
    raise RuntimeError(f"no Human Gate membership-lock policy for database dialect: {dialect}")


def set_human_gate_tenant_scope(db, tenant_id):
    """Set the current transaction's tenant context for Human Gate RLS.

    PostgreSQL's SET LOCAL semantics are used via set_config(..., true): the
    setting is cleared at transaction end and cannot leak through the pool.
    SQLite has no row-level security; its membership resolver still applies
    the explicit tenant predicate.
    """
    if not isinstance(tenant_id, str):
        raise ValueError("tenant_id must be a canonical UUID for Human Gate RLS")
    try:
        normalized = str(uuid.UUID(tenant_id))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("tenant_id must be a canonical UUID for Human Gate RLS") from None
    if normalized != tenant_id:
        raise ValueError("tenant_id must be a canonical UUID for Human Gate RLS")

    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        return
    if dialect == "postgresql":
        current_scope = db.execute(
            text("SELECT current_setting('ola.human_gate_tenant_id', true)")
        ).scalar_one_or_none()
        if current_scope not in (None, "", tenant_id):
            raise RuntimeError(
                "Human Gate tenant scope cannot change within the same transaction"
            )
        db.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        return
    raise RuntimeError(f"no Human Gate tenant-scope policy for database dialect: {dialect}")

def begin_write_transaction(db, tenant_id=None):
    """Begin a serialized write transaction for the selected backend."""
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        if tenant_id is not None:
            lock_tenant_evidence_chain(db, tenant_id)
        return
    if dialect == "postgresql":
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id is required for a PostgreSQL write transaction")
        lock_tenant_evidence_chain(db, tenant_id)
        return
    raise RuntimeError(f"no atomic write policy for database dialect: {dialect}")


DB_PATH = os.getenv("OLA_EG_DB_PATH", "ola.db")  # legacy SQLite tooling compatibility
DB_URL = database_url_from_env()
if DB_URL.startswith("sqlite:"):
    engine = create_engine(
        DB_URL,
        connect_args={"check_same_thread": False, "timeout": 30},
    )
elif DB_URL.startswith("postgresql+psycopg://"):
    engine = create_engine(DB_URL, pool_pre_ping=True, isolation_level="READ COMMITTED")
else:  # pragma: no cover - guarded by database_url_from_env
    raise RuntimeError("unsupported database URL")

SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base = declarative_base()


def create_postgres_append_only_triggers(connection):
    """Install PostgreSQL evidence immutability triggers using a migration role."""
    schema_lock = tenant_advisory_lock_key("__ola_schema_migration__")
    connection.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": schema_lock},
    )
    connection.exec_driver_sql("""
    CREATE OR REPLACE FUNCTION ola_reject_evidence_mutation()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $ola$
    BEGIN
        RAISE EXCEPTION 'evidence_records is append-only' USING ERRCODE = '55000';
    END;
    $ola$;
    """)
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS evidence_no_update ON evidence_records"
    )
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS evidence_no_delete ON evidence_records"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER evidence_no_update
    BEFORE UPDATE ON evidence_records
    FOR EACH ROW EXECUTE FUNCTION ola_reject_evidence_mutation()
    """)
    connection.exec_driver_sql("""
    CREATE TRIGGER evidence_no_delete
    BEFORE DELETE ON evidence_records
    FOR EACH ROW EXECUTE FUNCTION ola_reject_evidence_mutation()
    """)

    connection.exec_driver_sql("""
    CREATE OR REPLACE FUNCTION ola_reject_human_gate_approval_nonce_mutation()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $ola$
    BEGIN
        RAISE EXCEPTION 'human_gate_approval_nonce_ledger is append-only'
            USING ERRCODE = '55000';
    END;
    $ola$;
    """)
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS human_gate_approval_nonce_no_update ON human_gate_approval_nonce_ledger"
    )
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS human_gate_approval_nonce_no_delete ON human_gate_approval_nonce_ledger"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER human_gate_approval_nonce_no_update
    BEFORE UPDATE ON human_gate_approval_nonce_ledger
    FOR EACH ROW EXECUTE FUNCTION ola_reject_human_gate_approval_nonce_mutation()
    """)
    connection.exec_driver_sql("""
    CREATE TRIGGER human_gate_approval_nonce_no_delete
    BEFORE DELETE ON human_gate_approval_nonce_ledger
    FOR EACH ROW EXECUTE FUNCTION ola_reject_human_gate_approval_nonce_mutation()
    """)

    connection.exec_driver_sql("""
    CREATE OR REPLACE FUNCTION ola_lock_human_gate_membership_mutation()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $ola$
    DECLARE
        target_tenant_id text;
    BEGIN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'human_gate_memberships rows are not deletable; revoke with active = false'
                USING ERRCODE = '55000';
        END IF;
        -- Take the same tenant lock as runtime authorization BEFORE checking
        -- the version. Concurrent owner updates must validate against the
        -- version left by the transaction that held this lock first.
        IF TG_OP = 'UPDATE' THEN
            target_tenant_id := OLD.tenant_id::text;
        ELSE
            target_tenant_id := NEW.tenant_id::text;
        END IF;
        PERFORM pg_advisory_xact_lock(
            hashtextextended('ola:human-gate-membership:v1:' || target_tenant_id, 0)
        );
        IF TG_OP = 'UPDATE' AND NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'human_gate_memberships tenant_id is immutable'
                USING ERRCODE = '55000';
        END IF;
        IF TG_OP = 'UPDATE'
           AND NEW.membership_version IS DISTINCT FROM OLD.membership_version + 1 THEN
            RAISE EXCEPTION 'human_gate_memberships membership_version must advance by exactly one'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END;
    $ola$;
    """)
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS human_gate_membership_tenant_lock ON human_gate_memberships"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER human_gate_membership_tenant_lock
    BEFORE INSERT OR UPDATE OR DELETE ON human_gate_memberships
    FOR EACH ROW EXECUTE FUNCTION ola_lock_human_gate_membership_mutation()
    """)


def create_postgres_human_gate_membership_rls(connection):
    """Enforce tenant isolation for Human Gate memberships at the DB boundary."""
    connection.exec_driver_sql(
        "ALTER TABLE human_gate_memberships ENABLE ROW LEVEL SECURITY"
    )
    connection.exec_driver_sql(
        "ALTER TABLE human_gate_memberships FORCE ROW LEVEL SECURITY"
    )
    connection.exec_driver_sql(
        "DROP POLICY IF EXISTS human_gate_memberships_tenant_isolation ON human_gate_memberships"
    )
    connection.exec_driver_sql("""
        CREATE POLICY human_gate_memberships_tenant_isolation
        ON human_gate_memberships
        FOR ALL
        USING (
            tenant_id::text = current_setting('ola.human_gate_tenant_id', true)
        )
        WITH CHECK (
            tenant_id::text = current_setting('ola.human_gate_tenant_id', true)
        )
    """)


def create_postgres_human_gate_approval_nonce_rls(connection):
    """Enforce tenant isolation for the append-only Human Gate nonce ledger."""
    connection.exec_driver_sql(
        "ALTER TABLE human_gate_approval_nonce_ledger ENABLE ROW LEVEL SECURITY"
    )
    connection.exec_driver_sql(
        "ALTER TABLE human_gate_approval_nonce_ledger FORCE ROW LEVEL SECURITY"
    )
    connection.exec_driver_sql(
        "DROP POLICY IF EXISTS human_gate_approval_nonce_tenant_isolation ON human_gate_approval_nonce_ledger"
    )
    connection.exec_driver_sql("""
        CREATE POLICY human_gate_approval_nonce_tenant_isolation
        ON human_gate_approval_nonce_ledger
        FOR ALL
        USING (
            tenant_id::text = current_setting('ola.human_gate_tenant_id', true)
        )
        WITH CHECK (
            tenant_id::text = current_setting('ola.human_gate_tenant_id', true)
        )
    """)



def install_append_only_triggers(bind=None):
    """Create SQLite triggers; on PostgreSQL verify migration-installed triggers."""
    target = bind or engine
    if target.dialect.name == "sqlite":
        with target.begin() as conn:
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS evidence_no_update
            BEFORE UPDATE ON evidence_records
            BEGIN SELECT RAISE(ABORT, 'evidence_records is append-only'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS evidence_no_delete
            BEFORE DELETE ON evidence_records
            BEGIN SELECT RAISE(ABORT, 'evidence_records is append-only'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS human_gate_approval_nonce_no_update
            BEFORE UPDATE ON human_gate_approval_nonce_ledger
            BEGIN SELECT RAISE(ABORT, 'human_gate_approval_nonce_ledger is append-only'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS human_gate_approval_nonce_no_delete
            BEFORE DELETE ON human_gate_approval_nonce_ledger
            BEGIN SELECT RAISE(ABORT, 'human_gate_approval_nonce_ledger is append-only'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS human_gate_membership_tenant_id_immutable
            BEFORE UPDATE OF tenant_id ON human_gate_memberships
            WHEN NEW.tenant_id != OLD.tenant_id
            BEGIN SELECT RAISE(ABORT, 'human_gate_memberships tenant_id is immutable'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS human_gate_membership_version_monotonic
            BEFORE UPDATE ON human_gate_memberships
            WHEN NEW.membership_version != OLD.membership_version + 1
            BEGIN SELECT RAISE(ABORT, 'human_gate_memberships membership_version must advance by exactly one'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS human_gate_membership_no_delete
            BEFORE DELETE ON human_gate_memberships
            BEGIN SELECT RAISE(ABORT, 'human_gate_memberships rows are not deletable; revoke with active = false'); END;
            """)
            conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS human_gate_membership_version_monotonic
            BEFORE UPDATE ON human_gate_memberships
            WHEN NEW.membership_version != OLD.membership_version + 1
            BEGIN SELECT RAISE(ABORT, 'human_gate_memberships membership_version must advance by exactly one'); END;
            """)
        return
    if target.dialect.name == "postgresql":
        verify_postgres_schema(target)
        return
    raise RuntimeError(f"no append-only trigger policy for database dialect: {target.dialect.name}")


def verify_postgres_schema(bind, *, enforce_runtime_privileges=True):
    """Fail closed unless the migrated schema and immutable evidence controls are present."""
    required_columns = {
        "tenants": {"id", "name"},
        "api_keys": {"id", "tenant_id", "key_hash", "role"},
        "evidence_records": {
            "id", "tenant_id", "seq", "record_type", "payload_json",
            "prev_hash", "record_hash",
        },
        "stripe_events": {"id", "event_id", "status", "run_id", "task", "result_json"},
        "checkout_orders": {
            "id", "tenant_id", "idempotency_key_hash", "request_hash", "task", "status",
            "created_at", "stripe_session_id", "checkout_url", "payment_event_id",
            "payment_result_json",
        },
        "checkout_order_controls": {
            "id", "order_id", "tenant_id", "requester_id", "status",
            "payment_evidence_id", "approver_id", "approval_reason", "approved_tip_hash",
            "approval_record_hash", "signed_approval_envelope_json", "created_at", "approved_at",
        },
        "checkout_execution_jobs": {
            "id", "tenant_id", "order_id", "approval_record_hash", "task", "status",
            "attempt_count", "claim_token", "started_at", "finished_at", "run_id",
            "result_json", "error_code", "created_at",
        },
        "checkout_report_reviews": {
            "id", "order_id", "tenant_id", "reviewer_id", "status", "report_sha256",
            "reviewed_tip_hash", "reason", "approval_evidence_id", "reviewed_at",
            "delivery_evidence_id", "delivered_at",
        },
        "human_gate_memberships": {
            "id", "tenant_id", "issuer", "subject_fingerprint", "fingerprint_key_id",
            "role", "membership_version", "active", "revoked_at", "created_at",
        },
        "human_gate_approval_nonce_ledger": {
            "id", "tenant_id", "approval_id", "nonce", "operation_id", "action",
            "resource_type", "resource_id", "envelope_sha256", "consumed_at",
        },
        "ola_schema_migrations": {"version", "description", "applied_at"},
    }
    inspector = inspect(bind)
    missing = sorted(name for name in required_columns if not inspector.has_table(name))
    if missing:
        raise RuntimeError("PostgreSQL schema is not migrated; missing tables: " + ", ".join(missing))
    for table_name, expected in required_columns.items():
        actual = {column["name"] for column in inspector.get_columns(table_name)}
        absent = sorted(expected - actual)
        if absent:
            raise RuntimeError(
                f"PostgreSQL table {table_name} is missing required columns: " + ", ".join(absent)
            )

    expected_unique_constraints = {
        "api_keys": {("key_hash",)},
        "evidence_records": {("tenant_id", "seq")},
        "stripe_events": {("event_id",)},
        "checkout_orders": {
            ("tenant_id", "idempotency_key_hash"),
            ("stripe_session_id",),
            ("payment_event_id",),
        },
        "checkout_order_controls": {("order_id",)},
        "checkout_execution_jobs": {("order_id",)},
        "human_gate_memberships": {
            ("tenant_id", "issuer", "fingerprint_key_id", "subject_fingerprint"),
        },
        "human_gate_approval_nonce_ledger": {
            ("tenant_id", "nonce"),
            ("tenant_id", "approval_id"),
        },
    }
    for table_name, expected in expected_unique_constraints.items():
        actual = {
            tuple(item.get("column_names") or ())
            for item in inspector.get_unique_constraints(table_name)
        }
        # SQLAlchemy models some single-column unique fields as unique indexes.
        actual.update(
            tuple(item.get("column_names") or ())
            for item in inspector.get_indexes(table_name)
            if item.get("unique")
        )
        if not expected.issubset(actual):
            raise RuntimeError(f"PostgreSQL table {table_name} is missing required unique constraints/indexes")

    with bind.connect() as conn:
        applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_paid_order_report_review_v3"}).first()
        membership_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_membership_v1"}).first()
        approval_nonce_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_approval_nonce_v1"}).first()
        membership_lock_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_membership_lock_v1"}).first()
        membership_version_guard_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_membership_version_guard_v1"}).first()
        membership_no_delete_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_membership_no_delete_v1"}).first()
        signed_approval_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_signed_human_gate_approval_v1"}).first()
        membership_rls_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_membership_rls_v1"}).first()
        approval_nonce_rls_migration = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_human_gate_approval_nonce_rls_v1"}).first()
        membership_rls = conn.execute(text("""
            SELECT c.relrowsecurity,
                   c.relforcerowsecurity,
                   pg_get_userbyid(c.relowner) AS table_owner,
                   r.rolname AS current_role,
                   r.rolsuper,
                   r.rolbypassrls,
                   p.polname,
                   p.polcmd,
                   pg_get_expr(p.polqual, p.polrelid) AS using_expression,
                   pg_get_expr(p.polwithcheck, p.polrelid) AS check_expression,
                   (SELECT count(*) FROM pg_policy AS all_policies
                    WHERE all_policies.polrelid = c.oid) AS policy_count
            FROM pg_class AS c
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            JOIN pg_roles AS r ON r.rolname = current_user
            LEFT JOIN pg_policy AS p
              ON p.polrelid = c.oid
             AND p.polname = 'human_gate_memberships_tenant_isolation'
            WHERE c.relname = 'human_gate_memberships'
              AND n.nspname = current_schema()
        """)).one_or_none()

        approval_nonce_rls = conn.execute(text("""
            SELECT c.relrowsecurity,
                   c.relforcerowsecurity,
                   pg_get_userbyid(c.relowner) AS table_owner,
                   r.rolname AS current_role,
                   r.rolsuper,
                   r.rolbypassrls,
                   p.polname,
                   p.polcmd,
                   pg_get_expr(p.polqual, p.polrelid) AS using_expression,
                   pg_get_expr(p.polwithcheck, p.polrelid) AS check_expression,
                   (SELECT count(*) FROM pg_policy AS all_policies
                    WHERE all_policies.polrelid = c.oid) AS policy_count
            FROM pg_class AS c
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            JOIN pg_roles AS r ON r.rolname = current_user
            LEFT JOIN pg_policy AS p
              ON p.polrelid = c.oid
             AND p.polname = 'human_gate_approval_nonce_tenant_isolation'
            WHERE c.relname = 'human_gate_approval_nonce_ledger'
              AND n.nspname = current_schema()
        """)).one_or_none()

        trigger_rows = conn.execute(text("""
            SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid), p.proname,
                   pg_get_functiondef(p.oid)
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            WHERE c.relname IN ('evidence_records', 'human_gate_approval_nonce_ledger', 'human_gate_memberships')
              AND n.nspname = current_schema()
              AND NOT t.tgisinternal
        """)).all()
        if enforce_runtime_privileges:
            evidence_privileges = conn.execute(text("""
                SELECT has_table_privilege(current_user, 'evidence_records', 'UPDATE'),
                       has_table_privilege(current_user, 'evidence_records', 'DELETE'),
                       has_table_privilege(current_user, 'evidence_records', 'TRUNCATE')
            """)).one()
            membership_privileges = conn.execute(text("""
                SELECT has_table_privilege(current_user, 'human_gate_memberships', 'SELECT'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'INSERT'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'UPDATE'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'DELETE'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'TRUNCATE')
            """)).one()
            approval_nonce_privileges = conn.execute(text("""
                SELECT has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'SELECT'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'INSERT'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'UPDATE'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'DELETE'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'TRUNCATE')
            """)).one()
        else:
            evidence_privileges = (False, False, False)
            membership_privileges = (True, False, False, False, False)
            approval_nonce_privileges = (True, True, False, False, False)
    if applied is None:
        raise RuntimeError("PostgreSQL schema migration version is missing")
    if membership_migration is None:
        raise RuntimeError("PostgreSQL Human Gate membership migration version is missing")
    if approval_nonce_migration is None:
        raise RuntimeError("PostgreSQL Human Gate approval nonce migration version is missing")
    if membership_lock_migration is None:
        raise RuntimeError("PostgreSQL Human Gate membership serialization migration version is missing")
    if membership_version_guard_migration is None:
        raise RuntimeError("PostgreSQL Human Gate membership-version guard migration is missing")
    if membership_no_delete_migration is None:
        raise RuntimeError("PostgreSQL Human Gate membership no-delete migration is missing")
    if signed_approval_migration is None:
        raise RuntimeError("PostgreSQL signed Human Gate approval migration version is missing")
    if membership_rls_migration is None:
        raise RuntimeError("PostgreSQL Human Gate membership RLS migration version is missing")
    if approval_nonce_rls_migration is None:
        raise RuntimeError("PostgreSQL Human Gate approval nonce RLS migration version is missing")
    if membership_rls is None:
        raise RuntimeError("PostgreSQL Human Gate membership RLS table is missing")
    if not membership_rls.relrowsecurity or not membership_rls.relforcerowsecurity:
        raise RuntimeError("PostgreSQL Human Gate membership RLS must be enabled and forced")
    if approval_nonce_rls is None:
        raise RuntimeError("PostgreSQL Human Gate approval nonce ledger RLS table is missing")
    if not approval_nonce_rls.relrowsecurity or not approval_nonce_rls.relforcerowsecurity:
        raise RuntimeError("PostgreSQL Human Gate approval nonce ledger RLS must be enabled and forced")
    def normalize_rls_expression(value):
        # pg_get_expr adds wrapping parentheses around the whole predicate and
        # explicit casts to varchar/text operands. Strip only outer wrappers;
        # preserve function-call parentheses so the predicate is compared exactly.
        compact = re.sub(r"\s+", "", (value or "").lower())
        while compact.startswith("(") and compact.endswith(")"):
            depth = 0
            wraps_expression = True
            for index, character in enumerate(compact):
                if character == "(":
                    depth += 1
                elif character == ")":
                    depth -= 1
                    if depth == 0 and index != len(compact) - 1:
                        wraps_expression = False
                        break
            if not wraps_expression or depth != 0:
                break
            compact = compact[1:-1]
        compact = compact.replace("(tenant_id)::text", "tenant_id::text")
        return compact.replace("'ola.human_gate_tenant_id'::text", "'ola.human_gate_tenant_id'")

    expected_rls_expression = (
        "tenant_id::text=current_setting('ola.human_gate_tenant_id',true)"
    )
    if (
        membership_rls.polname != "human_gate_memberships_tenant_isolation"
        or membership_rls.polcmd != "*"
        or membership_rls.policy_count != 1
        or normalize_rls_expression(membership_rls.using_expression) != expected_rls_expression
        or normalize_rls_expression(membership_rls.check_expression) != expected_rls_expression
    ):
        raise RuntimeError(
            "PostgreSQL Human Gate membership RLS policy is missing, duplicated or semantically invalid"
        )
    if enforce_runtime_privileges and (
        membership_rls.table_owner == membership_rls.current_role
        or membership_rls.rolsuper
        or membership_rls.rolbypassrls
    ):
        raise RuntimeError(
            "PostgreSQL Human Gate membership runtime role must not own the table or bypass RLS"
        )

    if (
        approval_nonce_rls.polname != "human_gate_approval_nonce_tenant_isolation"
        or approval_nonce_rls.polcmd != "*"
        or approval_nonce_rls.policy_count != 1
        or normalize_rls_expression(approval_nonce_rls.using_expression) != expected_rls_expression
        or normalize_rls_expression(approval_nonce_rls.check_expression) != expected_rls_expression
    ):
        raise RuntimeError(
            "PostgreSQL Human Gate approval nonce ledger RLS policy is missing, duplicated or semantically invalid"
        )
    if enforce_runtime_privileges and (
        approval_nonce_rls.table_owner == approval_nonce_rls.current_role
        or approval_nonce_rls.rolsuper
        or approval_nonce_rls.rolbypassrls
    ):
        raise RuntimeError(
            "PostgreSQL Human Gate approval nonce ledger runtime role must not own the table or bypass RLS"
        )

    if enforce_runtime_privileges and any(evidence_privileges):
        raise RuntimeError("PostgreSQL runtime role must not have UPDATE, DELETE or TRUNCATE on evidence_records")
    if enforce_runtime_privileges and (
        not membership_privileges[0] or any(membership_privileges[1:])
    ):
        raise RuntimeError(
            "PostgreSQL Human Gate membership table must be read-only (SELECT only) for runtime role"
        )
    if enforce_runtime_privileges and (
        not approval_nonce_privileges[0]
        or not approval_nonce_privileges[1]
        or any(approval_nonce_privileges[2:])
    ):
        raise RuntimeError(
            "PostgreSQL Human Gate approval nonce ledger requires SELECT/INSERT only for runtime role"
        )
    definitions = {
        (row[0], row[1]): (row[2], row[3], row[4])
        for row in trigger_rows
    }
    expected_triggers = {
        ("evidence_records", "evidence_no_update"): (
            "BEFORE UPDATE", "ola_reject_evidence_mutation",
            "RAISE EXCEPTION 'EVIDENCE_RECORDS IS APPEND-ONLY'",
        ),
        ("evidence_records", "evidence_no_delete"): (
            "BEFORE DELETE", "ola_reject_evidence_mutation",
            "RAISE EXCEPTION 'EVIDENCE_RECORDS IS APPEND-ONLY'",
        ),
        ("human_gate_approval_nonce_ledger", "human_gate_approval_nonce_no_update"): (
            "BEFORE UPDATE", "ola_reject_human_gate_approval_nonce_mutation",
            "RAISE EXCEPTION 'HUMAN_GATE_APPROVAL_NONCE_LEDGER IS APPEND-ONLY'",
        ),
        ("human_gate_approval_nonce_ledger", "human_gate_approval_nonce_no_delete"): (
            "BEFORE DELETE", "ola_reject_human_gate_approval_nonce_mutation",
            "RAISE EXCEPTION 'HUMAN_GATE_APPROVAL_NONCE_LEDGER IS APPEND-ONLY'",
        ),
        ("human_gate_memberships", "human_gate_membership_tenant_lock"): (
            "BEFORE INSERT OR UPDATE OR DELETE", "ola_lock_human_gate_membership_mutation",
            "PG_ADVISORY_XACT_LOCK",
        ),
    }
    for key, (action, expected_function, expected_message) in expected_triggers.items():
        trigger_def, function_name, function_def = definitions.get(key, ("", "", ""))
        normalized_trigger = re.sub(r"\s+", " ", trigger_def).upper()
        normalized_function = re.sub(r"\s+", " ", function_def).upper()
        is_membership_lock = key == ("human_gate_memberships", "human_gate_membership_tenant_lock")
        membership_trigger_ok = (
            "BEFORE" in normalized_trigger
            and all(event in normalized_trigger for event in ("INSERT", "UPDATE", "DELETE"))
        )
        action_ok = membership_trigger_ok if is_membership_lock else action in normalized_trigger
        if (
            not action_ok
            or function_name != expected_function
            or expected_message not in normalized_function
            or (
                not is_membership_lock
                and "USING ERRCODE = '55000'" not in normalized_function
            )
            or (
                is_membership_lock
                and "'OLA:HUMAN-GATE-MEMBERSHIP:V1:'" not in normalized_function
            )
            or (
                is_membership_lock
                and "NEW.TENANT_ID IS DISTINCT FROM OLD.TENANT_ID" not in normalized_function
            )
            or (
                is_membership_lock
                and "NEW.MEMBERSHIP_VERSION IS DISTINCT FROM OLD.MEMBERSHIP_VERSION + 1" not in normalized_function
            )
            or (
                is_membership_lock
                and "HUMAN_GATE_MEMBERSHIPS ROWS ARE NOT DELETABLE" not in normalized_function
            )
            or (
                is_membership_lock
                and (
                    normalized_function.find("PG_ADVISORY_XACT_LOCK")
                    > normalized_function.find("NEW.MEMBERSHIP_VERSION IS DISTINCT FROM OLD.MEMBERSHIP_VERSION + 1")
                )
            )
        ):
            raise RuntimeError(
                f"PostgreSQL append-only trigger definition is invalid for {key[0]}.{key[1]}"
            )


def _migrate_sqlite_private_order_tasks(bind):
    """Move legacy task copies from StripeEvent into the private OLA order row."""
    inspector = inspect(bind)
    order_columns = {column["name"] for column in inspector.get_columns("checkout_orders")}
    api_key_columns = {column["name"] for column in inspector.get_columns("api_keys")}
    control_columns = {
        column["name"] for column in inspector.get_columns("checkout_order_controls")
    }
    with bind.begin() as conn:
        if "task" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN task TEXT")
        if "role" not in api_key_columns:
            conn.exec_driver_sql("ALTER TABLE api_keys ADD COLUMN role VARCHAR(32) NOT NULL DEFAULT 'tenant'")
        if "signed_approval_envelope_json" not in control_columns:
            conn.exec_driver_sql(
                "ALTER TABLE checkout_order_controls ADD COLUMN signed_approval_envelope_json TEXT"
            )
        conn.exec_driver_sql("""
            UPDATE checkout_orders
            SET task = (
                SELECT stripe_events.task FROM stripe_events
                WHERE stripe_events.event_id = checkout_orders.payment_event_id
                LIMIT 1
            )
            WHERE task IS NULL AND payment_event_id IS NOT NULL
              AND EXISTS (SELECT 1 FROM stripe_events
                          WHERE stripe_events.event_id = checkout_orders.payment_event_id
                            AND stripe_events.task IS NOT NULL)
        """)
        conn.exec_driver_sql("UPDATE stripe_events SET task = NULL WHERE task IS NOT NULL")


def prepare_runtime_schema():
    """Prepare SQLite locally; PostgreSQL is migrated out-of-band and only verified at runtime."""
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(bind=engine)
        _migrate_sqlite_private_order_tasks(engine)
        install_append_only_triggers(engine)
        return
    if engine.dialect.name == "postgresql":
        verify_postgres_schema(engine)
        return
    raise RuntimeError(f"unsupported runtime database dialect: {engine.dialect.name}")


def migrate_postgres_schema(target_engine):
    """Apply the additive ORM baseline and append-only triggers with a migration role."""
    if target_engine.dialect.name != "postgresql":
        raise RuntimeError("PostgreSQL migration URL is required")
    # Register all ORM tables before create_all.
    from . import models  # noqa: F401

    with target_engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS ola_schema_migrations (
                version VARCHAR(100) PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """))
        Base.metadata.create_all(bind=conn)
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS task TEXT"))
        conn.execute(text("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS role VARCHAR(32) NOT NULL DEFAULT 'tenant'"))
        conn.execute(text(
            "ALTER TABLE checkout_order_controls ADD COLUMN IF NOT EXISTS signed_approval_envelope_json TEXT"
        ))
        conn.execute(text("""
            UPDATE checkout_orders AS orders
            SET task = events.task
            FROM stripe_events AS events
            WHERE orders.payment_event_id = events.event_id
              AND orders.task IS NULL AND events.task IS NOT NULL
        """))
        conn.execute(text("UPDATE stripe_events SET task = NULL WHERE task IS NOT NULL"))
        create_postgres_append_only_triggers(conn)
        create_postgres_human_gate_membership_rls(conn)
        create_postgres_human_gate_approval_nonce_rls(conn)
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_paid_order_outbox_v1",
            "description": "Additive ORM baseline plus evidence append-only triggers",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_paid_order_privacy_v2",
            "description": "Store paid order request task only in OLA; clear task text from Stripe event mirror",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_paid_order_report_review_v3",
            "description": "Add order-bound independent report review and authenticated customer delivery records",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_membership_v1",
            "description": "Add read-only OLA-owned OIDC subject-to-principal membership registry",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_membership_rls_v1",
            "description": "Force transaction-scoped tenant isolation for Human Gate membership reads and writes",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_approval_nonce_rls_v1",
            "description": "Force tenant isolation for Human Gate approval nonce reads and writes",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_approval_nonce_v1",
            "description": "Add append-only PostgreSQL ledger for one-time signed Human Gate approval nonce consumption",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_membership_lock_v1",
            "description": "Serialize OLA-owned tenant membership changes with signed approval authorization reads",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_membership_version_guard_v1",
            "description": "Require monotonically increasing membership versions on every tenant membership update",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_membership_no_delete_v1",
            "description": "Prevent membership deletion from resurrecting an old principal and signed approval version",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_signed_human_gate_approval_v1",
            "description": "Persist immutable Signed Approval v1 envelope on each paid-order Human Gate control",
        })
    verify_postgres_schema(target_engine, enforce_runtime_privileges=False)


def append_evidence_atomic(tenant_id, record_type, payload, *, producer_id="ola_runtime", deduplicate=False):
    """Serialize a tenant append and persist V4 inside the locked transaction.

    SQLite uses BEGIN IMMEDIATE; PostgreSQL uses a transaction-scoped
    advisory lock keyed by tenant. V4 append verifies the existing chain before
    allocating a sequence. The unique (tenant_id, seq) constraint remains the
    final concurrency guard.
    """
    from .evidence_writer import append_evidence_v4_locked

    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        result = append_evidence_v4_locked(
            db, tenant_id, record_type, payload,
            producer_id=producer_id, deduplicate=deduplicate,
        )
        if result.get("deduplicated"):
            db.rollback()
            return {
                "id": result["id"],
                "tenant_id": tenant_id,
                "seq": result["seq"],
                "record_hash": result["record_hash"],
            }
        db.commit()
        return {
            "id": result["id"],
            "tenant_id": tenant_id,
            "seq": result["seq"],
            "record_hash": result["record_hash"],
        }
