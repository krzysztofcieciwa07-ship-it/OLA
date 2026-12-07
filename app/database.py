import hashlib
import os
import re
import uuid

from sqlalchemy import BigInteger, Boolean, Integer, String, create_engine, event, inspect, select, text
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


def _enable_sqlite_recursive_triggers(dbapi_connection, _connection_record, _connection_proxy):
    """Make REPLACE conflict handling honor append-only DELETE triggers on every checkout."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA recursive_triggers = ON")
    finally:
        cursor.close()


DB_PATH = os.getenv("OLA_EG_DB_PATH", "ola.db")  # legacy SQLite tooling compatibility
DB_URL = database_url_from_env()
if DB_URL.startswith("sqlite:"):
    engine = create_engine(
        DB_URL,
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    event.listen(engine, "checkout", _enable_sqlite_recursive_triggers)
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
    CREATE TABLE IF NOT EXISTS ola_evidence_chain_modes (
        tenant_id VARCHAR(36) PRIMARY KEY,
        last_seq INTEGER NOT NULL,
        v5_activated BOOLEAN NOT NULL DEFAULT FALSE
    )
    """)
    schema = connection.exec_driver_sql("SELECT current_schema()").scalar_one()
    if not schema:
        raise RuntimeError("current PostgreSQL schema is unavailable for V5 downgrade guard")
    quoted_schema = connection.dialect.identifier_preparer.quote_schema(schema)
    connection.exec_driver_sql(f"""
    CREATE OR REPLACE FUNCTION ola_reject_evidence_version_downgrade()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog
    AS $ola$
    DECLARE
        new_payload JSONB;
        new_is_v5 BOOLEAN;
        tenant_last_seq INTEGER;
        tenant_v5_activated BOOLEAN;
    BEGIN
        new_payload := NEW.payload_json::jsonb;
        new_is_v5 := COALESCE(
            (new_payload ? '__ola_evidence_v5__')
            AND NOT (new_payload ? '__ola_evidence_v4__')
            AND NOT (new_payload ? '__ola_evidence_v2__')
            AND CASE
                WHEN jsonb_typeof(new_payload -> '__ola_evidence_v5__') = 'object'
                THEN (SELECT COUNT(*) FROM jsonb_object_keys(new_payload -> '__ola_evidence_v5__')) = 4
                ELSE FALSE
            END
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'version') = 'number'
            AND new_payload -> '__ola_evidence_v5__' ->> 'version' = '5'
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'key_id') = 'string'
            AND length(new_payload -> '__ola_evidence_v5__' ->> 'key_id') BETWEEN 1 AND 128
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'record_type') = 'string'
            AND new_payload -> '__ola_evidence_v5__' ->> 'record_type' = NEW.record_type
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'producer') = 'string'
            AND new_payload -> '__ola_evidence_v5__' ->> 'producer' IN ('ola_runtime', 'tenant_api'),
            FALSE
        );
        INSERT INTO {quoted_schema}.ola_evidence_chain_modes (tenant_id, last_seq, v5_activated)
        VALUES (
            NEW.tenant_id,
            COALESCE((
                SELECT MAX(seq) FROM {quoted_schema}.evidence_records WHERE tenant_id = NEW.tenant_id
            ), -1),
            EXISTS(
                SELECT 1 FROM {quoted_schema}.evidence_records
                WHERE tenant_id = NEW.tenant_id
                  AND payload_json::jsonb ? '__ola_evidence_v5__'
                  AND NOT (payload_json::jsonb ? '__ola_evidence_v4__')
                  AND NOT (payload_json::jsonb ? '__ola_evidence_v2__')
                  AND CASE
                      WHEN jsonb_typeof(payload_json::jsonb -> '__ola_evidence_v5__') = 'object'
                      THEN (SELECT COUNT(*) FROM jsonb_object_keys(payload_json::jsonb -> '__ola_evidence_v5__')) = 4
                      ELSE FALSE
                  END
                  AND jsonb_typeof(payload_json::jsonb -> '__ola_evidence_v5__' -> 'version') = 'number'
                  AND payload_json::jsonb -> '__ola_evidence_v5__' ->> 'version' = '5'
                  AND jsonb_typeof(payload_json::jsonb -> '__ola_evidence_v5__' -> 'key_id') = 'string'
                  AND length(payload_json::jsonb -> '__ola_evidence_v5__' ->> 'key_id') BETWEEN 1 AND 128
                  AND jsonb_typeof(payload_json::jsonb -> '__ola_evidence_v5__' -> 'record_type') = 'string'
                  AND payload_json::jsonb -> '__ola_evidence_v5__' ->> 'record_type' = record_type
                  AND jsonb_typeof(payload_json::jsonb -> '__ola_evidence_v5__' -> 'producer') = 'string'
                  AND payload_json::jsonb -> '__ola_evidence_v5__' ->> 'producer' IN ('ola_runtime', 'tenant_api')
            )
        )
        ON CONFLICT (tenant_id) DO NOTHING;

        SELECT mode.last_seq, mode.v5_activated
        INTO tenant_last_seq, tenant_v5_activated
        FROM {quoted_schema}.ola_evidence_chain_modes AS mode
        WHERE mode.tenant_id = NEW.tenant_id
        FOR UPDATE;

        IF NEW.seq <> tenant_last_seq + 1 THEN
            RAISE EXCEPTION 'evidence sequence discontinuity blocked by database'
                USING ERRCODE = '55000';
        END IF;

        IF tenant_v5_activated AND NOT new_is_v5 THEN
            RAISE EXCEPTION 'evidence version downgrade blocked after V5'
                USING ERRCODE = '55000';
        END IF;

        RETURN NEW;
    END;
    $ola$;
    """)
    connection.exec_driver_sql(
        "REVOKE ALL ON TABLE ola_evidence_chain_modes FROM PUBLIC"
    )
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS evidence_no_v5_downgrade ON evidence_records"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER evidence_no_v5_downgrade
    BEFORE INSERT ON evidence_records
    FOR EACH ROW EXECUTE FUNCTION ola_reject_evidence_version_downgrade()
    """)
    connection.exec_driver_sql(f"""
    CREATE OR REPLACE FUNCTION ola_advance_evidence_chain_mode()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog
    AS $ola$
    DECLARE
        new_payload JSONB;
        new_is_v5 BOOLEAN;
    BEGIN
        new_payload := NEW.payload_json::jsonb;
        new_is_v5 := COALESCE(
            (new_payload ? '__ola_evidence_v5__')
            AND NOT (new_payload ? '__ola_evidence_v4__')
            AND NOT (new_payload ? '__ola_evidence_v2__')
            AND CASE
                WHEN jsonb_typeof(new_payload -> '__ola_evidence_v5__') = 'object'
                THEN (SELECT COUNT(*) FROM jsonb_object_keys(new_payload -> '__ola_evidence_v5__')) = 4
                ELSE FALSE
            END
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'version') = 'number'
            AND new_payload -> '__ola_evidence_v5__' ->> 'version' = '5'
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'key_id') = 'string'
            AND length(new_payload -> '__ola_evidence_v5__' ->> 'key_id') BETWEEN 1 AND 128
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'record_type') = 'string'
            AND new_payload -> '__ola_evidence_v5__' ->> 'record_type' = NEW.record_type
            AND jsonb_typeof(new_payload -> '__ola_evidence_v5__' -> 'producer') = 'string'
            AND new_payload -> '__ola_evidence_v5__' ->> 'producer' IN ('ola_runtime', 'tenant_api'),
            FALSE
        );

        UPDATE {quoted_schema}.ola_evidence_chain_modes
        SET last_seq = NEW.seq,
            v5_activated = (v5_activated OR new_is_v5)
        WHERE tenant_id = NEW.tenant_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'evidence chain mode state missing after accepted insert'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END;
    $ola$;
    """)
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS evidence_advance_v5_chain_mode ON evidence_records"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER evidence_advance_v5_chain_mode
    AFTER INSERT ON evidence_records
    FOR EACH ROW EXECUTE FUNCTION ola_advance_evidence_chain_mode()
    """)


_SQLITE_CHAIN_MODE_TABLE_SQL = """
CREATE TABLE ola_evidence_chain_modes (
    tenant_id VARCHAR(36) NOT NULL PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    v5_activated INTEGER NOT NULL DEFAULT 0 CHECK (v5_activated IN (0, 1))
)
"""

_SQLITE_EVIDENCE_NO_UPDATE_SQL = """
CREATE TRIGGER evidence_no_update
BEFORE UPDATE ON evidence_records
BEGIN SELECT RAISE(ABORT, 'evidence_records is append-only'); END
"""

_SQLITE_EVIDENCE_NO_DELETE_SQL = """
CREATE TRIGGER evidence_no_delete
BEFORE DELETE ON evidence_records
BEGIN SELECT RAISE(ABORT, 'evidence_records is append-only'); END
"""

_SQLITE_EVIDENCE_NO_V5_DOWNGRADE_SQL = """
CREATE TRIGGER evidence_no_v5_downgrade
BEFORE INSERT ON evidence_records
BEGIN
    INSERT OR IGNORE INTO ola_evidence_chain_modes (tenant_id, last_seq, v5_activated)
    VALUES (
        NEW.tenant_id,
        COALESCE((
            SELECT MAX(seq) FROM evidence_records WHERE tenant_id = NEW.tenant_id
        ), -1),
        CASE WHEN EXISTS (
            SELECT 1 FROM evidence_records
            WHERE tenant_id = NEW.tenant_id
AND json_type(payload_json, '$.__ola_evidence_v5__') = 'object'
              AND (SELECT COUNT(*) FROM json_each(payload_json, '$.__ola_evidence_v5__')) = 4
              AND json_type(payload_json, '$.__ola_evidence_v5__.version') = 'integer'
              AND json_extract(payload_json, '$.__ola_evidence_v5__.version') = 5
              AND json_type(payload_json, '$.__ola_evidence_v5__.key_id') = 'text'
              AND length(json_extract(payload_json, '$.__ola_evidence_v5__.key_id')) BETWEEN 1 AND 128
              AND json_type(payload_json, '$.__ola_evidence_v5__.record_type') = 'text'
              AND json_extract(payload_json, '$.__ola_evidence_v5__.record_type') = record_type
              AND json_type(payload_json, '$.__ola_evidence_v5__.producer') = 'text'
              AND json_extract(payload_json, '$.__ola_evidence_v5__.producer') IN ('ola_runtime', 'tenant_api')
              AND json_type(payload_json, '$.__ola_evidence_v4__') IS NULL
              AND json_type(payload_json, '$.__ola_evidence_v2__') IS NULL
        ) THEN 1 ELSE 0 END
    );
    SELECT CASE
        WHEN NEW.seq <> (
            SELECT last_seq + 1 FROM ola_evidence_chain_modes
            WHERE tenant_id = NEW.tenant_id
        )
        THEN RAISE(ABORT, 'evidence sequence discontinuity blocked by database')
    END;
    SELECT CASE
        WHEN (
            SELECT v5_activated FROM ola_evidence_chain_modes
            WHERE tenant_id = NEW.tenant_id
        ) = 1
        AND NOT (
json_type(NEW.payload_json, '$.__ola_evidence_v5__') = 'object'
            AND (SELECT COUNT(*) FROM json_each(NEW.payload_json, '$.__ola_evidence_v5__')) = 4
            AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.version') = 'integer'
            AND json_extract(NEW.payload_json, '$.__ola_evidence_v5__.version') = 5
            AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.key_id') = 'text'
            AND length(json_extract(NEW.payload_json, '$.__ola_evidence_v5__.key_id')) BETWEEN 1 AND 128
            AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.record_type') = 'text'
            AND json_extract(NEW.payload_json, '$.__ola_evidence_v5__.record_type') = NEW.record_type
            AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.producer') = 'text'
            AND json_extract(NEW.payload_json, '$.__ola_evidence_v5__.producer') IN ('ola_runtime', 'tenant_api')
            AND json_type(NEW.payload_json, '$.__ola_evidence_v4__') IS NULL
            AND json_type(NEW.payload_json, '$.__ola_evidence_v2__') IS NULL
        )
        THEN RAISE(ABORT, 'evidence version downgrade blocked after V5')
    END;
END
"""


_SQLITE_EVIDENCE_ADVANCE_V5_CHAIN_MODE_SQL = """
CREATE TRIGGER evidence_advance_v5_chain_mode
AFTER INSERT ON evidence_records
BEGIN
    UPDATE ola_evidence_chain_modes
    SET last_seq = NEW.seq,
        v5_activated = CASE
            WHEN (
                json_type(NEW.payload_json, '$.__ola_evidence_v5__') = 'object'
                AND (SELECT COUNT(*) FROM json_each(NEW.payload_json, '$.__ola_evidence_v5__')) = 4
                AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.version') = 'integer'
                AND json_extract(NEW.payload_json, '$.__ola_evidence_v5__.version') = 5
                AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.key_id') = 'text'
                AND length(json_extract(NEW.payload_json, '$.__ola_evidence_v5__.key_id')) BETWEEN 1 AND 128
                AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.record_type') = 'text'
                AND json_extract(NEW.payload_json, '$.__ola_evidence_v5__.record_type') = NEW.record_type
                AND json_type(NEW.payload_json, '$.__ola_evidence_v5__.producer') = 'text'
                AND json_extract(NEW.payload_json, '$.__ola_evidence_v5__.producer') IN ('ola_runtime', 'tenant_api')
                AND json_type(NEW.payload_json, '$.__ola_evidence_v4__') IS NULL
                AND json_type(NEW.payload_json, '$.__ola_evidence_v2__') IS NULL
            ) THEN 1
            ELSE v5_activated
        END
    WHERE tenant_id = NEW.tenant_id;
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM ola_evidence_chain_modes
            WHERE tenant_id = NEW.tenant_id AND last_seq = NEW.seq
        )
        THEN RAISE(ABORT, 'evidence chain mode state missing after accepted insert')
    END;
END
"""

def _normalized_sql_definition(value):
    return re.sub(r"\s+", " ", (value or "").strip().rstrip(";")).casefold()


def verify_sqlite_evidence_guards(bind):
    """Fail closed if SQLite's V5 state table or trigger definitions drift."""
    if bind.dialect.name != "sqlite":
        raise RuntimeError("SQLite evidence guard verification requires SQLite")

    inspector = inspect(bind)
    if not inspector.has_table("evidence_records"):
        raise RuntimeError("SQLite evidence_records table is missing")
    if not inspector.has_table("ola_evidence_chain_modes"):
        raise RuntimeError("SQLite V5 chain mode table is missing")

    columns = {
        column["name"]: column
        for column in inspector.get_columns("ola_evidence_chain_modes")
    }
    expected_types = {
        "tenant_id": String,
        "last_seq": Integer,
        "v5_activated": Integer,
    }
    for column_name, expected_type in expected_types.items():
        column = columns.get(column_name)
        if (
            column is None
            or not isinstance(column["type"], expected_type)
            or column["nullable"]
        ):
            raise RuntimeError(
                f"SQLite ola_evidence_chain_modes.{column_name} has an invalid type or nullable contract"
            )
    if getattr(columns["tenant_id"]["type"], "length", None) != 36:
        raise RuntimeError("SQLite ola_evidence_chain_modes.tenant_id must be VARCHAR(36)")
    if tuple(inspector.get_pk_constraint("ola_evidence_chain_modes").get("constrained_columns") or ()) != ("tenant_id",):
        raise RuntimeError("SQLite ola_evidence_chain_modes primary key is invalid")

    expected_table_sql = _normalized_sql_definition(_SQLITE_CHAIN_MODE_TABLE_SQL)
    expected_triggers = {
        "evidence_no_update": _SQLITE_EVIDENCE_NO_UPDATE_SQL,
        "evidence_no_delete": _SQLITE_EVIDENCE_NO_DELETE_SQL,
        "evidence_no_v5_downgrade": _SQLITE_EVIDENCE_NO_V5_DOWNGRADE_SQL,
        "evidence_advance_v5_chain_mode": _SQLITE_EVIDENCE_ADVANCE_V5_CHAIN_MODE_SQL,
    }
    with bind.connect() as connection:
        recursive_triggers = connection.exec_driver_sql("PRAGMA recursive_triggers").scalar_one()
        if recursive_triggers != 1:
            raise RuntimeError("SQLite recursive_triggers must be enabled for append-only evidence")
        actual_table_sql = connection.execute(
            text("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = :name"),
            {"name": "ola_evidence_chain_modes"},
        ).scalar_one_or_none()
        if _normalized_sql_definition(actual_table_sql) != expected_table_sql:
            raise RuntimeError("SQLite ola_evidence_chain_modes DDL does not match the V5 contract")

        actual_triggers = {
            row[0]: row[1]
            for row in connection.execute(text("""
                SELECT name, sql FROM sqlite_master
                WHERE type = 'trigger' AND tbl_name = 'evidence_records'
            """)).all()
        }
    for name, expected_sql in expected_triggers.items():
        if _normalized_sql_definition(actual_triggers.get(name)) != _normalized_sql_definition(expected_sql):
            raise RuntimeError(f"SQLite evidence trigger definition is invalid: {name}")


def install_append_only_triggers(bind=None):
    """Install SQLite evidence guards and verify their exact persisted definitions."""
    target = bind or engine
    if target.dialect.name == "sqlite":
        if not event.contains(target, "checkout", _enable_sqlite_recursive_triggers):
            event.listen(target, "checkout", _enable_sqlite_recursive_triggers)
        statements = (
            _SQLITE_EVIDENCE_NO_UPDATE_SQL,
            _SQLITE_EVIDENCE_NO_DELETE_SQL,
            _SQLITE_CHAIN_MODE_TABLE_SQL,
            _SQLITE_EVIDENCE_NO_V5_DOWNGRADE_SQL,
            _SQLITE_EVIDENCE_ADVANCE_V5_CHAIN_MODE_SQL,
        )
        with target.begin() as conn:
            for statement in statements:
                if statement.lstrip().startswith("CREATE TABLE "):
                    idempotent = statement.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
                else:
                    idempotent = statement.replace("CREATE TRIGGER ", "CREATE TRIGGER IF NOT EXISTS ", 1)
                conn.exec_driver_sql(idempotent)
        verify_sqlite_evidence_guards(target)
        return
    if target.dialect.name == "postgresql":
        verify_postgres_schema(target)
        return
    raise RuntimeError(f"no append-only trigger policy for database dialect: {target.dialect.name}")


def _cockpit_reader_key_admin_function_bodies(quoted_schema):
    """Return canonical PostgreSQL source for the two constrained key-admin functions."""
    issue_body = f"""DECLARE
    v_now BIGINT;
    v_expires_at BIGINT;
BEGIN
    IF p_ttl_seconds IS NULL OR p_ttl_seconds < 3600 OR p_ttl_seconds > 2592000 THEN
        RAISE EXCEPTION 'expires-in-seconds must be between 3600 and 2592000'
            USING ERRCODE = '22023';
    END IF;
    IF p_key_hash IS NULL OR p_key_hash !~ '^[0-9a-f]{{64}}$' THEN
        RAISE EXCEPTION 'key fingerprint must be a lowercase SHA-256 hex digest'
            USING ERRCODE = '22023';
    END IF;
    v_now := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
    v_expires_at := v_now + p_ttl_seconds;
    INSERT INTO {quoted_schema}.api_keys
        (id, tenant_id, key_hash, role, revoked_at, expires_at)
    VALUES
        (p_key_id, p_tenant_id, p_key_hash, 'cockpit_reader', NULL, v_expires_at);
    RETURN v_expires_at;
END;"""
    revoke_body = f"""DECLARE
    v_role VARCHAR(32);
    v_revoked_at BIGINT;
BEGIN
    SELECT key_row.role, key_row.revoked_at
    INTO v_role, v_revoked_at
    FROM {quoted_schema}.api_keys AS key_row
    WHERE key_row.id = p_key_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'API key id not found' USING ERRCODE = 'P0002';
    END IF;
    IF v_role IS DISTINCT FROM 'cockpit_reader' THEN
        RAISE EXCEPTION 'refusing to revoke a key that is not cockpit_reader'
            USING ERRCODE = '42501';
    END IF;
    IF v_revoked_at IS NOT NULL THEN
        RETURN QUERY SELECT 'ALREADY_REVOKED'::TEXT, v_revoked_at;
        RETURN;
    END IF;
    v_revoked_at := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
    UPDATE {quoted_schema}.api_keys AS key_row
    SET revoked_at = v_revoked_at
    WHERE key_row.id = p_key_id
      AND key_row.role = 'cockpit_reader'
      AND key_row.revoked_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'cockpit_reader key revocation lost its locked row'
            USING ERRCODE = '40001';
    END IF;
    RETURN QUERY SELECT 'REVOKED'::TEXT, v_revoked_at;
END;"""
    return {
        "ola_issue_cockpit_reader_key": issue_body,
        "ola_revoke_cockpit_reader_key": revoke_body,
    }


def verify_postgres_schema(bind, *, enforce_runtime_privileges=True):
    """Fail closed unless the migrated schema and immutable evidence controls are present."""
    required_columns = {
        "tenants": {"id", "name"},
        "api_keys": {"id", "tenant_id", "key_hash", "role", "revoked_at", "expires_at"},
        "evidence_records": {
            "id", "tenant_id", "seq", "record_type", "payload_json",
            "prev_hash", "record_hash",
        },
        "ola_evidence_chain_modes": {"tenant_id", "last_seq", "v5_activated"},
        "stripe_events": {"id", "event_id", "status", "run_id", "task", "result_json"},
        "checkout_orders": {
            "id", "tenant_id", "idempotency_key_hash", "request_hash", "task", "status",
            "created_at", "stripe_session_id", "checkout_url", "payment_event_id",
            "payment_result_json",
        },
        "checkout_order_controls": {
            "id", "order_id", "tenant_id", "requester_id", "status",
            "payment_evidence_id", "approver_id", "approval_reason", "approved_tip_hash",
            "approval_record_hash", "created_at", "approved_at",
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

    api_key_columns = {
        column["name"]: column
        for column in inspector.get_columns("api_keys")
    }
    for column_name in ("revoked_at", "expires_at"):
        column = api_key_columns[column_name]
        if not isinstance(column["type"], BigInteger) or not column["nullable"]:
            raise RuntimeError(
                f"PostgreSQL api_keys.{column_name} must be nullable BIGINT"
            )

    mode_columns = {
        column["name"]: column
        for column in inspector.get_columns("ola_evidence_chain_modes")
    }
    mode_contract = {
        "tenant_id": String,
        "last_seq": Integer,
        "v5_activated": Boolean,
    }
    for column_name, expected_type in mode_contract.items():
        column = mode_columns[column_name]
        if not isinstance(column["type"], expected_type) or column["nullable"]:
            raise RuntimeError(
                f"PostgreSQL ola_evidence_chain_modes.{column_name} has an invalid type or nullable contract"
            )
    if getattr(mode_columns["tenant_id"]["type"], "length", None) != 36:
        raise RuntimeError("PostgreSQL ola_evidence_chain_modes.tenant_id must be VARCHAR(36)")

    expected_primary_keys = {
        "ola_evidence_chain_modes": ("tenant_id",),
    }
    for table_name, expected_columns in expected_primary_keys.items():
        actual_columns = tuple(inspector.get_pk_constraint(table_name).get("constrained_columns") or ())
        if actual_columns != expected_columns:
            raise RuntimeError(f"PostgreSQL table {table_name} is missing its required primary key")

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
        v5_guard_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_evidence_v5_monotonic_writer_v1"}).first()
        api_key_lifecycle_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_api_key_lifecycle_v1"}).first()
        cockpit_key_admin_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_cockpit_reader_key_admin_v1"}).first()
        schema_create_outside_owner = conn.execute(text("""
            SELECT EXISTS (
                SELECT 1
                FROM pg_namespace AS schema_row
                CROSS JOIN LATERAL aclexplode(
                    COALESCE(schema_row.nspacl, acldefault('n', schema_row.nspowner))
                ) AS acl
                WHERE schema_row.nspname = current_schema()
                  AND acl.privilege_type = 'CREATE'
                  AND acl.grantee <> schema_row.nspowner
            )
        """)).scalar_one()
        cockpit_key_admin_functions = conn.execute(text("""
            SELECT p.proname, p.prosrc, p.prosecdef, p.proconfig,
                   pg_has_role(current_user, p.proowner, 'MEMBER') AS owner_membership,
                   EXISTS (
                       SELECT 1
                       FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) AS acl
                       WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
                   ) AS public_execute,
                   has_function_privilege(current_user, p.oid, 'EXECUTE') AS runtime_execute,
                   EXISTS (
                       SELECT 1
                       FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) AS acl
                       WHERE acl.grantee <> 0
                         AND acl.privilege_type = 'EXECUTE'
                         AND pg_has_role(current_user, acl.grantee, 'MEMBER')
                   ) AS function_role_escalation,
                   owner_role.rolname AS owner_role_name
            FROM pg_proc AS p
            JOIN pg_roles AS owner_role ON owner_role.oid = p.proowner
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.nspname = current_schema()
              AND p.proname IN (
                  'ola_issue_cockpit_reader_key',
                  'ola_revoke_cockpit_reader_key'
              )
              AND p.prokind = 'f'
        """)).all()
        schema_name = conn.exec_driver_sql("SELECT current_schema()").scalar_one()
        key_admin_row = conn.execute(text("""
            SELECT key_admin.oid, key_admin.rolcanlogin, key_admin.rolsuper,
                   key_admin.rolcreatedb, key_admin.rolcreaterole,
                   key_admin.rolreplication, key_admin.rolbypassrls,
                   EXISTS (
                       SELECT 1 FROM pg_auth_members AS membership
                       WHERE membership.member = key_admin.oid
                   ) AS has_role_memberships,
                   EXISTS (
                       SELECT 1 FROM pg_auth_members AS membership
                       WHERE membership.roleid = key_admin.oid
                   ) AS has_role_members
            FROM pg_roles AS key_admin
            WHERE key_admin.rolname = 'ola_key_admin'
        """)).first()
        key_admin_contract_ok = False
        if key_admin_row is not None:
            key_admin_oid = key_admin_row.oid
            key_admin_acl = conn.execute(text("""
                SELECT
                    has_schema_privilege(:role_oid, :schema_name, 'USAGE')
                    AND NOT has_schema_privilege(:role_oid, :schema_name, 'CREATE') AS schema_ok,
                    NOT EXISTS (
                        SELECT 1
                        FROM pg_class AS relation
                        JOIN pg_namespace AS relation_schema
                          ON relation_schema.oid = relation.relnamespace
                        WHERE relation_schema.nspname = :schema_name
                          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
                          AND (
                              has_table_privilege(:role_oid, relation.oid, 'SELECT')
                              OR has_table_privilege(:role_oid, relation.oid, 'INSERT')
                              OR has_table_privilege(:role_oid, relation.oid, 'UPDATE')
                              OR has_table_privilege(:role_oid, relation.oid, 'DELETE')
                              OR has_table_privilege(:role_oid, relation.oid, 'TRUNCATE')
                              OR has_table_privilege(:role_oid, relation.oid, 'REFERENCES')
                              OR has_table_privilege(:role_oid, relation.oid, 'TRIGGER')
                              OR has_any_column_privilege(:role_oid, relation.oid, 'SELECT')
                              OR has_any_column_privilege(:role_oid, relation.oid, 'INSERT')
                              OR has_any_column_privilege(:role_oid, relation.oid, 'UPDATE')
                              OR has_any_column_privilege(:role_oid, relation.oid, 'REFERENCES')
                          )
                    ) AS no_table_access,
                    NOT EXISTS (
                        SELECT 1
                        FROM pg_class AS sequence
                        JOIN pg_namespace AS sequence_schema
                          ON sequence_schema.oid = sequence.relnamespace
                        WHERE sequence_schema.nspname = :schema_name
                          AND sequence.relkind = 'S'
                          AND (
                              has_sequence_privilege(:role_oid, sequence.oid, 'USAGE')
                              OR has_sequence_privilege(:role_oid, sequence.oid, 'SELECT')
                              OR has_sequence_privilege(:role_oid, sequence.oid, 'UPDATE')
                          )
                    ) AS no_sequence_access
            """), {"role_oid": key_admin_oid, "schema_name": schema_name}).first()
            server_version_num_for_key_admin = int(
                conn.exec_driver_sql("SHOW server_version_num").scalar_one()
            )
            key_admin_has_maintain = False
            if server_version_num_for_key_admin >= 170000:
                key_admin_has_maintain = conn.execute(text("""
                    SELECT EXISTS (
                        SELECT 1
                        FROM pg_class AS relation
                        JOIN pg_namespace AS relation_schema
                          ON relation_schema.oid = relation.relnamespace
                        WHERE relation_schema.nspname = :schema_name
                          AND relation.relkind IN ('r', 'p')
                          AND has_table_privilege(:role_oid, relation.oid, 'MAINTAIN')
                    )
                """), {"role_oid": key_admin_oid, "schema_name": schema_name}).scalar_one()
            key_admin_unexpected_function_execute = conn.execute(text("""
                SELECT EXISTS (
                    SELECT 1
                    FROM pg_proc AS p
                    JOIN pg_namespace AS n ON n.oid = p.pronamespace
                    CROSS JOIN LATERAL aclexplode(
                        COALESCE(p.proacl, acldefault('f', p.proowner))
                    ) AS acl
                    WHERE n.nspname = :schema_name
                      AND acl.privilege_type = 'EXECUTE'
                      AND CASE
                          WHEN acl.grantee = 0 THEN TRUE
                          ELSE acl.grantee = :role_oid
                               OR pg_has_role(:role_oid, acl.grantee, 'MEMBER')
                      END
                      AND p.oid NOT IN (
                          SELECT allowed.oid
                          FROM pg_proc AS allowed
                          JOIN pg_namespace AS allowed_schema
                            ON allowed_schema.oid = allowed.pronamespace
                          WHERE allowed_schema.nspname = :schema_name
                            AND allowed.prokind = 'f'
                            AND allowed.proname IN (
                                'ola_issue_cockpit_reader_key',
                                'ola_revoke_cockpit_reader_key'
                            )
                      )
                )
            """), {"role_oid": key_admin_oid, "schema_name": schema_name}).scalar_one()
            key_admin_function_acl = conn.execute(text("""
                SELECT p.proname,
                       has_function_privilege(:role_oid, p.oid, 'EXECUTE') AS can_execute,
                       NOT EXISTS (
                           SELECT 1
                           FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) AS acl
                           WHERE acl.privilege_type = 'EXECUTE'
                             AND acl.grantee NOT IN (p.proowner, :role_oid)
                       ) AS only_function_owner_and_key_admin,
                       NOT EXISTS (
                           SELECT 1
                           FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) AS acl
                           WHERE acl.grantee = :role_oid
                             AND acl.privilege_type = 'EXECUTE'
                             AND acl.is_grantable
                       ) AS no_execute_grant_option
                FROM pg_proc AS p
                JOIN pg_namespace AS n ON n.oid = p.pronamespace
                WHERE n.nspname = :schema_name
                  AND p.proname IN (
                      'ola_issue_cockpit_reader_key',
                      'ola_revoke_cockpit_reader_key'
                  )
                  AND p.prokind = 'f'
            """), {"role_oid": key_admin_oid, "schema_name": schema_name}).all()
            key_admin_contract_ok = (
                key_admin_row.rolcanlogin is True
                and key_admin_row.rolsuper is False
                and key_admin_row.rolcreatedb is False
                and key_admin_row.rolcreaterole is False
                and key_admin_row.rolreplication is False
                and key_admin_row.rolbypassrls is False
                and key_admin_row.has_role_memberships is False
                and key_admin_row.has_role_members is False
                and key_admin_acl is not None
                and key_admin_acl.schema_ok is True
                and key_admin_acl.no_table_access is True
                and key_admin_acl.no_sequence_access is True
                and key_admin_has_maintain is False
                and key_admin_unexpected_function_execute is False
                and len(key_admin_function_acl) == 2
                and {row.proname for row in key_admin_function_acl}
                    == {"ola_issue_cockpit_reader_key", "ola_revoke_cockpit_reader_key"}
                and all(
                    row.can_execute is True
                    and row.only_function_owner_and_key_admin is True
                    and row.no_execute_grant_option is True
                    for row in key_admin_function_acl
                )
            )
        owner_row = conn.execute(text("""
            SELECT owner_role.oid, owner_role.rolcanlogin, owner_role.rolsuper,
                   owner_role.rolcreatedb, owner_role.rolcreaterole,
                   owner_role.rolreplication, owner_role.rolbypassrls,
                   EXISTS (
                       SELECT 1
                       FROM pg_auth_members AS membership
                       WHERE membership.member = owner_role.oid
                   ) AS has_role_memberships,
                   EXISTS (
                       SELECT 1
                       FROM pg_namespace AS app_schema
                       JOIN pg_auth_members AS membership
                         ON membership.roleid = owner_role.oid
                        AND membership.member = app_schema.nspowner
                       WHERE app_schema.nspname = current_schema()
                   ) AS has_schema_owner_membership,
                   EXISTS (
                       SELECT 1
                       FROM pg_roles AS candidate
                       JOIN pg_namespace AS app_schema
                         ON app_schema.nspname = current_schema()
                       WHERE candidate.oid <> app_schema.nspowner
                         AND candidate.oid <> owner_role.oid
                         AND NOT candidate.rolsuper
                         AND pg_has_role(candidate.oid, owner_role.oid, 'MEMBER')
                   ) AS has_untrusted_member,
                   EXISTS (
                       SELECT 1
                       FROM pg_namespace AS app_schema
                       WHERE app_schema.nspname = current_schema()
                         AND pg_has_role(app_schema.nspowner, owner_role.oid, 'SET')
                   ) AS schema_owner_can_set
            FROM pg_roles AS owner_role
            WHERE owner_role.rolname = 'ola_cockpit_key_admin_owner'
        """)).first()
        cockpit_key_admin_owner_contract_ok = False
        if owner_row is not None:
            owner_oid = owner_row.oid
            schema_name = conn.exec_driver_sql("SELECT current_schema()").scalar_one()
            owner_acl = conn.execute(text("""
                SELECT
                    has_schema_privilege(:owner_oid, :schema_name, 'USAGE')
                    AND NOT has_schema_privilege(:owner_oid, :schema_name, 'CREATE') AS schema_ok,
                    NOT has_table_privilege(:owner_oid, api_keys.oid, 'SELECT')
                    AND NOT has_table_privilege(:owner_oid, api_keys.oid, 'INSERT')
                    AND NOT has_table_privilege(:owner_oid, api_keys.oid, 'UPDATE')
                    AND NOT has_table_privilege(:owner_oid, api_keys.oid, 'DELETE')
                    AND NOT has_table_privilege(:owner_oid, api_keys.oid, 'TRUNCATE')
                    AND NOT has_table_privilege(:owner_oid, api_keys.oid, 'REFERENCES')
                    AND NOT has_table_privilege(:owner_oid, api_keys.oid, 'TRIGGER') AS no_table_grants,
                    has_column_privilege(:owner_oid, api_keys.oid, 'id', 'SELECT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'role', 'SELECT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'revoked_at', 'SELECT')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'tenant_id', 'SELECT')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'key_hash', 'SELECT')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'expires_at', 'SELECT') AS select_columns_ok,
                    has_column_privilege(:owner_oid, api_keys.oid, 'id', 'INSERT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'tenant_id', 'INSERT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'key_hash', 'INSERT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'role', 'INSERT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'revoked_at', 'INSERT')
                    AND has_column_privilege(:owner_oid, api_keys.oid, 'expires_at', 'INSERT') AS insert_columns_ok,
                    has_column_privilege(:owner_oid, api_keys.oid, 'revoked_at', 'UPDATE')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'id', 'UPDATE')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'tenant_id', 'UPDATE')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'key_hash', 'UPDATE')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'role', 'UPDATE')
                    AND NOT has_column_privilege(:owner_oid, api_keys.oid, 'expires_at', 'UPDATE') AS update_columns_ok,
                    NOT EXISTS (
                        SELECT 1
                        FROM pg_attribute AS api_key_column
                        WHERE api_key_column.attrelid = api_keys.oid
                          AND api_key_column.attnum > 0
                          AND NOT api_key_column.attisdropped
                          AND (
                              (
                                  has_column_privilege(
                                      :owner_oid, api_keys.oid, api_key_column.attname, 'SELECT'
                                  )
                                  AND api_key_column.attname NOT IN ('id', 'role', 'revoked_at')
                              )
                              OR (
                                  has_column_privilege(
                                      :owner_oid, api_keys.oid, api_key_column.attname, 'INSERT'
                                  )
                                  AND api_key_column.attname NOT IN (
                                      'id', 'tenant_id', 'key_hash', 'role', 'revoked_at', 'expires_at'
                                  )
                              )
                              OR (
                                  has_column_privilege(
                                      :owner_oid, api_keys.oid, api_key_column.attname, 'UPDATE'
                                  )
                                  AND api_key_column.attname <> 'revoked_at'
                              )
                              OR has_column_privilege(
                                  :owner_oid, api_keys.oid, api_key_column.attname, 'REFERENCES'
                              )
                          )
                    ) AS exact_column_privileges,
                    NOT EXISTS (
                        SELECT 1
                        FROM pg_attribute AS api_key_column
                        CROSS JOIN LATERAL aclexplode(
                            COALESCE(
                                api_key_column.attacl,
                                acldefault('c', api_keys.relowner)
                            )
                        ) AS column_acl
                        WHERE api_key_column.attrelid = api_keys.oid
                          AND api_key_column.attnum > 0
                          AND NOT api_key_column.attisdropped
                          AND column_acl.grantee = :owner_oid
                          AND column_acl.is_grantable
                    ) AS no_column_grant_options,
                    NOT EXISTS (
                        SELECT 1
                        FROM pg_class AS sequence
                        JOIN pg_namespace AS sequence_schema
                          ON sequence_schema.oid = sequence.relnamespace
                        WHERE sequence_schema.nspname = :schema_name
                          AND sequence.relkind = 'S'
                          AND (
                              has_sequence_privilege(:owner_oid, sequence.oid, 'USAGE')
                              OR has_sequence_privilege(:owner_oid, sequence.oid, 'SELECT')
                              OR has_sequence_privilege(:owner_oid, sequence.oid, 'UPDATE')
                          )
                    ) AS no_sequence_access,
                    NOT EXISTS (
                        SELECT 1
                        FROM pg_class AS other_table
                        JOIN pg_namespace AS other_schema
                          ON other_schema.oid = other_table.relnamespace
                        WHERE other_schema.nspname = :schema_name
                          AND other_table.relkind IN ('r', 'p', 'v', 'm', 'f')
                          AND other_table.oid <> api_keys.oid
                          AND (
                              has_table_privilege(:owner_oid, other_table.oid, 'SELECT')
                              OR has_table_privilege(:owner_oid, other_table.oid, 'INSERT')
                              OR has_table_privilege(:owner_oid, other_table.oid, 'UPDATE')
                              OR has_table_privilege(:owner_oid, other_table.oid, 'DELETE')
                              OR has_table_privilege(:owner_oid, other_table.oid, 'TRUNCATE')
                              OR has_table_privilege(:owner_oid, other_table.oid, 'REFERENCES')
                              OR has_table_privilege(:owner_oid, other_table.oid, 'TRIGGER')
                              OR has_any_column_privilege(:owner_oid, other_table.oid, 'SELECT')
                              OR has_any_column_privilege(:owner_oid, other_table.oid, 'INSERT')
                              OR has_any_column_privilege(:owner_oid, other_table.oid, 'UPDATE')
                              OR has_any_column_privilege(:owner_oid, other_table.oid, 'REFERENCES')
                          )
                    ) AS no_other_table_grants
                FROM pg_class AS api_keys
                JOIN pg_namespace AS api_key_schema ON api_key_schema.oid = api_keys.relnamespace
                WHERE api_keys.relname = 'api_keys'
                  AND api_keys.relkind = 'r'
                  AND api_key_schema.nspname = :schema_name
            """), {"owner_oid": owner_oid, "schema_name": schema_name}).first()
            owner_unexpected_function_execute = conn.execute(text("""
                SELECT EXISTS (
                    SELECT 1
                    FROM pg_proc AS p
                    JOIN pg_namespace AS n ON n.oid = p.pronamespace
                    CROSS JOIN LATERAL aclexplode(
                        COALESCE(p.proacl, acldefault('f', p.proowner))
                    ) AS acl
                    WHERE n.nspname = :schema_name
                      AND acl.privilege_type = 'EXECUTE'
                      AND CASE
                          WHEN acl.grantee = 0 THEN TRUE
                          ELSE acl.grantee = :owner_oid
                               OR pg_has_role(:owner_oid, acl.grantee, 'MEMBER')
                      END
                      AND p.oid NOT IN (
                          SELECT allowed.oid
                          FROM pg_proc AS allowed
                          JOIN pg_namespace AS allowed_schema
                            ON allowed_schema.oid = allowed.pronamespace
                          WHERE allowed_schema.nspname = :schema_name
                            AND allowed.prokind = 'f'
                            AND allowed.proname IN (
                                'ola_issue_cockpit_reader_key',
                                'ola_revoke_cockpit_reader_key'
                            )
                      )
                )
            """), {"owner_oid": owner_oid, "schema_name": schema_name}).scalar_one()
            server_version_num_for_owner = int(
                conn.exec_driver_sql("SHOW server_version_num").scalar_one()
            )
            owner_has_maintain = False
            if server_version_num_for_owner >= 170000:
                owner_has_maintain = conn.execute(text("""
                    SELECT EXISTS (
                        SELECT 1
                        FROM pg_class AS owned_table
                        JOIN pg_namespace AS owned_schema
                          ON owned_schema.oid = owned_table.relnamespace
                        WHERE owned_schema.nspname = :schema_name
                          AND owned_table.relkind IN ('r', 'p')
                          AND has_table_privilege(:owner_oid, owned_table.oid, 'MAINTAIN')
                    )
                """), {"owner_oid": owner_oid, "schema_name": schema_name}).scalar_one()
            safe_role = (
                owner_row.rolcanlogin is False
                and owner_row.rolsuper is False
                and owner_row.rolcreatedb is False
                and owner_row.rolcreaterole is False
                and owner_row.rolreplication is False
                and owner_row.rolbypassrls is False
                and owner_row.has_role_memberships is False
                and owner_row.has_schema_owner_membership is True
                and owner_row.has_untrusted_member is False
                and owner_row.schema_owner_can_set is True
            )
            safe_acl = (
                owner_acl is not None
                and owner_acl.schema_ok is True
                and owner_acl.no_table_grants is True
                and owner_acl.select_columns_ok is True
                and owner_acl.insert_columns_ok is True
                and owner_acl.update_columns_ok is True
                and owner_acl.exact_column_privileges is True
                and owner_acl.no_column_grant_options is True
                and owner_acl.no_sequence_access is True
                and owner_acl.no_other_table_grants is True
                and owner_has_maintain is False
                and owner_unexpected_function_execute is False
            )
            cockpit_key_admin_owner_contract_ok = safe_role and safe_acl
        trigger_rows = conn.execute(text("""
            SELECT t.tgname, pg_get_triggerdef(t.oid), p.proname,
                   pg_get_functiondef(p.oid), p.prosecdef, p.proconfig, t.tgenabled,
                   pg_has_role(current_user, p.proowner, 'MEMBER')
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            WHERE c.relname = 'evidence_records'
              AND n.nspname = current_schema()
              AND NOT t.tgisinternal
        """)).all()
        if enforce_runtime_privileges:
            evidence_privileges = conn.execute(text("""
                SELECT has_table_privilege(current_user, 'evidence_records', 'UPDATE'),
                       has_table_privilege(current_user, 'evidence_records', 'DELETE'),
                       has_table_privilege(current_user, 'evidence_records', 'TRUNCATE'),
                       has_table_privilege(current_user, 'ola_evidence_chain_modes', 'INSERT'),
                       has_table_privilege(current_user, 'ola_evidence_chain_modes', 'UPDATE'),
                       has_table_privilege(current_user, 'ola_evidence_chain_modes', 'DELETE'),
                       has_table_privilege(current_user, 'ola_evidence_chain_modes', 'TRUNCATE'),
                       has_table_privilege(current_user, 'evidence_records', 'TRIGGER'),
                       has_schema_privilege(current_user, current_schema(), 'CREATE')
            """)).one()
            api_key_privileges = tuple(conn.execute(text("""
                SELECT has_table_privilege(current_user, api_keys.oid, 'SELECT'),
                       has_table_privilege(current_user, api_keys.oid, 'INSERT'),
                       has_table_privilege(current_user, api_keys.oid, 'UPDATE'),
                       has_table_privilege(current_user, api_keys.oid, 'DELETE'),
                       has_table_privilege(current_user, api_keys.oid, 'TRUNCATE'),
                       has_table_privilege(current_user, api_keys.oid, 'REFERENCES'),
                       has_table_privilege(current_user, api_keys.oid, 'TRIGGER'),
                       has_any_column_privilege(current_user, api_keys.oid, 'INSERT'),
                       has_any_column_privilege(current_user, api_keys.oid, 'UPDATE'),
                       has_any_column_privilege(current_user, api_keys.oid, 'REFERENCES')
                FROM pg_class AS api_keys
                JOIN pg_namespace AS api_key_schema
                  ON api_key_schema.oid = api_keys.relnamespace
                WHERE api_keys.relname = 'api_keys'
                  AND api_keys.relkind = 'r'
                  AND api_key_schema.nspname = current_schema()
            """)).one())
            server_version_num = int(conn.exec_driver_sql("SHOW server_version_num").scalar_one())
            if server_version_num >= 170000:
                # Bind MAINTAIN to the real relation OID. Resolving the
                # unqualified name "api_keys" can be shadowed by a session
                # temporary table and would then inspect the wrong object.
                maintain_privilege = conn.execute(text("""
                    SELECT has_table_privilege(current_user, api_keys.oid, 'MAINTAIN')
                    FROM pg_class AS api_keys
                    JOIN pg_namespace AS api_key_schema
                      ON api_key_schema.oid = api_keys.relnamespace
                    WHERE api_keys.relname = 'api_keys'
                      AND api_keys.relkind = 'r'
                      AND api_key_schema.nspname = current_schema()
                """)).scalar_one()
                api_key_privileges += (maintain_privilege,)
            api_key_role_escalation = conn.execute(text("""
                SELECT (
                    pg_has_role(current_user, c.relowner, 'MEMBER')
                    OR EXISTS (
                        SELECT 1
                        FROM aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) AS acl
                        WHERE acl.grantee <> 0
                          AND acl.privilege_type IN (
                              'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'
                          )
                          AND pg_has_role(current_user, acl.grantee, 'MEMBER')
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM pg_attribute AS a
                        CROSS JOIN LATERAL aclexplode(
                            COALESCE(a.attacl, acldefault('c', c.relowner))
                        ) AS acl
                        WHERE a.attrelid = c.oid
                          AND a.attnum > 0
                          AND NOT a.attisdropped
                          AND acl.grantee <> 0
                          AND acl.privilege_type IN ('INSERT', 'UPDATE', 'REFERENCES')
                          AND pg_has_role(current_user, acl.grantee, 'MEMBER')
                    )
                )
                FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                WHERE c.relname = 'api_keys'
                  AND n.nspname = current_schema()
                  AND c.relkind = 'r'
            """)).scalar_one()
        else:
            evidence_privileges = (False, False, False, False, False, False, False, False, False)
            api_key_privileges = (False, False, False, False, False, False, False)
            api_key_role_escalation = False
    if (
        applied is None or v5_guard_applied is None or api_key_lifecycle_applied is None
        or cockpit_key_admin_applied is None
    ):
        raise RuntimeError("PostgreSQL schema migration version is missing")
    if schema_create_outside_owner:
        raise RuntimeError("PostgreSQL application schema CREATE must be restricted to the schema owner")
    if not key_admin_contract_ok:
        raise RuntimeError(
            "PostgreSQL ola_key_admin must be an isolated LOGIN with only USAGE and EXECUTE on cockpit_reader functions"
        )
    required_key_admin_functions = {
        "ola_issue_cockpit_reader_key",
        "ola_revoke_cockpit_reader_key",
    }
    if (
        len(cockpit_key_admin_functions) != 2
        or {row[0] for row in cockpit_key_admin_functions} != required_key_admin_functions
    ):
        raise RuntimeError("PostgreSQL cockpit_reader key-admin functions are missing or ambiguous")
    if any(row[8] != "ola_cockpit_key_admin_owner" for row in cockpit_key_admin_functions):
        raise RuntimeError("PostgreSQL key-admin functions must be owned by ola_cockpit_key_admin_owner")
    if not cockpit_key_admin_owner_contract_ok:
        raise RuntimeError("PostgreSQL cockpit key-admin function owner violates least-privilege ACL")
    quoted_function_schema = bind.dialect.identifier_preparer.quote_schema(schema_name)
    expected_function_bodies = _cockpit_reader_key_admin_function_bodies(quoted_function_schema)
    for function_row in cockpit_key_admin_functions:
        function_name, function_source, security_definer, function_config, owner_membership, public_execute, runtime_execute, function_role_escalation, owner_role_name = function_row
        search_path_config = {
            str(setting).replace(" ", "").lower()
            for setting in (function_config or ())
        }
        # The database body must match the exact canonical implementation used
        # by the migration. Checking a few tokens is insufficient: an altered
        # function could retain those tokens while changing its behavior.
        if enforce_runtime_privileges and (
            owner_membership or function_role_escalation or (runtime_execute and not public_execute)
        ):
            raise RuntimeError(
                "PostgreSQL runtime role must not own or execute cockpit_reader key-admin functions"
            )
        if (
            function_name not in expected_function_bodies
            or function_source != expected_function_bodies.get(function_name)
            or security_definer is not True
            or search_path_config != {"search_path=pg_catalog,pg_temp"}
            or public_execute
        ):
            raise RuntimeError(f"PostgreSQL cockpit_reader key-admin function is unsafe: {function_name}")
    if enforce_runtime_privileges and any(evidence_privileges[:3]):
        raise RuntimeError("PostgreSQL runtime role must not have UPDATE, DELETE or TRUNCATE on evidence_records")
    if enforce_runtime_privileges and any(evidence_privileges[3:7]):
        raise RuntimeError("PostgreSQL runtime role must not mutate ola_evidence_chain_modes")
    if enforce_runtime_privileges and not api_key_privileges[0]:
        raise RuntimeError("PostgreSQL runtime role must have SELECT on api_keys")
    if enforce_runtime_privileges and any(api_key_privileges[1:]):
        raise RuntimeError(
            "PostgreSQL runtime role must have SELECT-only on api_keys; key lifecycle writes require a dedicated admin role"
        )
    if enforce_runtime_privileges and api_key_role_escalation:
        raise RuntimeError(
            "PostgreSQL runtime role must not be a member of any api_keys DML grant role"
        )
    if enforce_runtime_privileges and evidence_privileges[7]:
        raise RuntimeError("PostgreSQL runtime role must not have TRIGGER on evidence_records")
    if enforce_runtime_privileges and evidence_privileges[8]:
        raise RuntimeError("PostgreSQL runtime role must not have CREATE on the application schema")
    definitions = {
        row[0]: (row[1], row[2], row[3], row[4], row[5], row[6], row[7])
        for row in trigger_rows
    }
    expected = {
        "evidence_no_update": ("BEFORE UPDATE", "ola_reject_evidence_mutation"),
        "evidence_no_delete": ("BEFORE DELETE", "ola_reject_evidence_mutation"),
        "evidence_no_v5_downgrade": ("BEFORE INSERT", "ola_reject_evidence_version_downgrade"),
        "evidence_advance_v5_chain_mode": ("AFTER INSERT", "ola_advance_evidence_chain_mode"),
    }
    for name, (action, expected_function) in expected.items():
        (
            trigger_def, function_name, function_def, is_security_definer,
            function_config, trigger_enabled, function_owner_membership,
        ) = definitions.get(name, ("", "", "", False, None, "D", False))
        normalized_trigger = re.sub(r"\s+", " ", trigger_def).upper()
        normalized_function = re.sub(r"\s+", " ", function_def).upper()
        valid_common = (
            action in normalized_trigger
            and function_name == expected_function
            and trigger_enabled in ("O", "A")
            and (not enforce_runtime_privileges or not function_owner_membership)
        )
        if name in {"evidence_no_v5_downgrade", "evidence_advance_v5_chain_mode"}:
            search_path_config = {
                str(setting).replace(" ", "").lower()
                for setting in (function_config or ())
            }
            valid_search_path = search_path_config == {"search_path=pg_catalog"}
            if name == "evidence_no_v5_downgrade":
                valid_specific = (
                    "EVIDENCE VERSION DOWNGRADE BLOCKED AFTER V5" in normalized_function
                    and "NEW.SEQ <> TENANT_LAST_SEQ + 1" in normalized_function
                )
            else:
                valid_specific = (
                    "SET LAST_SEQ = NEW.SEQ" in normalized_function
                    and "V5_ACTIVATED = (V5_ACTIVATED OR NEW_IS_V5)" in normalized_function
                    and "EVIDENCE CHAIN MODE STATE MISSING AFTER ACCEPTED INSERT" in normalized_function
                )
            valid_specific = (
                valid_specific
                and is_security_definer is True
                and valid_search_path
                and ".OLA_EVIDENCE_CHAIN_MODES" in normalized_function
            )
        else:
            valid_specific = (
                "RAISE EXCEPTION 'EVIDENCE_RECORDS IS APPEND-ONLY'" in normalized_function
                and "USING ERRCODE = '55000'" in normalized_function
            )
        if not (valid_common and valid_specific):
            if enforce_runtime_privileges and function_owner_membership:
                raise RuntimeError(
                    "PostgreSQL runtime role must not own or inherit ownership of evidence trigger functions"
                )
            raise RuntimeError(f"PostgreSQL evidence trigger definition is invalid: {name}")


def _migrate_sqlite_private_order_tasks(bind):
    """Move legacy task copies from StripeEvent into the private OLA order row."""
    inspector = inspect(bind)
    order_columns = {column["name"] for column in inspector.get_columns("checkout_orders")}
    api_key_columns = {column["name"] for column in inspector.get_columns("api_keys")}
    with bind.begin() as conn:
        if "task" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN task TEXT")
        if "role" not in api_key_columns:
            conn.exec_driver_sql("ALTER TABLE api_keys ADD COLUMN role VARCHAR(32) NOT NULL DEFAULT 'tenant'")
        if "revoked_at" not in api_key_columns:
            conn.exec_driver_sql("ALTER TABLE api_keys ADD COLUMN revoked_at BIGINT")
        if "expires_at" not in api_key_columns:
            conn.exec_driver_sql("ALTER TABLE api_keys ADD COLUMN expires_at BIGINT")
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
    with target_engine.connect() as version_connection:
        server_version_num = int(
            version_connection.exec_driver_sql("SHOW server_version_num").scalar_one()
        )
    if server_version_num < 160000:
        raise RuntimeError(
            "PostgreSQL 16 or newer is required for per-membership INHERIT/SET role controls"
        )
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
        conn.execute(text("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked_at BIGINT"))
        conn.execute(text("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at BIGINT"))
        conn.execute(text("""
            UPDATE checkout_orders AS orders
            SET task = events.task
            FROM stripe_events AS events
            WHERE orders.payment_event_id = events.event_id
              AND orders.task IS NULL AND events.task IS NOT NULL
        """))
        conn.execute(text("UPDATE stripe_events SET task = NULL WHERE task IS NOT NULL"))
        create_postgres_append_only_triggers(conn)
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
            "version": "ola_evidence_v5_monotonic_writer_v1",
            "description": "Install database-enforced per-tenant monotonic V5 evidence writer mode",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_api_key_lifecycle_v1",
            "description": "Add nullable API-key expiry and revocation timestamps",
        })
        schema = conn.exec_driver_sql("SELECT current_schema()").scalar_one()
        if not schema:
            raise RuntimeError("current PostgreSQL schema is unavailable for cockpit_reader key-admin functions")
        quoted_schema = conn.dialect.identifier_preparer.quote_schema(schema)
        # SECURITY DEFINER objects must live in a schema where PUBLIC cannot
        # create shadow objects or overload the fixed procedure names.
        conn.exec_driver_sql(
            f"REVOKE CREATE ON SCHEMA {quoted_schema} FROM PUBLIC"
        )
        key_admin_role_name = "ola_key_admin"
        quoted_key_admin_role = conn.dialect.identifier_preparer.quote(key_admin_role_name)
        key_admin_role = conn.execute(text("""
            SELECT role.oid, role.rolcanlogin, role.rolsuper, role.rolcreatedb,
                   role.rolcreaterole, role.rolreplication, role.rolbypassrls,
                   EXISTS (
                       SELECT 1 FROM pg_auth_members AS membership
                       WHERE membership.member = role.oid
                   ) AS has_role_memberships,
                   EXISTS (
                       SELECT 1 FROM pg_auth_members AS membership
                       WHERE membership.roleid = role.oid
                   ) AS has_role_members
            FROM pg_roles AS role
            WHERE role.rolname = :role_name
        """), {"role_name": key_admin_role_name}).first()
        if key_admin_role is None:
            raise RuntimeError(
                "Pre-provision LOGIN role ola_key_admin before running the PostgreSQL migration"
            )
        if (
            key_admin_role.rolcanlogin is not True
            or key_admin_role.rolsuper
            or key_admin_role.rolcreatedb
            or key_admin_role.rolcreaterole
            or key_admin_role.rolreplication
            or key_admin_role.rolbypassrls
            or key_admin_role.has_role_memberships
            or key_admin_role.has_role_members
        ):
            raise RuntimeError(
                "ola_key_admin must be an isolated LOGIN role with no privileged attributes or role memberships"
            )
        if conn.execute(
            text("SELECT has_schema_privilege(:role_oid, :schema_name, 'CREATE')"),
            {"role_oid": key_admin_role.oid, "schema_name": schema},
        ).scalar_one():
            raise RuntimeError("ola_key_admin must not have CREATE on the application schema")
        key_admin_has_table_access = conn.execute(text("""
            SELECT EXISTS (
                SELECT 1
                FROM pg_class AS relation
                JOIN pg_namespace AS relation_schema
                  ON relation_schema.oid = relation.relnamespace
                WHERE relation_schema.nspname = :schema_name
                  AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
                  AND (
                      has_table_privilege(:role_oid, relation.oid, 'SELECT')
                      OR has_table_privilege(:role_oid, relation.oid, 'INSERT')
                      OR has_table_privilege(:role_oid, relation.oid, 'UPDATE')
                      OR has_table_privilege(:role_oid, relation.oid, 'DELETE')
                      OR has_table_privilege(:role_oid, relation.oid, 'TRUNCATE')
                      OR has_table_privilege(:role_oid, relation.oid, 'REFERENCES')
                      OR has_table_privilege(:role_oid, relation.oid, 'TRIGGER')
                      OR has_any_column_privilege(:role_oid, relation.oid, 'SELECT')
                      OR has_any_column_privilege(:role_oid, relation.oid, 'INSERT')
                      OR has_any_column_privilege(:role_oid, relation.oid, 'UPDATE')
                      OR has_any_column_privilege(:role_oid, relation.oid, 'REFERENCES')
                  )
            )
        """), {"role_oid": key_admin_role.oid, "schema_name": schema}).scalar_one()
        if key_admin_has_table_access:
            raise RuntimeError("ola_key_admin must not have direct or column-level table privileges")
        key_admin_has_sequence_access = conn.execute(text("""
            SELECT EXISTS (
                SELECT 1
                FROM pg_class AS sequence
                JOIN pg_namespace AS sequence_schema
                  ON sequence_schema.oid = sequence.relnamespace
                WHERE sequence_schema.nspname = :schema_name
                  AND sequence.relkind = 'S'
                  AND (
                      has_sequence_privilege(:role_oid, sequence.oid, 'USAGE')
                      OR has_sequence_privilege(:role_oid, sequence.oid, 'SELECT')
                      OR has_sequence_privilege(:role_oid, sequence.oid, 'UPDATE')
                  )
            )
        """), {"role_oid": key_admin_role.oid, "schema_name": schema}).scalar_one()
        if key_admin_has_sequence_access:
            raise RuntimeError("ola_key_admin must not have application sequence privileges")
        server_version_num_for_migration = int(
            conn.exec_driver_sql("SHOW server_version_num").scalar_one()
        )
        if server_version_num_for_migration >= 170000:
            key_admin_has_maintain = conn.execute(text("""
                SELECT EXISTS (
                    SELECT 1
                    FROM pg_class AS relation
                    JOIN pg_namespace AS relation_schema
                      ON relation_schema.oid = relation.relnamespace
                    WHERE relation_schema.nspname = :schema_name
                      AND relation.relkind IN ('r', 'p')
                      AND has_table_privilege(:role_oid, relation.oid, 'MAINTAIN')
                )
            """), {"role_oid": key_admin_role.oid, "schema_name": schema}).scalar_one()
            if key_admin_has_maintain:
                raise RuntimeError("ola_key_admin must not have MAINTAIN on application tables")
        owner_role_name = "ola_cockpit_key_admin_owner"
        quoted_owner_role = conn.dialect.identifier_preparer.quote(owner_role_name)
        owner_role = conn.execute(text("""
            SELECT oid, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole,
                   rolreplication, rolbypassrls,
                   EXISTS (
                       SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid
                   ) AS has_role_memberships
            FROM pg_roles
            WHERE rolname = :role_name
        """), {"role_name": owner_role_name}).first()
        if owner_role is None:
            raise RuntimeError(
                "Pre-provision NOLOGIN role ola_cockpit_key_admin_owner and grant it SET ROLE membership to the migration role"
            )
        if (
            owner_role.rolcanlogin or owner_role.rolsuper or owner_role.rolcreatedb
            or owner_role.rolcreaterole or owner_role.rolreplication
            or owner_role.rolbypassrls or owner_role.has_role_memberships
        ):
            raise RuntimeError("ola_cockpit_key_admin_owner must be NOLOGIN, non-privileged, and have no role memberships")
        can_set_owner = conn.execute(
            text("SELECT pg_has_role(current_user, :owner_oid, 'SET')"),
            {"owner_oid": owner_role.oid},
        ).scalar_one()
        if not can_set_owner:
            raise RuntimeError("migration role must be a member of ola_cockpit_key_admin_owner with SET ROLE enabled")

        conn.exec_driver_sql(
            f"GRANT USAGE, CREATE ON SCHEMA {quoted_schema} TO {quoted_owner_role}"
        )
        conn.exec_driver_sql(
            f"GRANT SELECT (id, role, revoked_at) ON TABLE {quoted_schema}.api_keys TO {quoted_owner_role}"
        )
        conn.exec_driver_sql(
            f"GRANT INSERT (id, tenant_id, key_hash, role, revoked_at, expires_at) "
            f"ON TABLE {quoted_schema}.api_keys TO {quoted_owner_role}"
        )
        conn.exec_driver_sql(
            f"GRANT UPDATE (revoked_at) ON TABLE {quoted_schema}.api_keys TO {quoted_owner_role}"
        )

        # These trigger functions are owned by the schema migration role.
        # Remove their default PUBLIC EXECUTE surface before handing the
        # lifecycle functions to their separate SECURITY DEFINER owner.
        for trigger_function in (
            "ola_reject_evidence_mutation",
            "ola_reject_evidence_version_downgrade",
            "ola_advance_evidence_chain_mode",
        ):
            conn.exec_driver_sql(
                f"REVOKE ALL ON FUNCTION {quoted_schema}.{trigger_function}() "
                f"FROM PUBLIC, {quoted_key_admin_role}"
            )

        issue_signature = (
            f"{quoted_schema}.ola_issue_cockpit_reader_key(VARCHAR, VARCHAR, VARCHAR, BIGINT)"
        )
        revoke_signature = (
            f"{quoted_schema}.ola_revoke_cockpit_reader_key(VARCHAR)"
        )
        for signature in (issue_signature, revoke_signature):
            existing_oid = conn.execute(
                text("SELECT pg_catalog.to_regprocedure(:signature)::oid"),
                {"signature": signature},
            ).scalar_one()
            if existing_oid is not None:
                existing_owner = conn.execute(
                    text("SELECT proowner FROM pg_proc WHERE oid = :function_oid"),
                    {"function_oid": existing_oid},
                ).scalar_one()
                if existing_owner != owner_role.oid:
                    conn.exec_driver_sql(
                        f"ALTER FUNCTION {signature} OWNER TO {quoted_owner_role}"
                    )

        conn.exec_driver_sql(f"SET ROLE {quoted_owner_role}")
        conn.exec_driver_sql(f"""
            CREATE OR REPLACE FUNCTION {quoted_schema}.ola_issue_cockpit_reader_key(
                p_key_id VARCHAR(36),
                p_tenant_id VARCHAR(36),
                p_key_hash VARCHAR(64),
                p_ttl_seconds BIGINT
            )
            RETURNS BIGINT
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $ola$
            DECLARE
                v_now BIGINT;
                v_expires_at BIGINT;
            BEGIN
                IF p_ttl_seconds IS NULL OR p_ttl_seconds < 3600 OR p_ttl_seconds > 2592000 THEN
                    RAISE EXCEPTION 'expires-in-seconds must be between 3600 and 2592000'
                        USING ERRCODE = '22023';
                END IF;
                IF p_key_hash IS NULL OR p_key_hash !~ '^[0-9a-f]{{64}}$' THEN
                    RAISE EXCEPTION 'key fingerprint must be a lowercase SHA-256 hex digest'
                        USING ERRCODE = '22023';
                END IF;
                v_now := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
                v_expires_at := v_now + p_ttl_seconds;
                INSERT INTO {quoted_schema}.api_keys
                    (id, tenant_id, key_hash, role, revoked_at, expires_at)
                VALUES
                    (p_key_id, p_tenant_id, p_key_hash, 'cockpit_reader', NULL, v_expires_at);
                RETURN v_expires_at;
            END;
            $ola$
        """)
        conn.exec_driver_sql(f"""
            CREATE OR REPLACE FUNCTION {quoted_schema}.ola_revoke_cockpit_reader_key(
                p_key_id VARCHAR(36)
            )
            RETURNS TABLE(status TEXT, revoked_at BIGINT)
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $ola$
            DECLARE
                v_role VARCHAR(32);
                v_revoked_at BIGINT;
            BEGIN
                SELECT key_row.role, key_row.revoked_at
                INTO v_role, v_revoked_at
                FROM {quoted_schema}.api_keys AS key_row
                WHERE key_row.id = p_key_id
                FOR UPDATE;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'API key id not found' USING ERRCODE = 'P0002';
                END IF;
                IF v_role IS DISTINCT FROM 'cockpit_reader' THEN
                    RAISE EXCEPTION 'refusing to revoke a key that is not cockpit_reader'
                        USING ERRCODE = '42501';
                END IF;
                IF v_revoked_at IS NOT NULL THEN
                    RETURN QUERY SELECT 'ALREADY_REVOKED'::TEXT, v_revoked_at;
                    RETURN;
                END IF;
                v_revoked_at := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
                UPDATE {quoted_schema}.api_keys AS key_row
                SET revoked_at = v_revoked_at
                WHERE key_row.id = p_key_id
                  AND key_row.role = 'cockpit_reader'
                  AND key_row.revoked_at IS NULL;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'cockpit_reader key revocation lost its locked row'
                        USING ERRCODE = '40001';
                END IF;
                RETURN QUERY SELECT 'REVOKED'::TEXT, v_revoked_at;
            END;
            $ola$
        """)
        conn.exec_driver_sql(
            f"REVOKE ALL ON FUNCTION {quoted_schema}.ola_issue_cockpit_reader_key(VARCHAR, VARCHAR, VARCHAR, BIGINT) FROM PUBLIC"
        )
        conn.exec_driver_sql(
            f"REVOKE ALL ON FUNCTION {quoted_schema}.ola_revoke_cockpit_reader_key(VARCHAR) FROM PUBLIC"
        )
        # The function owner controls its two SECURITY DEFINER ACLs. Grant
        # key-admin EXECUTE before RESET ROLE; the schema owner does not own
        # these two functions and must not need superuser privileges.
        conn.exec_driver_sql(
            f"REVOKE ALL ON FUNCTION {quoted_schema}.ola_issue_cockpit_reader_key(VARCHAR, VARCHAR, VARCHAR, BIGINT) FROM {quoted_key_admin_role}"
        )
        conn.exec_driver_sql(
            f"REVOKE ALL ON FUNCTION {quoted_schema}.ola_revoke_cockpit_reader_key(VARCHAR) FROM {quoted_key_admin_role}"
        )
        conn.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {quoted_schema}.ola_issue_cockpit_reader_key(VARCHAR, VARCHAR, VARCHAR, BIGINT) TO {quoted_key_admin_role}"
        )
        conn.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {quoted_schema}.ola_revoke_cockpit_reader_key(VARCHAR) TO {quoted_key_admin_role}"
        )
        conn.exec_driver_sql("RESET ROLE")
        conn.exec_driver_sql(
            f"REVOKE CREATE ON SCHEMA {quoted_schema} FROM {quoted_owner_role}"
        )
        conn.exec_driver_sql(
            f"GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_key_admin_role}"
        )
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description)
            ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_cockpit_reader_key_admin_v1",
            "description": "Enforce cockpit_reader-only key issuance and revocation inside PostgreSQL SECURITY DEFINER functions",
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
