import hashlib
import os
import re
import uuid

from sqlalchemy import Boolean, Integer, String, create_engine, event, inspect, select, text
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


_POSTGRES_EVIDENCE_MUTATION_FUNCTION_BODY = r"""
    BEGIN
        RAISE EXCEPTION 'evidence_records is append-only' USING ERRCODE = '55000';
    END;
    """

_POSTGRES_EVIDENCE_V5_DOWNGRADE_FUNCTION_BODY = r"""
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
    """

_POSTGRES_EVIDENCE_V5_ADVANCE_FUNCTION_BODY = r"""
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
    """

def create_postgres_append_only_triggers(connection):
    """Install PostgreSQL evidence immutability triggers using a migration role."""
    schema_lock = tenant_advisory_lock_key("__ola_schema_migration__")
    connection.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": schema_lock},
    )
    connection.exec_driver_sql(
        "CREATE OR REPLACE FUNCTION ola_reject_evidence_mutation() "
        "RETURNS trigger LANGUAGE plpgsql AS $ola$"
        + _POSTGRES_EVIDENCE_MUTATION_FUNCTION_BODY
        + "$ola$;"
    )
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
    connection.exec_driver_sql(
        "CREATE OR REPLACE FUNCTION ola_reject_evidence_version_downgrade() "
        "RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
        "SET search_path = pg_catalog AS $ola$"
        + _POSTGRES_EVIDENCE_V5_DOWNGRADE_FUNCTION_BODY.replace(
            "{quoted_schema}", quoted_schema
        )
        + "$ola$;"
    )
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
    connection.exec_driver_sql(
        "CREATE OR REPLACE FUNCTION ola_advance_evidence_chain_mode() "
        "RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
        "SET search_path = pg_catalog AS $ola$"
        + _POSTGRES_EVIDENCE_V5_ADVANCE_FUNCTION_BODY.replace(
            "{quoted_schema}", quoted_schema
        )
        + "$ola$;"
    )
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


def verify_postgres_schema(bind, *, enforce_runtime_privileges=True):
    """Fail closed unless the migrated schema and immutable evidence controls are present."""
    required_columns = {
        "tenants": {"id", "name"},
        "api_keys": {"id", "tenant_id", "key_hash", "role"},
        "evidence_records": {
            "id", "tenant_id", "seq", "record_type", "payload_json",
            "prev_hash", "record_hash",
        },
        "ola_evidence_chain_modes": {"tenant_id", "last_seq", "v5_activated"},
        "stripe_events": {"id", "event_id", "status", "run_id", "task", "result_json"},
        "revolut_events": {
            "id", "event_key", "provider_order_id", "event_type", "status",
            "result_json", "created_at",
        },
        "checkout_orders": {
            "id", "tenant_id", "idempotency_key_hash", "request_hash", "task", "status",
            "created_at", "payment_provider", "provider_order_id", "provider_amount_minor",
            "provider_currency", "stripe_session_id", "checkout_url", "payment_event_id",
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

    evidence_column_contract = {
        "id": "VARCHAR(36)",
        "tenant_id": "VARCHAR(36)",
        "seq": "INTEGER",
        "record_type": "VARCHAR(100)",
        "payload_json": "TEXT",
        "prev_hash": "VARCHAR(64)",
        "record_hash": "VARCHAR(64)",
    }
    evidence_columns = {
        column["name"]: column
        for column in inspector.get_columns("evidence_records")
    }
    for column_name, expected_type in evidence_column_contract.items():
        column = evidence_columns.get(column_name)
        if (
            column is None
            or str(column["type"]).upper() != expected_type
            or column["nullable"]
        ):
            raise RuntimeError(
                "PostgreSQL table evidence_records has an invalid column contract: "
                + column_name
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
        "evidence_records": ("id",),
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
        "revolut_events": {("event_key",)},
        "checkout_orders": {
            ("tenant_id", "idempotency_key_hash"),
            ("provider_order_id",),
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
        # SQLAlchemy models some unique fields as unique indexes. Only a
        # complete, valid PostgreSQL unique index can satisfy this contract.
        # Partial indexes omit rows outside their predicate; invalid indexes
        # do not guarantee uniqueness while PostgreSQL is recovering/building.
        for index in inspector.get_indexes(table_name):
            index_columns = tuple(index.get("column_names") or ())
            if not index.get("unique") or index_columns not in expected:
                continue
            dialect_options = index.get("dialect_options") or {}
            if dialect_options.get("postgresql_where") is not None:
                continue
            if dialect_options.get("postgresql_invalid") is True:
                continue
            actual.add(index_columns)
        if not expected.issubset(actual):
            raise RuntimeError(f"PostgreSQL table {table_name} is missing required unique constraints/indexes")

    with bind.connect() as conn:
        applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_paid_order_report_review_v3"}).first()
        revolut_schema_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_revolut_merchant_v1"}).first()
        v5_guard_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_evidence_v5_monotonic_writer_v1"}).first()
        schema_name = conn.execute(text("SELECT current_schema()")).scalar_one()
        if not schema_name:
            raise RuntimeError("current PostgreSQL schema is unavailable for V5 trigger verification")
        quoted_schema = conn.dialect.identifier_preparer.quote_schema(schema_name)
        expected_function_sources = {
            "ola_reject_evidence_mutation": _POSTGRES_EVIDENCE_MUTATION_FUNCTION_BODY,
            "ola_reject_evidence_version_downgrade": (
                _POSTGRES_EVIDENCE_V5_DOWNGRADE_FUNCTION_BODY.replace(
                    "{quoted_schema}", quoted_schema
                )
            ),
            "ola_advance_evidence_chain_mode": (
                _POSTGRES_EVIDENCE_V5_ADVANCE_FUNCTION_BODY.replace(
                    "{quoted_schema}", quoted_schema
                )
            ),
        }
        trigger_rows = conn.execute(text("""
            SELECT t.tgname, pg_get_triggerdef(t.oid), p.proname,
                   p.prosrc, p.prosecdef, p.proconfig, t.tgenabled,
                   pg_has_role(current_user, p.proowner, 'MEMBER'),
                   t.tgtype, (t.tgqual IS NULL), t.tgnargs,
                   (t.tgconstraint = 0), t.tgdeferrable, t.tginitdeferred,
                   (t.tgparentid = 0),
                   (COALESCE(cardinality(t.tgattr), 0) = 0),
                   (function_n.nspname = n.nspname), lang.lanname,
                   p.pronargs, pg_get_function_result(p.oid)
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            JOIN pg_namespace AS function_n ON function_n.oid = p.pronamespace
            JOIN pg_language AS lang ON lang.oid = p.prolang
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
        else:
            evidence_privileges = (False, False, False, False, False, False, False, False, False)
    if applied is None or revolut_schema_applied is None or v5_guard_applied is None:
        raise RuntimeError("PostgreSQL schema migration version is missing")
    if enforce_runtime_privileges and any(evidence_privileges[:3]):
        raise RuntimeError("PostgreSQL runtime role must not have UPDATE, DELETE or TRUNCATE on evidence_records")
    if enforce_runtime_privileges and any(evidence_privileges[3:7]):
        raise RuntimeError("PostgreSQL runtime role must not mutate ola_evidence_chain_modes")
    if enforce_runtime_privileges and evidence_privileges[7]:
        raise RuntimeError("PostgreSQL runtime role must not have TRIGGER on evidence_records")
    if enforce_runtime_privileges and evidence_privileges[8]:
        raise RuntimeError("PostgreSQL runtime role must not have CREATE on the application schema")
    definitions = {
        row[0]: (
            row[1], row[2], row[3], row[4], row[5], row[6], row[7],
            row[8], row[9], row[10], row[11], row[12], row[13], row[14], row[15],
            row[16], row[17], row[18], row[19],
        )
        for row in trigger_rows
    }
    expected = {
        "evidence_no_update": ("ola_reject_evidence_mutation", 19, False),
        "evidence_no_delete": ("ola_reject_evidence_mutation", 11, False),
        "evidence_no_v5_downgrade": ("ola_reject_evidence_version_downgrade", 7, True),
        "evidence_advance_v5_chain_mode": ("ola_advance_evidence_chain_mode", 5, True),
    }
    actual_trigger_names = set(definitions)
    expected_trigger_names = set(expected)
    if actual_trigger_names != expected_trigger_names:
        unexpected = sorted(actual_trigger_names - expected_trigger_names)
        missing = sorted(expected_trigger_names - actual_trigger_names)
        raise RuntimeError(
            "PostgreSQL evidence trigger set is invalid: "
            f"unexpected={unexpected}, missing={missing}"
        )
    for name, (expected_function, expected_trigger_type, expects_security_definer) in expected.items():
        (
            trigger_def, function_name, function_source, is_security_definer,
            function_config, trigger_enabled, function_owner_membership,
            trigger_type, has_no_condition, trigger_arg_count, is_unconstrained,
            is_not_deferrable, is_not_initially_deferred, is_not_partition_child,
            has_no_column_restriction, function_schema_matches, function_language,
            function_arg_count, function_result_type,
        ) = definitions.get(
            name, ("", "", "", False, None, "D", False, -1, False, -1, False, False, False, False, False, False, "", -1, "")
        )
        valid_common = (
            function_name == expected_function
            and trigger_type == expected_trigger_type
            and has_no_condition is True
            and trigger_arg_count == 0
            and is_unconstrained is True
            and is_not_deferrable is False
            and is_not_initially_deferred is False
            and is_not_partition_child is True
            and has_no_column_restriction is True
            and function_schema_matches is True
            and function_language == "plpgsql"
            and function_arg_count == 0
            and function_result_type == "trigger"
            and trigger_enabled in ("O", "A")
            and (not enforce_runtime_privileges or not function_owner_membership)
        )
        expected_source = expected_function_sources.get(function_name)
        valid_source = expected_source is not None and function_source == expected_source
        if expects_security_definer:
            search_path_config = {
                str(setting).replace(" ", "").lower()
                for setting in (function_config or ())
            }
            valid_specific = (
                valid_source
                and is_security_definer is True
                and search_path_config == {"search_path=pg_catalog"}
            )
        else:
            valid_specific = (
                valid_source
                and is_security_definer is False
                and function_config in (None, [])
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
        if "payment_provider" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN payment_provider VARCHAR(24) NOT NULL DEFAULT 'stripe'")
        if "provider_order_id" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN provider_order_id VARCHAR(255)")
        if "provider_amount_minor" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN provider_amount_minor INTEGER")
        if "provider_currency" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN provider_currency VARCHAR(3)")
        conn.exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS ix_checkout_orders_provider_order_id ON checkout_orders (provider_order_id)")
        if "role" not in api_key_columns:
            conn.exec_driver_sql("ALTER TABLE api_keys ADD COLUMN role VARCHAR(32) NOT NULL DEFAULT 'tenant'")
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


def preflight_postgres_evidence_v5_migration(connection):
    """Read-only inspection of the V5 monotonic-mode cache before a migration."""
    if connection.dialect.name != "postgresql":
        raise RuntimeError("PostgreSQL connection is required for evidence V5 preflight")

    schema_name = connection.execute(text("SELECT current_schema()")).scalar_one()
    if not schema_name:
        raise RuntimeError("current PostgreSQL schema is unavailable for evidence V5 preflight")

    inspector = inspect(connection)
    evidence_table_present = inspector.has_table("evidence_records", schema=schema_name)
    mode_cache_table_present = inspector.has_table("ola_evidence_chain_modes", schema=schema_name)
    quoted_schema = connection.dialect.identifier_preparer.quote_schema(schema_name)
    evidence_table = f"{quoted_schema}.evidence_records"
    mode_cache_table = f"{quoted_schema}.ola_evidence_chain_modes"

    report = {
        "schema": schema_name,
        "read_only": True,
        "evidence_table_present": evidence_table_present,
        "mode_cache_table_present": mode_cache_table_present,
        "evidence_record_count": 0,
        "mode_cache_entry_count": 0,
        "orphan_mode_cache_entries": [],
        "missing_mode_cache_entries": [],
        "cache_mismatches": [],
        "mode_cache_mismatch": False,
        "ready_for_operator_review": False,
        "blockers": [],
    }

    def finish():
        report["mode_cache_mismatch"] = bool(
            report["orphan_mode_cache_entries"]
            or report["missing_mode_cache_entries"]
            or report["cache_mismatches"]
            or any(
                code in {
                    "mode_cache_table_missing",
                    "mode_cache_schema_invalid",
                }
                for code in report["blockers"]
            )
        )
        report["ready_for_operator_review"] = not report["blockers"]
        return report

    if evidence_table_present:
        evidence_column_rows = inspector.get_columns(
            "evidence_records", schema=schema_name
        )
        evidence_columns = {
            column["name"]: column for column in evidence_column_rows
        }
        evidence_column_contract = {
            "id": "VARCHAR(36)",
            "tenant_id": "VARCHAR(36)",
            "seq": "INTEGER",
            "record_type": "VARCHAR(100)",
            "payload_json": "TEXT",
            "prev_hash": "VARCHAR(64)",
            "record_hash": "VARCHAR(64)",
        }
        for column_name, expected_type in evidence_column_contract.items():
            column = evidence_columns.get(column_name)
            if (
                column is None
                or str(column["type"]).upper() != expected_type
                or column["nullable"]
            ):
                report["blockers"].append("evidence_records_schema_invalid")
                return finish()

        evidence_primary_key = tuple(
            inspector.get_pk_constraint(
                "evidence_records", schema=schema_name
            ).get("constrained_columns") or ()
        )
        if evidence_primary_key != ("id",):
            report["blockers"].append("evidence_records_schema_invalid")
            return finish()

        evidence_unique_keys = {
            tuple(item.get("column_names") or ())
            for item in inspector.get_unique_constraints(
                "evidence_records", schema=schema_name
            )
        }
        for index in inspector.get_indexes(
            "evidence_records", schema=schema_name
        ):
            index_columns = tuple(index.get("column_names") or ())
            if not index.get("unique") or index_columns != ("tenant_id", "seq"):
                continue
            dialect_options = index.get("dialect_options") or {}
            # A partial UNIQUE index does not protect rows outside its WHERE
            # predicate. PostgreSQL-invalid indexes are reflected but cannot
            # be trusted as an enforced uniqueness contract.
            if dialect_options.get("postgresql_where") is not None:
                continue
            if dialect_options.get("postgresql_invalid") is True:
                continue
            evidence_unique_keys.add(index_columns)
        if ("tenant_id", "seq") not in evidence_unique_keys:
            report["blockers"].append("evidence_records_schema_invalid")
            return finish()

        report["evidence_record_count"] = int(
            connection.execute(text(f"SELECT COUNT(*) FROM {evidence_table}")).scalar_one()
        )

    if not mode_cache_table_present:
        if report["evidence_record_count"] > 0:
            # This is unconditional: V1/V2/V3/V4/V5 labels do not authorize
            # recreating the missing cache or inferring its lost state.
            report["blockers"].append("mode_cache_table_missing")
        return finish()

    mode_column_rows = inspector.get_columns(
        "ola_evidence_chain_modes", schema=schema_name
    )
    mode_columns = {column["name"]: column for column in mode_column_rows}
    required_mode_columns = {"tenant_id", "last_seq", "v5_activated"}
    missing_mode_columns = sorted(required_mode_columns - set(mode_columns))
    if missing_mode_columns:
        report["blockers"].append("mode_cache_schema_invalid")
        return finish()

    mode_column_contract = {
        "tenant_id": "VARCHAR(36)",
        "last_seq": "INTEGER",
        "v5_activated": "BOOLEAN",
    }
    for column_name, expected_type in mode_column_contract.items():
        column = mode_columns[column_name]
        if str(column["type"]).upper() != expected_type or column["nullable"]:
            report["blockers"].append("mode_cache_schema_invalid")
            return finish()
    if getattr(mode_columns["tenant_id"]["type"], "length", None) != 36:
        report["blockers"].append("mode_cache_schema_invalid")
        return finish()
    mode_primary_key = tuple(
        inspector.get_pk_constraint(
            "ola_evidence_chain_modes", schema=schema_name
        ).get("constrained_columns") or ()
    )
    if mode_primary_key != ("tenant_id",):
        report["blockers"].append("mode_cache_schema_invalid")
        return finish()

    mode_rows = connection.execute(text(f"""
        SELECT tenant_id, last_seq, v5_activated
        FROM {mode_cache_table}
        ORDER BY tenant_id
    """)).mappings().all()
    report["mode_cache_entry_count"] = len(mode_rows)

    evidence_by_tenant = {}
    if evidence_table_present:
        valid_v5 = """
            (
                e.payload_json::jsonb ? '__ola_evidence_v5__'
                AND NOT (e.payload_json::jsonb ? '__ola_evidence_v4__')
                AND NOT (e.payload_json::jsonb ? '__ola_evidence_v2__')
                AND CASE
                    WHEN jsonb_typeof(e.payload_json::jsonb -> '__ola_evidence_v5__') = 'object'
                    THEN (
                        SELECT COUNT(*)
                        FROM jsonb_object_keys(e.payload_json::jsonb -> '__ola_evidence_v5__')
                    ) = 4
                    ELSE FALSE
                END
                AND jsonb_typeof(e.payload_json::jsonb -> '__ola_evidence_v5__' -> 'version') = 'number'
                AND e.payload_json::jsonb -> '__ola_evidence_v5__' ->> 'version' = '5'
                AND jsonb_typeof(e.payload_json::jsonb -> '__ola_evidence_v5__' -> 'key_id') = 'string'
                AND length(e.payload_json::jsonb -> '__ola_evidence_v5__' ->> 'key_id') BETWEEN 1 AND 128
                AND jsonb_typeof(e.payload_json::jsonb -> '__ola_evidence_v5__' -> 'record_type') = 'string'
                AND e.payload_json::jsonb -> '__ola_evidence_v5__' ->> 'record_type' = e.record_type
                AND jsonb_typeof(e.payload_json::jsonb -> '__ola_evidence_v5__' -> 'producer') = 'string'
                AND e.payload_json::jsonb -> '__ola_evidence_v5__' ->> 'producer' IN ('ola_runtime', 'tenant_api')
            )
        """
        try:
            evidence_rows = connection.execute(text(f"""
                SELECT e.tenant_id,
                       MAX(e.seq) AS evidence_last_seq,
                       COALESCE(BOOL_OR({valid_v5}), FALSE) AS evidence_v5_activated
                FROM {evidence_table} AS e
                GROUP BY e.tenant_id
            """)).mappings().all()
        except Exception as exc:
            raise RuntimeError(
                "evidence V5 preflight could not inspect the existing evidence payloads"
            ) from exc
        evidence_by_tenant = {
            row["tenant_id"]: {
                "last_seq": int(row["evidence_last_seq"]),
                "v5_activated": bool(row["evidence_v5_activated"]),
            }
            for row in evidence_rows
        }

    mode_tenants = {mode["tenant_id"] for mode in mode_rows}
    for tenant_id, evidence_state in sorted(evidence_by_tenant.items()):
        if tenant_id not in mode_tenants:
            report["missing_mode_cache_entries"].append({
                "tenant_id": tenant_id,
                "evidence_last_seq": evidence_state["last_seq"],
                "evidence_v5_activated": evidence_state["v5_activated"],
                "state": "missing_mode_cache_entry",
            })

    for mode in mode_rows:
        tenant_id = mode["tenant_id"]
        evidence_state = evidence_by_tenant.get(tenant_id)
        if evidence_state is None:
            report["orphan_mode_cache_entries"].append({
                "tenant_id": tenant_id,
                "last_seq": mode["last_seq"],
                "v5_activated": bool(mode["v5_activated"]),
                "state": "orphan_mode_cache_entry",
            })
            continue

        cached_last_seq = int(mode["last_seq"])
        cached_v5_activated = bool(mode["v5_activated"])
        last_seq_mismatch = cached_last_seq != evidence_state["last_seq"]
        v5_activation_mismatch = cached_v5_activated != evidence_state["v5_activated"]
        if last_seq_mismatch or v5_activation_mismatch:
            report["cache_mismatches"].append({
                "tenant_id": tenant_id,
                "cached_last_seq": cached_last_seq,
                "evidence_last_seq": evidence_state["last_seq"],
                "cached_v5_activated": cached_v5_activated,
                "evidence_v5_activated": evidence_state["v5_activated"],
                "last_seq_mismatch": last_seq_mismatch,
                "v5_activation_mismatch": v5_activation_mismatch,
            })

    if report["orphan_mode_cache_entries"]:
        report["blockers"].append("orphan_mode_cache_entries")
    if report["missing_mode_cache_entries"]:
        report["blockers"].append("missing_mode_cache_entries")
    if report["cache_mismatches"]:
        report["blockers"].append("mode_cache_mismatch")
    return finish()

def migrate_postgres_schema(target_engine):
    """Apply the additive ORM baseline and append-only triggers with a migration role."""
    if target_engine.dialect.name != "postgresql":
        raise RuntimeError("PostgreSQL migration URL is required")
    # Register all ORM tables before create_all.
    from . import models  # noqa: F401

    with target_engine.begin() as conn:
        migration_lock = tenant_advisory_lock_key("__ola_schema_migration__")
        conn.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": migration_lock},
        )
        schema_name = conn.execute(text("SELECT current_schema()")).scalar_one()
        if not schema_name:
            raise RuntimeError("current PostgreSQL schema is unavailable for migration preflight")
        quoted_schema = conn.dialect.identifier_preparer.quote_schema(schema_name)
        inspector = inspect(conn)
        # Match trigger write order: evidence_records first, then its monotonic cache.
        # SHARE locks exclude concurrent INSERT/UPDATE/DELETE until this transaction commits.
        for table_name in ("evidence_records", "ola_evidence_chain_modes"):
            if inspector.has_table(table_name, schema=schema_name):
                conn.exec_driver_sql(
                    f"LOCK TABLE {quoted_schema}.{table_name} IN SHARE MODE"
                )
        preflight = preflight_postgres_evidence_v5_migration(conn)
        if not preflight["ready_for_operator_review"]:
            raise RuntimeError(
                "PostgreSQL evidence V5 migration preflight blocked: "
                + ", ".join(preflight["blockers"])
            )
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS ola_schema_migrations (
                version VARCHAR(100) PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """))
        Base.metadata.create_all(bind=conn)
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS task TEXT"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS payment_provider VARCHAR(24) NOT NULL DEFAULT 'stripe'"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS provider_order_id VARCHAR(255)"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS provider_amount_minor INTEGER"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS provider_currency VARCHAR(3)"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_checkout_orders_provider_order_id ON checkout_orders (provider_order_id)"))
        conn.execute(text("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS role VARCHAR(32) NOT NULL DEFAULT 'tenant'"))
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
            "version": "ola_revolut_merchant_v1",
            "description": "Add provider-neutral checkout references and durable Revolut Merchant webhook inbox",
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
