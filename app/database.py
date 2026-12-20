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


def lock_tenant_human_gate_memberships(db, tenant_id):
    """Serialize membership reads with out-of-band grants and revocations.

    PostgreSQL membership mutations acquire the same tenant-scoped
    transaction advisory lock from a database trigger. Runtime keeps SELECT
    only on the membership table; no row UPDATE/SELECT FOR UPDATE privilege
    is required. SQLite BEGIN IMMEDIATE already serializes writers.
    """
    dialect = db.get_bind().dialect.name
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required for a Human Gate membership lock")
    if dialect == "sqlite":
        return
    if dialect == "postgresql":
        db.execute(
            text("""
                SELECT pg_advisory_xact_lock(
                    hashtextextended('ola:human-gate-membership:v1:' || :tenant_id, 0)
                )
            """),
            {"tenant_id": tenant_id},
        )
        return
    raise RuntimeError(f"no Human Gate membership lock policy for database dialect: {dialect}")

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


def verify_sqlite_human_gate_membership_guards(bind):
    """Fail closed unless SQLite membership updates are version-monotonic and undeletable."""
    if bind.dialect.name != "sqlite":
        raise RuntimeError("SQLite Human Gate membership guard verification requires SQLite")
    if not inspect(bind).has_table("human_gate_memberships"):
        raise RuntimeError("SQLite human_gate_memberships table is missing")
    expected = {
        "human_gate_membership_monotonic_update": _SQLITE_HUMAN_GATE_MEMBERSHIP_MONOTONIC_SQL,
        "human_gate_membership_no_delete": _SQLITE_HUMAN_GATE_MEMBERSHIP_NO_DELETE_SQL,
    }
    with bind.connect() as connection:
        actual = {
            row[0]: row[1]
            for row in connection.execute(text("""
                SELECT name, sql FROM sqlite_master
                WHERE type = 'trigger' AND tbl_name = 'human_gate_memberships'
            """)).all()
        }
    if set(actual) != set(expected):
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        raise RuntimeError(
            "SQLite Human Gate membership trigger inventory is not exact: "
            f"missing={missing}, extra={extra}"
        )
    for name, definition in expected.items():
        if _normalized_sql_definition(actual.get(name)) != _normalized_sql_definition(definition):
            raise RuntimeError(f"SQLite Human Gate membership trigger definition is invalid: {name}")


def create_postgres_human_gate_triggers(connection):
    """Install tenant-membership serialization and append-only nonce triggers."""
    connection.exec_driver_sql("""
    CREATE OR REPLACE FUNCTION ola_lock_human_gate_membership_mutation()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $ola$
    DECLARE
        target_tenant_id text;
    BEGIN
        IF TG_OP = 'DELETE' THEN
            target_tenant_id := OLD.tenant_id;
        ELSE
            target_tenant_id := NEW.tenant_id;
        END IF;
        PERFORM pg_advisory_xact_lock(
            hashtextextended('ola:human-gate-membership:v1:' || target_tenant_id, 0)
        );

        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'human_gate_memberships must be revoked by a versioned update; DELETE is prohibited'
                USING ERRCODE = '55000';
        END IF;
        IF TG_OP = 'UPDATE' THEN
            IF (
                NEW.id IS DISTINCT FROM OLD.id
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.issuer IS DISTINCT FROM OLD.issuer
                OR NEW.subject_fingerprint IS DISTINCT FROM OLD.subject_fingerprint
                OR NEW.fingerprint_key_id IS DISTINCT FROM OLD.fingerprint_key_id
                OR NEW.created_at IS DISTINCT FROM OLD.created_at
            ) THEN
                RAISE EXCEPTION 'human_gate_memberships identity fields are immutable'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.membership_version <= OLD.membership_version THEN
                RAISE EXCEPTION 'human_gate_memberships membership_version must strictly increase'
                    USING ERRCODE = '55000';
            END IF;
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

    connection.exec_driver_sql("""
    CREATE OR REPLACE FUNCTION ola_reject_human_gate_truncate()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $ola$
    BEGIN
        IF TG_TABLE_NAME = 'human_gate_memberships' THEN
            RAISE EXCEPTION 'human_gate_memberships cannot be truncated; revoke with a versioned update'
                USING ERRCODE = '55000';
        END IF;
        IF TG_TABLE_NAME = 'human_gate_approval_nonce_ledger' THEN
            RAISE EXCEPTION 'human_gate_approval_nonce_ledger is append-only and cannot be truncated'
                USING ERRCODE = '55000';
        END IF;
        RAISE EXCEPTION 'unexpected Human Gate truncate target: %%', TG_TABLE_NAME
            USING ERRCODE = '55000';
    END;
    $ola$;
    """)
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS human_gate_membership_no_truncate ON human_gate_memberships"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER human_gate_membership_no_truncate
    BEFORE TRUNCATE ON human_gate_memberships
    FOR EACH STATEMENT EXECUTE FUNCTION ola_reject_human_gate_truncate()
    """)
    connection.exec_driver_sql(
        "DROP TRIGGER IF EXISTS human_gate_approval_nonce_no_truncate ON human_gate_approval_nonce_ledger"
    )
    connection.exec_driver_sql("""
    CREATE TRIGGER human_gate_approval_nonce_no_truncate
    BEFORE TRUNCATE ON human_gate_approval_nonce_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION ola_reject_human_gate_truncate()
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

_SQLITE_HUMAN_GATE_APPROVAL_NONCE_NO_UPDATE_SQL = """
CREATE TRIGGER human_gate_approval_nonce_no_update
BEFORE UPDATE ON human_gate_approval_nonce_ledger
BEGIN SELECT RAISE(ABORT, 'human_gate_approval_nonce_ledger is append-only'); END;
"""
_SQLITE_HUMAN_GATE_APPROVAL_NONCE_NO_DELETE_SQL = """
CREATE TRIGGER human_gate_approval_nonce_no_delete
BEFORE DELETE ON human_gate_approval_nonce_ledger
BEGIN SELECT RAISE(ABORT, 'human_gate_approval_nonce_ledger is append-only'); END;
"""

_SQLITE_HUMAN_GATE_MEMBERSHIP_MONOTONIC_SQL = """
CREATE TRIGGER human_gate_membership_monotonic_update
BEFORE UPDATE ON human_gate_memberships
WHEN NEW.id IS NOT OLD.id
  OR NEW.tenant_id IS NOT OLD.tenant_id
  OR NEW.issuer IS NOT OLD.issuer
  OR NEW.subject_fingerprint IS NOT OLD.subject_fingerprint
  OR NEW.fingerprint_key_id IS NOT OLD.fingerprint_key_id
  OR NEW.created_at IS NOT OLD.created_at
  OR NEW.membership_version <= OLD.membership_version
BEGIN
  SELECT RAISE(ABORT, 'Human Gate membership identity is immutable and membership_version must strictly increase');
END;
"""
_SQLITE_HUMAN_GATE_MEMBERSHIP_NO_DELETE_SQL = """
CREATE TRIGGER human_gate_membership_no_delete
BEFORE DELETE ON human_gate_memberships
BEGIN
  SELECT RAISE(ABORT, 'Human Gate memberships must be revoked by a versioned update; DELETE is prohibited');
END;
"""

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
            _SQLITE_HUMAN_GATE_MEMBERSHIP_MONOTONIC_SQL,
            _SQLITE_HUMAN_GATE_MEMBERSHIP_NO_DELETE_SQL,
            _SQLITE_HUMAN_GATE_APPROVAL_NONCE_NO_UPDATE_SQL,
            _SQLITE_HUMAN_GATE_APPROVAL_NONCE_NO_DELETE_SQL,
        )
        with target.begin() as conn:
            for statement in statements:
                if statement.lstrip().startswith("CREATE TABLE "):
                    idempotent = statement.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
                else:
                    idempotent = statement.replace("CREATE TRIGGER ", "CREATE TRIGGER IF NOT EXISTS ", 1)
                conn.exec_driver_sql(idempotent)
        verify_sqlite_evidence_guards(target)
        verify_sqlite_human_gate_membership_guards(target)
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
            "approval_record_hash", "signed_approval_principal_id",
            "signed_approval_envelope_json", "created_at", "approved_at",
        },
        "human_gate_memberships": {
            "id", "tenant_id", "issuer", "subject_fingerprint", "fingerprint_key_id",
            "role", "membership_version", "active", "revoked_at", "created_at",
        },
        "human_gate_approval_nonce_ledger": {
            "id", "tenant_id", "approval_id", "nonce", "operation_id", "action",
            "resource_type", "resource_id", "envelope_sha256", "consumed_at",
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
        revolut_schema_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_revolut_merchant_v1"}).first()
        v5_guard_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_evidence_v5_monotonic_writer_v1"}).first()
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


def verify_postgres_human_gate_schema(bind, *, enforce_runtime_privileges=True):
    """Fail closed unless Human Gate membership and nonce controls are exact."""
    if bind.dialect.name != "postgresql":
        return

    with bind.connect() as conn:
        versions = (
            "ola_human_gate_membership_v1",
            "ola_human_gate_membership_rls_v1",
            "ola_human_gate_approval_nonce_v1",
            "ola_human_gate_approval_nonce_rls_v1",
            "ola_human_gate_membership_lock_v1",
            "ola_human_gate_membership_monotonic_v1",
            "ola_human_gate_truncate_guards_v1",
            "ola_signed_human_gate_approval_v1",
            "ola_signed_human_gate_approver_principal_v1",
        )
        for version in versions:
            row = conn.execute(
                text("SELECT 1 FROM ola_schema_migrations WHERE version = :version"),
                {"version": version},
            ).first()
            if row is None:
                raise RuntimeError(f"PostgreSQL Human Gate migration version is missing: {version}")

        def read_rls(table_name, policy_name):
            return conn.execute(text("""
                SELECT c.relrowsecurity,
                       c.relforcerowsecurity,
                       pg_get_userbyid(c.relowner) AS table_owner,
                       r.rolname AS current_role,
                       r.rolsuper,
                       r.rolbypassrls,
                       r.rolcreaterole,
                       r.rolcreatedb,
                       r.rolreplication,
                       pg_has_role(current_user, c.relowner, 'MEMBER') AS member_of_table_owner,
                       EXISTS (
                           SELECT 1
                           FROM pg_roles AS privileged_role
                           WHERE (privileged_role.rolsuper OR privileged_role.rolbypassrls)
                             AND pg_has_role(current_user, privileged_role.oid, 'MEMBER')
                       ) AS member_of_superuser_or_bypassrls_role,
                       EXISTS (
                           SELECT 1
                           FROM pg_roles AS privileged_role
                           WHERE (
                               privileged_role.rolcreaterole
                               OR privileged_role.rolcreatedb
                               OR privileged_role.rolreplication
                           )
                             AND pg_has_role(current_user, privileged_role.oid, 'MEMBER')
                       ) AS member_of_ddl_or_replication_role,
                       p.polname,
                       p.polcmd,
                       p.polpermissive,
                       array_to_string(p.polroles, ',') AS policy_roles,
                       pg_get_expr(p.polqual, p.polrelid) AS using_expression,
                       pg_get_expr(p.polwithcheck, p.polrelid) AS check_expression,
                       (SELECT count(*) FROM pg_policy AS all_policies
                        WHERE all_policies.polrelid = c.oid) AS policy_count
                FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                JOIN pg_roles AS r ON r.rolname = current_user
                LEFT JOIN pg_policy AS p
                  ON p.polrelid = c.oid
                 AND p.polname = :policy_name
                WHERE c.relname = :table_name
                  AND n.nspname = current_schema()
            """), {"table_name": table_name, "policy_name": policy_name}).one_or_none()

        membership_rls = read_rls(
            "human_gate_memberships", "human_gate_memberships_tenant_isolation"
        )
        nonce_rls = read_rls(
            "human_gate_approval_nonce_ledger", "human_gate_approval_nonce_tenant_isolation"
        )
        for label, item in (("membership", membership_rls), ("approval nonce", nonce_rls)):
            if item is None or not item.relrowsecurity or not item.relforcerowsecurity:
                raise RuntimeError(f"PostgreSQL Human Gate {label} RLS must be enabled and forced")

        def normalize_rls_expression(value):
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

        expected_expression = "tenant_id::text=current_setting('ola.human_gate_tenant_id',true)"
        for label, item, policy_name in (
            ("membership", membership_rls, "human_gate_memberships_tenant_isolation"),
            ("approval nonce", nonce_rls, "human_gate_approval_nonce_tenant_isolation"),
        ):
            if (
                item.polname != policy_name
                or item.polcmd != "*"
                or item.polpermissive is not True
                or item.policy_roles != "0"
                or item.policy_count != 1
                or normalize_rls_expression(item.using_expression) != expected_expression
                or normalize_rls_expression(item.check_expression) != expected_expression
            ):
                raise RuntimeError(
                    f"PostgreSQL Human Gate {label} RLS policy is missing, duplicated or invalid (semantic mismatch)"
                )
            if enforce_runtime_privileges and (
                item.table_owner == item.current_role
                or item.rolsuper
                or item.rolbypassrls
                or item.member_of_table_owner
                or item.member_of_superuser_or_bypassrls_role
            ):
                raise RuntimeError(
                    f"PostgreSQL Human Gate {label} runtime role must not own/inherit table ownership or inherit SUPERUSER/BYPASSRLS"
                )

            if enforce_runtime_privileges and (
                item.rolcreaterole or item.rolcreatedb or item.rolreplication or item.member_of_ddl_or_replication_role
            ):
                raise RuntimeError(
                    f"PostgreSQL Human Gate {label} runtime role must not have or inherit CREATEROLE/CREATEDB/REPLICATION"
                )

        if enforce_runtime_privileges:
            membership_privileges = conn.execute(text("""
                SELECT has_table_privilege(current_user, 'human_gate_memberships', 'SELECT'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'INSERT'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'UPDATE'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'DELETE'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'TRUNCATE'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'REFERENCES'),
                       has_table_privilege(current_user, 'human_gate_memberships', 'TRIGGER')
            """)).one()
            if not membership_privileges[0] or any(membership_privileges[1:]):
                raise RuntimeError(
                    "PostgreSQL Human Gate membership table must be SELECT-only for runtime role (no DML, TRUNCATE, REFERENCES or TRIGGER)"
                )

            nonce_privileges = conn.execute(text("""
                SELECT has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'SELECT'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'INSERT'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'UPDATE'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'DELETE'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'TRUNCATE'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'REFERENCES'),
                       has_table_privilege(current_user, 'human_gate_approval_nonce_ledger', 'TRIGGER')
            """)).one()
            if not nonce_privileges[0] or not nonce_privileges[1] or any(nonce_privileges[2:]):
                raise RuntimeError(
                    "PostgreSQL Human Gate approval nonce ledger requires SELECT/INSERT only for runtime role (no UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER)"
                )

        trigger_rows = conn.execute(text("""
            SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid), p.proname,
                   pg_get_functiondef(p.oid), t.tgenabled, p.prosecdef, p.proconfig,
                   pg_has_role(current_user, p.proowner, 'MEMBER') AS function_owner_membership,
                   (function_n.nspname = n.nspname) AS function_schema_matches,
                   lang.lanname, p.pronargs, pg_get_function_result(p.oid)
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            JOIN pg_namespace AS function_n ON function_n.oid = p.pronamespace
            JOIN pg_language AS lang ON lang.oid = p.prolang
            WHERE n.nspname = current_schema()
              AND c.relname IN ('human_gate_memberships', 'human_gate_approval_nonce_ledger')
              AND NOT t.tgisinternal
            ORDER BY c.relname, t.tgname
        """)).all()
        definitions = {
            (row[0], row[1]): (
                row[2], row[3], row[4], row[5], row[6], row[7], row[8],
                row[9], row[10], row[11], row[12],
            )
            for row in trigger_rows
        }
        expected = {
            ("human_gate_memberships", "human_gate_membership_tenant_lock"),
            ("human_gate_memberships", "human_gate_membership_no_truncate"),
            ("human_gate_approval_nonce_ledger", "human_gate_approval_nonce_no_update"),
            ("human_gate_approval_nonce_ledger", "human_gate_approval_nonce_no_delete"),
            ("human_gate_approval_nonce_ledger", "human_gate_approval_nonce_no_truncate"),
        }
        if set(definitions) != expected:
            raise RuntimeError("PostgreSQL Human Gate membership/nonce trigger inventory is not exact")

        for key in expected:
            (
                trigger_def, function_name, function_def, trigger_enabled,
                function_is_security_definer, function_config, function_owner_membership,
                function_schema_matches, function_language, function_arg_count,
                function_result_type,
            ) = definitions[key]
            trigger_upper = re.sub(r"\s+", " ", trigger_def).upper()
            function_upper = re.sub(r"\s+", " ", function_def).upper()
            if trigger_enabled not in ("O", "A"):
                raise RuntimeError(
                    f"PostgreSQL Human Gate trigger is disabled for {key[0]}.{key[1]}"
                )
            if enforce_runtime_privileges and function_owner_membership:
                raise RuntimeError(
                    "PostgreSQL runtime role must not own or inherit ownership of Human Gate trigger functions"
                )
            if (
                function_is_security_definer is not False
                or function_config not in (None, [])
                or function_schema_matches is not True
                or function_language != "plpgsql"
                or function_arg_count != 0
                or function_result_type != "trigger"
            ):
                raise RuntimeError(
                    f"PostgreSQL Human Gate trigger function contract is invalid: {function_name}"
                )
            if key == ("human_gate_memberships", "human_gate_membership_tenant_lock"):
                valid = (
                    "BEFORE" in trigger_upper
                    and all(event in trigger_upper for event in ("INSERT", "UPDATE", "DELETE"))
                    and function_name == "ola_lock_human_gate_membership_mutation"
                    and "PG_ADVISORY_XACT_LOCK" in function_upper
                    and "'OLA:HUMAN-GATE-MEMBERSHIP:V1:'" in function_upper
                    and "NEW.ID IS DISTINCT FROM OLD.ID" in function_upper
                    and "NEW.TENANT_ID IS DISTINCT FROM OLD.TENANT_ID" in function_upper
                    and "NEW.ISSUER IS DISTINCT FROM OLD.ISSUER" in function_upper
                    and "NEW.SUBJECT_FINGERPRINT IS DISTINCT FROM OLD.SUBJECT_FINGERPRINT" in function_upper
                    and "NEW.FINGERPRINT_KEY_ID IS DISTINCT FROM OLD.FINGERPRINT_KEY_ID" in function_upper
                    and "NEW.CREATED_AT IS DISTINCT FROM OLD.CREATED_AT" in function_upper
                    and "NEW.MEMBERSHIP_VERSION <= OLD.MEMBERSHIP_VERSION" in function_upper
                    and "DELETE IS PROHIBITED" in function_upper
                    and "USING ERRCODE = '55000'" in function_upper
                )
            elif key[1].endswith("no_truncate"):
                expected_table_message = (
                    "HUMAN_GATE_MEMBERSHIPS CANNOT BE TRUNCATED"
                    if key[0] == "human_gate_memberships"
                    else "HUMAN_GATE_APPROVAL_NONCE_LEDGER IS APPEND-ONLY AND CANNOT BE TRUNCATED"
                )
                valid = (
                    "BEFORE TRUNCATE" in trigger_upper
                    and function_name == "ola_reject_human_gate_truncate"
                    and "TG_TABLE_NAME" in function_upper
                    and expected_table_message in function_upper
                    and "USING ERRCODE = '55000'" in function_upper
                )
            else:
                expected_action = "BEFORE UPDATE" if key[1].endswith("no_update") else "BEFORE DELETE"
                valid = (
                    expected_action in trigger_upper
                    and function_name == "ola_reject_human_gate_approval_nonce_mutation"
                    and "RAISE EXCEPTION 'HUMAN_GATE_APPROVAL_NONCE_LEDGER IS APPEND-ONLY'" in function_upper
                    and "USING ERRCODE = '55000'" in function_upper
                )
            if not valid:
                raise RuntimeError(
                    f"PostgreSQL Human Gate trigger definition is invalid for {key[0]}.{key[1]}"
                )

def _migrate_sqlite_private_order_tasks(bind):
    """Move legacy task copies from StripeEvent into the private OLA order row."""
    inspector = inspect(bind)
    order_columns = {column["name"] for column in inspector.get_columns("checkout_orders")}
    api_key_columns = {column["name"] for column in inspector.get_columns("api_keys")}
    control_columns = {column["name"] for column in inspector.get_columns("checkout_order_controls")}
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
        if "signed_approval_principal_id" not in control_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_order_controls ADD COLUMN signed_approval_principal_id VARCHAR(36)")
        if "signed_approval_envelope_json" not in control_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_order_controls ADD COLUMN signed_approval_envelope_json TEXT")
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


def create_postgres_human_gate_approval_nonce_rls(connection):
    """Force tenant isolation for durable Human Gate nonce consumption."""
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
        USING (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
        WITH CHECK (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
    """)

def prepare_runtime_schema():
    """Prepare SQLite locally; PostgreSQL is migrated out-of-band and only verified at runtime."""
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(bind=engine)
        _migrate_sqlite_private_order_tasks(engine)
        install_append_only_triggers(engine)
        return
    if engine.dialect.name == "postgresql":
        verify_postgres_schema(engine)
        verify_postgres_human_gate_schema(engine)
        return
    raise RuntimeError(f"unsupported runtime database dialect: {engine.dialect.name}")


def _restrict_postgres_runtime_privileges(connection, runtime_role):
    """Apply the exact least-privilege contract to OLA protected tables."""
    role_name = (runtime_role or "").strip()
    if not role_name:
        raise RuntimeError("OLA_DATABASE_RUNTIME_ROLE must be a non-empty PostgreSQL role")
    role_exists = connection.execute(
        text("SELECT 1 FROM pg_roles WHERE rolname = :role_name"),
        {"role_name": role_name},
    ).first()
    if role_exists is None:
        raise RuntimeError(f"PostgreSQL runtime role does not exist: {role_name}")
    current_role = connection.execute(text("SELECT current_user")).scalar_one()
    if role_name == current_role:
        raise RuntimeError("PostgreSQL migration and runtime roles must be separate")
    schema_name = connection.execute(text("SELECT current_schema()")).scalar_one_or_none()
    if not schema_name:
        raise RuntimeError("PostgreSQL migration schema could not be resolved")
    preparer = connection.dialect.identifier_preparer
    quoted_schema = preparer.quote(schema_name)
    quoted_role = preparer.quote(role_name)
    connection.exec_driver_sql(
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA {quoted_schema} REVOKE ALL ON TABLES FROM PUBLIC"
    )
    connection.exec_driver_sql(
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA {quoted_schema} REVOKE ALL ON TABLES FROM {quoted_role}"
    )
    privileges = {
        "evidence_records": ("SELECT", "INSERT"),
        "ola_evidence_chain_modes": ("SELECT",),
        "ola_schema_migrations": ("SELECT",),
        "human_gate_memberships": ("SELECT",),
        "human_gate_approval_nonce_ledger": ("SELECT", "INSERT"),
    }
    for table_name, grants in privileges.items():
        quoted_table = f"{quoted_schema}.{preparer.quote(table_name)}"
        connection.exec_driver_sql(
            f"REVOKE ALL PRIVILEGES ON TABLE {quoted_table} FROM PUBLIC, {quoted_role}"
        )
        connection.exec_driver_sql(
            f"GRANT {', '.join(grants)} ON TABLE {quoted_table} TO {quoted_role}"
        )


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
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS payment_provider VARCHAR(24) NOT NULL DEFAULT 'stripe'"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS provider_order_id VARCHAR(255)"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS provider_amount_minor INTEGER"))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS provider_currency VARCHAR(3)"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_checkout_orders_provider_order_id ON checkout_orders (provider_order_id)"))
        conn.execute(text("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS role VARCHAR(32) NOT NULL DEFAULT 'tenant'"))
        conn.execute(text("ALTER TABLE checkout_order_controls ADD COLUMN IF NOT EXISTS signed_approval_envelope_json TEXT"))
        conn.execute(text("ALTER TABLE checkout_order_controls ADD COLUMN IF NOT EXISTS signed_approval_principal_id VARCHAR(36)"))
        conn.execute(text("""
            UPDATE checkout_orders AS orders
            SET task = events.task
            FROM stripe_events AS events
            WHERE orders.payment_event_id = events.event_id
              AND orders.task IS NULL AND events.task IS NOT NULL
        """))
        conn.execute(text("UPDATE stripe_events SET task = NULL WHERE task IS NOT NULL"))
        create_postgres_append_only_triggers(conn)
        create_postgres_human_gate_triggers(conn)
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
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_membership_v1", "description": "Add OLA-owned OIDC subject membership registry"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_membership_rls_v1", "description": "Force transaction-scoped tenant isolation for Human Gate memberships"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_approval_nonce_v1", "description": "Add append-only one-time signed Human Gate approval nonce ledger"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_approval_nonce_rls_v1", "description": "Force transaction-scoped tenant isolation for Human Gate nonce records"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_membership_lock_v1", "description": "Serialize Human Gate membership mutations with authorization reads"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_membership_monotonic_v1", "description": "Require immutable Human Gate principal identity and monotonic membership versions"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_human_gate_truncate_guards_v1", "description": "Block TRUNCATE of Human Gate membership and nonce ledgers"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_signed_human_gate_approval_v1", "description": "Persist immutable Signed Approval v1 envelope on paid-order controls"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_signed_human_gate_approver_principal_v1", "description": "Separate signed OIDC approver principals from API-key identities"})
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
    with target_engine.begin() as conn:
        _restrict_postgres_runtime_privileges(
            conn, os.getenv("OLA_DATABASE_RUNTIME_ROLE", "ola_runtime")
        )
    verify_postgres_schema(target_engine, enforce_runtime_privileges=False)
    verify_postgres_human_gate_schema(target_engine, enforce_runtime_privileges=False)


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
