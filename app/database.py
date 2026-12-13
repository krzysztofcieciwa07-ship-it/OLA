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
            _SQLITE_HUMAN_GATE_APPROVAL_NONCE_NO_UPDATE_SQL,
            _SQLITE_HUMAN_GATE_APPROVAL_NONCE_NO_DELETE_SQL,
            _SQLITE_HUMAN_GATE_MEMBERSHIP_MONOTONIC_SQL,
            _SQLITE_HUMAN_GATE_MEMBERSHIP_NO_DELETE_SQL,
        )
        # Runtime startup can happen in several processes at once (API workers,
        # task workers and the test multiprocess probe). Serialize schema checks
        # before any DDL. Never DROP a Human Gate guard during ordinary startup:
        # a concurrent process could otherwise observe a missing guard.
        with target.connect() as conn:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                for statement in statements:
                    if statement.lstrip().startswith("CREATE TABLE "):
                        idempotent = statement.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
                    else:
                        idempotent = statement.replace("CREATE TRIGGER ", "CREATE TRIGGER IF NOT EXISTS ", 1)
                    conn.exec_driver_sql(idempotent)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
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
        "checkout_orders": {
            "id", "tenant_id", "idempotency_key_hash", "request_hash", "task", "status",
            "created_at", "stripe_session_id", "checkout_url", "payment_event_id",
            "payment_result_json",
        },
        "checkout_order_controls": {
            "id", "order_id", "tenant_id", "requester_id", "status",
            "payment_evidence_id", "approver_id", "signed_approval_principal_id",
            "approval_reason", "approved_tip_hash", "approval_record_hash",
            "signed_approval_envelope_json", "created_at", "approved_at",
        },
        "checkout_execution_jobs": {
            "id", "tenant_id", "order_id", "approval_record_hash", "task", "status",
            "attempt_count", "claim_token", "started_at", "finished_at", "run_id",
            "result_json", "error_code", "created_at",
        },
        "checkout_report_reviews": {
            "id", "order_id", "tenant_id", "reviewer_id", "status", "report_sha256",
            "reviewed_tip_hash", "reason", "approval_evidence_id", "reviewed_at",
            "delivery_evidence_id", "delivered_at", "signed_reviewer_principal_id",
            "signed_approval_envelope_json", "signed_approval_envelope_sha256",
            "signed_approval_id", "signed_operation_id", "nonce_ledger_id",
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

    control_columns = {
        column["name"]: column
        for column in inspector.get_columns("checkout_order_controls")
    }
    signed_approver_column = control_columns["signed_approval_principal_id"]
    if str(signed_approver_column["type"]).upper() != "VARCHAR(36)" or not signed_approver_column["nullable"]:
        raise RuntimeError(
            "PostgreSQL checkout_order_controls.signed_approval_principal_id must be nullable VARCHAR(36)"
        )
    signed_approver_foreign_keys = [
        fk for fk in inspector.get_foreign_keys("checkout_order_controls")
        if "signed_approval_principal_id" in (fk.get("constrained_columns") or [])
    ]
    if signed_approver_foreign_keys:
        raise RuntimeError(
            "PostgreSQL signed OIDC approver principal must not be coupled to an API-key foreign key"
        )
 
    report_review_column_contract = {
        "reviewer_id": ("VARCHAR(36)", True),
        "signed_reviewer_principal_id": ("VARCHAR(36)", True),
        "signed_approval_envelope_json": ("TEXT", True),
        "signed_approval_envelope_sha256": ("VARCHAR(64)", True),
        "signed_approval_id": ("VARCHAR(36)", True),
        "signed_operation_id": ("VARCHAR(36)", True),
        "nonce_ledger_id": ("VARCHAR(36)", True),
    }
    report_review_columns = {
        column["name"]: column
        for column in inspector.get_columns("checkout_report_reviews")
    }
    for column_name, (expected_type, expected_nullable) in report_review_column_contract.items():
        column = report_review_columns.get(column_name)
        if (
            column is None
            or str(column["type"]).upper() != expected_type
            or column["nullable"] is not expected_nullable
        ):
            raise RuntimeError(
                f"PostgreSQL checkout_report_reviews.{column_name} has an invalid type or nullability contract"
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

    human_gate_column_contracts = {
        "human_gate_memberships": {
            "id": ("VARCHAR(36)", False),
            "tenant_id": ("VARCHAR(36)", False),
            "issuer": ("VARCHAR(512)", False),
            "subject_fingerprint": ("VARCHAR(64)", False),
            "fingerprint_key_id": ("VARCHAR(128)", False),
            "role": ("VARCHAR(32)", False),
            "membership_version": ("INTEGER", False),
            "active": ("BOOLEAN", False),
            "revoked_at": ("INTEGER", True),
            "created_at": ("INTEGER", False),
        },
        "human_gate_approval_nonce_ledger": {
            "id": ("VARCHAR(36)", False),
            "tenant_id": ("VARCHAR(36)", False),
            "approval_id": ("VARCHAR(36)", False),
            "nonce": ("VARCHAR(36)", False),
            "operation_id": ("VARCHAR(36)", False),
            "action": ("VARCHAR(64)", False),
            "resource_type": ("VARCHAR(64)", False),
            "resource_id": ("VARCHAR(128)", False),
            "envelope_sha256": ("VARCHAR(64)", False),
            "consumed_at": ("INTEGER", False),
        },
    }
    for table_name, expected_columns in human_gate_column_contracts.items():
        actual_columns = {
            column["name"]: column
            for column in inspector.get_columns(table_name)
        }
        if set(actual_columns) != set(expected_columns):
            missing = sorted(set(expected_columns) - set(actual_columns))
            unexpected = sorted(set(actual_columns) - set(expected_columns))
            raise RuntimeError(
                f"PostgreSQL {table_name} column inventory is not exact: "
                f"missing={missing}, unexpected={unexpected}"
            )
        for column_name, (expected_type, expected_nullable) in expected_columns.items():
            column = actual_columns.get(column_name)
            if (
                column is None
                or str(column["type"]).upper() != expected_type
                or column["nullable"] is not expected_nullable
            ):
                raise RuntimeError(
                    f"PostgreSQL {table_name}.{column_name} has an invalid type or nullability contract"
                )

    expected_foreign_keys = {
        "human_gate_memberships": {("tenant_id", "tenants", ("id",))},
        "human_gate_approval_nonce_ledger": {("tenant_id", "tenants", ("id",))},
    }
    for table_name, expected in expected_foreign_keys.items():
        foreign_key_rows = inspector.get_foreign_keys(table_name)
        actual_foreign_keys = {
            (
                tuple(fk.get("constrained_columns") or ())[0]
                if len(fk.get("constrained_columns") or ()) == 1 else None,
                fk.get("referred_table"),
                tuple(fk.get("referred_columns") or ()),
            )
            for fk in foreign_key_rows
        }
        if table_name in {"human_gate_memberships", "human_gate_approval_nonce_ledger"}:
            if (
                actual_foreign_keys != expected
                or len(foreign_key_rows) != len(expected)
            ):
                raise RuntimeError(
                    f"PostgreSQL {table_name} foreign-key inventory is not exact"
                )
        elif not expected.issubset(actual_foreign_keys):
            raise RuntimeError(
                f"PostgreSQL {table_name} is missing the required tenant foreign key"
            )

    expected_checks = {
        "human_gate_memberships": {
            "ck_human_gate_membership_role": (
                "role", "'requester'", "'execution_approver'", "'report_reviewer'",
            ),
            "ck_human_gate_membership_version": (
                "membership_version", ">=1",
            ),
            "ck_human_gate_membership_revocation": (
                "active", "revoked_at", "isnull", "isnotnull", "or",
            ),
        },
        "human_gate_approval_nonce_ledger": {
            "ck_human_gate_approval_nonce_action": (
                "action", "'EXECUTE_PAID_ORDER'", "'APPROVE_CUSTOMER_REPORT'",
            ),
            "ck_human_gate_approval_nonce_envelope_digest": (
                "length", "envelope_sha256", "64",
            ),
        },
    }
    expected_boolean_operators = {
        "ck_human_gate_membership_role": {"and": 0, "or": 0, "not": 0, "true": 0, "false": 0},
        "ck_human_gate_membership_version": {"and": 0, "or": 0, "not": 0, "true": 0, "false": 0},
        "ck_human_gate_membership_revocation": {"and": 2, "or": 1, "not": 1, "true": 1, "false": 1},
        "ck_human_gate_approval_nonce_action": {"and": 0, "or": 0, "not": 0, "true": 0, "false": 0},
        "ck_human_gate_approval_nonce_envelope_digest": {"and": 0, "or": 0, "not": 0, "true": 0, "false": 0},
    }
    forbidden_semantic_wrappers = (
        "case", "when", "then", "else", "end",
        "coalesce", "nullif", "greatest", "least",
    )
    expected_identifier_counts = {
        "ck_human_gate_membership_role": {"role": 1},
        "ck_human_gate_membership_version": {"membership_version": 1},
        "ck_human_gate_membership_revocation": {"active": 2, "revoked_at": 2},
        "ck_human_gate_approval_nonce_action": {"action": 1},
        "ck_human_gate_approval_nonce_envelope_digest": {"length": 1, "envelope_sha256": 1},
    }
    expected_string_literals = {
        "ck_human_gate_membership_role": [
            "requester", "execution_approver", "report_reviewer",
        ],
        "ck_human_gate_approval_nonce_action": [
            "execute_paid_order", "approve_customer_report",
        ],
    }
    exact_flat_expressions = {
        "ck_human_gate_membership_version": "membership_version>=1",
        "ck_human_gate_membership_revocation": (
            "active=trueandrevoked_atisnulloractive=falseandrevoked_atisnotnull"
        ),
        "ck_human_gate_approval_nonce_envelope_digest": "lengthenvelope_sha256=64",
    }
    for table_name, constraints in expected_checks.items():
        actual_checks = {
            item.get("name"): (
                re.sub(
                    r"\s+", "", str(item.get("sqltext") or "").lower()
                ).replace("::character varying", "").replace("::text", ""),
                str(item.get("sqltext") or "").lower(),
            )
            for item in inspector.get_check_constraints(table_name)
        }
        if set(actual_checks) != set(constraints):
            missing = sorted(set(constraints) - set(actual_checks))
            unexpected = sorted(set(actual_checks) - set(constraints))
            raise RuntimeError(
                f"PostgreSQL {table_name} check constraint inventory is not exact: "
                f"missing={missing}, unexpected={unexpected}"
            )
        for constraint_name, required_fragments in constraints.items():
            actual = actual_checks.get(constraint_name)
            if actual is None:
                raise RuntimeError(
                    f"PostgreSQL {table_name} check constraint is missing or invalid: {constraint_name}"
                )
            expression, raw_expression = actual
            expected_operators = expected_boolean_operators[constraint_name]
            for operator, count in expected_operators.items():
                actual_count = len(re.findall(rf"\b{operator}\b", raw_expression))
                if actual_count != count:
                    raise RuntimeError(
                        f"PostgreSQL {table_name} check constraint has unexpected boolean operators: {constraint_name}"
                    )
            for wrapper in forbidden_semantic_wrappers:
                if re.search(rf"\b{wrapper}\b", raw_expression):
                    raise RuntimeError(
                        f"PostgreSQL {table_name} check constraint uses a forbidden semantic wrapper: {constraint_name}"
                    )
            for identifier, count in expected_identifier_counts.get(constraint_name, {}).items():
                actual_count = len(re.findall(rf"\b{identifier}\b", raw_expression))
                if actual_count != count:
                    raise RuntimeError(
                        f"PostgreSQL {table_name} check constraint has unexpected identifier multiplicity: {constraint_name}"
                    )
            expected_literals = expected_string_literals.get(constraint_name)
            if expected_literals is not None:
                actual_literals = re.findall(r"'((?:''|[^'])*)'", raw_expression)
                if sorted(actual_literals) != sorted(expected_literals):
                    raise RuntimeError(
                        f"PostgreSQL {table_name} check constraint has unexpected literal values: {constraint_name}"
                    )
            expected_flat = exact_flat_expressions.get(constraint_name)
            if expected_flat is not None:
                flat_expression = expression.replace("(", "").replace(")", "")
                if flat_expression != expected_flat:
                    raise RuntimeError(
                        f"PostgreSQL {table_name} check constraint does not match its exact comparison contract: {constraint_name}"
                    )
            if any(fragment.lower() not in expression for fragment in required_fragments):
                raise RuntimeError(
                    f"PostgreSQL {table_name} check constraint is missing or invalid: {constraint_name}"
                )

    expected_primary_keys = {
        "evidence_records": ("id",),
        "ola_evidence_chain_modes": ("tenant_id",),
        "human_gate_memberships": ("id",),
        "human_gate_approval_nonce_ledger": ("id",),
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
        "checkout_report_reviews": {("order_id",)},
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
        if table_name in {"human_gate_memberships", "human_gate_approval_nonce_ledger"}:
            if actual != expected:
                raise RuntimeError(
                    f"PostgreSQL {table_name} unique constraint/index inventory is not exact"
                )
        elif not expected.issubset(actual):
            raise RuntimeError(f"PostgreSQL table {table_name} is missing required unique constraints/indexes")

    expected_report_review_indexes = {
        "uq_checkout_report_reviews_signed_approval_id": (
            "signed_approval_id", "signed_approval_idisnotnull",
        ),
        "uq_checkout_report_reviews_signed_operation_id": (
            "signed_operation_id", "signed_operation_idisnotnull",
        ),
        "uq_checkout_report_reviews_nonce_ledger_id": (
            "nonce_ledger_id", "nonce_ledger_idisnotnull",
        ),
    }
    actual_report_review_indexes = {}
    for index in inspector.get_indexes("checkout_report_reviews"):
        name = index.get("name")
        if name not in expected_report_review_indexes:
            continue
        columns = tuple(index.get("column_names") or ())
        options = index.get("dialect_options") or {}
        predicate = re.sub(
            r"\s+", "", str(options.get("postgresql_where") or "").lower()
        ).replace('"', "")
        while predicate.startswith("(") and predicate.endswith(")"):
            predicate = predicate[1:-1]
        actual_report_review_indexes[name] = (
            bool(index.get("unique")),
            columns,
            predicate,
            options.get("postgresql_invalid") is True,
        )
    for name, (column_name, expected_predicate) in expected_report_review_indexes.items():
        actual = actual_report_review_indexes.get(name)
        if actual != (True, (column_name,), expected_predicate, False):
            raise RuntimeError(
                f"PostgreSQL signed report approval unique index is invalid: {name}"
            )

    with bind.connect() as conn:
        applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_paid_order_report_review_v3"}).first()
        v5_guard_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_evidence_v5_monotonic_writer_v1"}).first()
        signed_report_approval_applied = conn.execute(text(
            "SELECT 1 FROM ola_schema_migrations WHERE version = :version"
        ), {"version": "ola_signed_customer_report_approval_v1"}).first()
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
                       has_schema_privilege(current_user, current_schema(), 'CREATE'),
                       has_table_privilege(current_user, 'ola_evidence_chain_modes', 'TRIGGER'),
                       has_table_privilege(current_user, 'evidence_records', 'REFERENCES'),
                       has_table_privilege(current_user, 'ola_evidence_chain_modes', 'REFERENCES')
            """)).one()
        else:
            evidence_privileges = (False,) * 12
    if applied is None or v5_guard_applied is None:
        raise RuntimeError("PostgreSQL schema migration version is missing")
    if signed_report_approval_applied is None:
        raise RuntimeError("PostgreSQL signed customer-report approval migration version is missing")
    if enforce_runtime_privileges and any(evidence_privileges[:3]):
        raise RuntimeError("PostgreSQL runtime role must not have UPDATE, DELETE or TRUNCATE on evidence_records")
    if enforce_runtime_privileges and any(evidence_privileges[3:7]):
        raise RuntimeError("PostgreSQL runtime role must not mutate ola_evidence_chain_modes")
    if enforce_runtime_privileges and evidence_privileges[7]:
        raise RuntimeError("PostgreSQL runtime role must not have TRIGGER on evidence_records")
    if enforce_runtime_privileges and evidence_privileges[9]:
        raise RuntimeError("PostgreSQL runtime role must not have TRIGGER on ola_evidence_chain_modes")
    if enforce_runtime_privileges and any(evidence_privileges[10:12]):
        raise RuntimeError("PostgreSQL runtime role must not have REFERENCES on protected evidence tables")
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

    verify_postgres_human_gate_schema(bind, enforce_runtime_privileges=enforce_runtime_privileges)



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
    report_review_columns = {
        column["name"] for column in inspector.get_columns("checkout_report_reviews")
    }
    with bind.begin() as conn:
        if "task" not in order_columns:
            conn.exec_driver_sql("ALTER TABLE checkout_orders ADD COLUMN task TEXT")
        if "role" not in api_key_columns:
            conn.exec_driver_sql("ALTER TABLE api_keys ADD COLUMN role VARCHAR(32) NOT NULL DEFAULT 'tenant'")
        if "signed_approval_principal_id" not in control_columns:
            conn.exec_driver_sql(
                "ALTER TABLE checkout_order_controls ADD COLUMN signed_approval_principal_id VARCHAR(36)"
            )
        # Older local SQLite databases may predate the signed-report package.
        # New signed report approvals are PostgreSQL-only, but the ORM must be
        # able to read legacy reports without failing on missing columns.
        report_review_additions = {
            "signed_reviewer_principal_id": "VARCHAR(36)",
            "signed_approval_envelope_json": "TEXT",
            "signed_approval_envelope_sha256": "VARCHAR(64)",
            "signed_approval_id": "VARCHAR(36)",
            "signed_operation_id": "VARCHAR(36)",
            "nonce_ledger_id": "VARCHAR(36)",
        }
        for column_name, column_type in report_review_additions.items():
            if column_name not in report_review_columns:
                conn.exec_driver_sql(
                    f"ALTER TABLE checkout_report_reviews ADD COLUMN {column_name} {column_type}"
                )
        conn.exec_driver_sql("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_report_reviews_signed_approval_id
            ON checkout_report_reviews(signed_approval_id)
            WHERE signed_approval_id IS NOT NULL
        """)
        conn.exec_driver_sql("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_report_reviews_signed_operation_id
            ON checkout_report_reviews(signed_operation_id)
            WHERE signed_operation_id IS NOT NULL
        """)
        conn.exec_driver_sql("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_report_reviews_nonce_ledger_id
            ON checkout_report_reviews(nonce_ledger_id)
            WHERE nonce_ledger_id IS NOT NULL
        """)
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
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ALTER COLUMN reviewer_id DROP NOT NULL"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ADD COLUMN IF NOT EXISTS signed_reviewer_principal_id VARCHAR(36)"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ADD COLUMN IF NOT EXISTS signed_approval_envelope_json TEXT"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ADD COLUMN IF NOT EXISTS signed_approval_envelope_sha256 VARCHAR(64)"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ADD COLUMN IF NOT EXISTS signed_approval_id VARCHAR(36)"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ADD COLUMN IF NOT EXISTS signed_operation_id VARCHAR(36)"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_report_reviews ADD COLUMN IF NOT EXISTS nonce_ledger_id VARCHAR(36)"
        ))
        conn.execute(text("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_report_reviews_signed_approval_id
            ON checkout_report_reviews(signed_approval_id)
            WHERE signed_approval_id IS NOT NULL
        """))
        conn.execute(text("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_report_reviews_signed_operation_id
            ON checkout_report_reviews(signed_operation_id)
            WHERE signed_operation_id IS NOT NULL
        """))
        conn.execute(text("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_report_reviews_nonce_ledger_id
            ON checkout_report_reviews(nonce_ledger_id)
            WHERE nonce_ledger_id IS NOT NULL
        """))
        conn.execute(text("ALTER TABLE checkout_orders ADD COLUMN IF NOT EXISTS task TEXT"))
        conn.execute(text("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS role VARCHAR(32) NOT NULL DEFAULT 'tenant'"))
        conn.execute(text(
            "ALTER TABLE checkout_order_controls ADD COLUMN IF NOT EXISTS signed_approval_envelope_json TEXT"
        ))
        conn.execute(text(
            "ALTER TABLE checkout_order_controls ADD COLUMN IF NOT EXISTS signed_approval_principal_id VARCHAR(36)"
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
        create_postgres_human_gate_triggers(conn)
        create_postgres_human_gate_approval_nonce_rls(conn)
        create_postgres_human_gate_membership_rls(conn)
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
        """), {"version": "ola_human_gate_membership_v1", "description": "Add read-only OLA-owned OIDC subject-to-principal membership registry"})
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
        """), {
            "version": "ola_human_gate_membership_monotonic_v1",
            "description": "Require immutable Human Gate principal identity and monotonic membership versions; forbid physical deletion",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_human_gate_truncate_guards_v1",
            "description": "Block TRUNCATE of Human Gate membership and one-time approval nonce ledgers",
        })
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {"version": "ola_signed_human_gate_approval_v1", "description": "Persist immutable Signed Approval v1 envelope on paid-order controls"})
        conn.execute(text("""
            INSERT INTO ola_schema_migrations(version, description)
            VALUES (:version, :description) ON CONFLICT (version) DO NOTHING
        """), {
            "version": "ola_signed_human_gate_approver_principal_v1",
            "description": "Separate signed OIDC approver principals from technical API-key identities",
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
            "version": "ola_signed_customer_report_approval_v1",
            "description": "Persist signed report-review OIDC principal, envelope, digest and one-time nonce binding",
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
