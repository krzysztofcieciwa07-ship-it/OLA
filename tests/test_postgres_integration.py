"""Real PostgreSQL tests. Set OLA_TEST_POSTGRES_URL to enable them."""
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import BigInteger, create_engine, event, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

POSTGRES_URL = os.getenv("OLA_TEST_POSTGRES_URL", "").strip()
pytestmark = pytest.mark.skipif(not POSTGRES_URL, reason="OLA_TEST_POSTGRES_URL is not configured")


@pytest.fixture
def postgres_db(monkeypatch):
    from app import database
    from app.models import Tenant

    admin_engine = create_engine(POSTGRES_URL, pool_pre_ping=True)
    schema = "ola_test_" + uuid.uuid4().hex
    runtime_role = "ola_rt_" + uuid.uuid4().hex[:12]
    key_owner_role = "ola_cockpit_key_admin_owner"
    key_admin_role = "ola_key_admin"
    with admin_engine.begin() as conn:
        migration_login = conn.exec_driver_sql("SELECT session_user").scalar_one()
        conn.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        conn.exec_driver_sql(f'CREATE ROLE "{runtime_role}" NOLOGIN')
        conn.exec_driver_sql(
            f'CREATE ROLE "{key_owner_role}" NOLOGIN NOSUPERUSER NOCREATEDB '
            'NOCREATEROLE NOREPLICATION NOBYPASSRLS'
        )
        conn.exec_driver_sql(
            f'GRANT "{key_owner_role}" TO "{migration_login}" WITH INHERIT FALSE, SET TRUE'
        )
        conn.exec_driver_sql(
            f'CREATE ROLE "{key_admin_role}" LOGIN NOSUPERUSER NOCREATEDB '
            'NOCREATEROLE NOREPLICATION NOBYPASSRLS'
        )

    search_path = f"-csearch_path={schema}"
    migration_engine = create_engine(
        POSTGRES_URL,
        pool_pre_ping=True,
        connect_args={"options": search_path},
    )
    runtime_engine = None
    try:
        database.migrate_postgres_schema(migration_engine)
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f'GRANT USAGE ON SCHEMA "{schema}" TO "{runtime_role}"')
            conn.exec_driver_sql(
                f'GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA "{schema}" TO "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE "{schema}".api_keys FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT ON TABLE "{schema}".api_keys TO "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'REVOKE UPDATE, DELETE ON TABLE "{schema}".evidence_records FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'REVOKE ALL ON TABLE "{schema}".ola_schema_migrations FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT ON TABLE "{schema}".ola_schema_migrations TO "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'REVOKE ALL ON TABLE "{schema}".ola_evidence_chain_modes FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT ON TABLE "{schema}".ola_evidence_chain_modes TO "{runtime_role}"'
            )

        runtime_engine = create_engine(
            POSTGRES_URL,
            pool_pre_ping=True,
            connect_args={"options": search_path},
        )

        @event.listens_for(runtime_engine, "connect")
        def assume_runtime_role(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute(f'SET ROLE "{runtime_role}"')
            cursor.close()
            # SET ROLE is transactional: persist the session role before the
            # SQLAlchemy pool can roll back a check-in transaction.
            dbapi_connection.commit()

        monkeypatch.setattr(database, "SessionLocal", sessionmaker(
            bind=runtime_engine, autocommit=False, autoflush=False,
        ))
        database.verify_postgres_schema(runtime_engine)
        yield database, runtime_engine, migration_engine, admin_engine, runtime_role, schema
    finally:
        if runtime_engine is not None:
            runtime_engine.dispose()
        migration_engine.dispose()
        with admin_engine.begin() as conn:
            # Drop the isolated schema first: security regression tests may
            # deliberately transfer functions/triggers to test roles.
            conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            conn.exec_driver_sql(f'DROP OWNED BY "{runtime_role}"')
            conn.exec_driver_sql(f'DROP OWNED BY "{key_admin_role}"')
            conn.exec_driver_sql(f'DROP OWNED BY "{key_owner_role}"')
            conn.exec_driver_sql(f'REVOKE "{key_owner_role}" FROM "{migration_login}"')
            conn.exec_driver_sql(f'DROP ROLE IF EXISTS "{runtime_role}"')
            conn.exec_driver_sql(f'DROP ROLE IF EXISTS "{key_admin_role}"')
            conn.exec_driver_sql(f'DROP ROLE IF EXISTS "{key_owner_role}"')
        admin_engine.dispose()


def test_postgres_on_conflict_do_nothing_does_not_advance_v5_mode(postgres_db):
    _database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = str(uuid.uuid4())
    duplicate_id = str(uuid.uuid4())
    v4_payload = json.dumps({"__ola_evidence_v4__": {"version": 4}})
    v5_payload = json.dumps({
        "__ola_evidence_v5__": {
            "version": 5,
            "key_id": "test-v5-k1",
            "record_type": "customer.note",
            "producer": "ola_runtime",
        }
    })

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (duplicate_id, tenant_id, 0, "customer.note", v4_payload, "0" * 64, "1" * 64),
        )

    # BEFORE INSERT validates and locks the mode row. The duplicate ID causes
    # ON CONFLICT DO NOTHING, so the AFTER INSERT state-advance trigger must
    # not run and must not consume seq=1 or activate V5.
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO NOTHING
            """,
            (duplicate_id, tenant_id, 1, "customer.note", v5_payload, "1" * 64, "2" * 64),
        )

    with migration_engine.connect() as conn:
        state = conn.exec_driver_sql(
            "SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).one()
    assert tuple(state) == (0, False)

    # A V4 record at seq=1 remains valid because the conflicting insert was
    # never committed to evidence_records.
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (str(uuid.uuid4()), tenant_id, 1, "customer.note", v4_payload, "1" * 64, "2" * 64),
        )

    with migration_engine.connect() as conn:
        state = conn.exec_driver_sql(
            "SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).one()
    assert tuple(state) == (1, False)


def test_postgres_database_trigger_blocks_v4_after_v5(postgres_db):
    _database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = str(uuid.uuid4())

    def insert_marker(seq, marker):
        if marker == "__ola_evidence_v5__":
            payload = {marker: {
                "version": 5,
                "key_id": "test-v5-k1",
                "record_type": "customer.note",
                "producer": "ola_runtime",
            }}
        else:
            payload = {marker: {"version": 4}}
        payload_json = json.dumps(payload)
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                """
                INSERT INTO evidence_records
                    (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(uuid.uuid4()), tenant_id, seq, "customer.note",
                    payload_json, "0" * 64 if seq == 0 else "1" * 64,
                    str(seq + 1).zfill(64),
                ),
            )

    insert_marker(0, "__ola_evidence_v4__")
    insert_marker(1, "__ola_evidence_v5__")
    insert_marker(2, "__ola_evidence_v5__")

    with pytest.raises(DBAPIError, match="downgrade blocked after V5"):
        insert_marker(3, "__ola_evidence_v4__")


def test_postgres_schema_rejects_nullable_v5_sequence_state(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".ola_evidence_chain_modes ALTER COLUMN last_seq DROP NOT NULL'
        )
    with pytest.raises(RuntimeError, match=r"ola_evidence_chain_modes.last_seq"):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_runtime_role_cannot_shadow_v5_guard_with_temp_table(postgres_db):
    _database, runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = str(uuid.uuid4())

    def insert_marker(connection, seq, marker):
        if marker == "__ola_evidence_v5__":
            payload = {marker: {
                "version": 5,
                "key_id": "test-v5-k1",
                "record_type": "customer.note",
                "producer": "ola_runtime",
            }}
        else:
            payload = {marker: {"version": 4}}
        payload_json = json.dumps(payload)
        connection.exec_driver_sql(
            """
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid.uuid4()), tenant_id, seq, "customer.note",
                payload_json, "0" * 64 if seq == 0 else "1" * 64,
                str(seq + 1).zfill(64),
            ),
        )

    with runtime_engine.begin() as conn:
        # INSERT is granted on evidence_records; the private mode table is
        # SELECT-only for this role. The trigger must update it as definer.
        insert_marker(conn, 0, "__ola_evidence_v4__")
        insert_marker(conn, 1, "__ola_evidence_v5__")

    with runtime_engine.begin() as conn:
        # The session can create temp objects. The trigger must not resolve
        # persistent control-table references from pg_temp.
        conn.exec_driver_sql("""
            CREATE TEMP TABLE ola_evidence_chain_modes (
                tenant_id VARCHAR(36) PRIMARY KEY,
                last_seq INTEGER NOT NULL,
                v5_activated BOOLEAN NOT NULL
            )
        """)
        conn.exec_driver_sql(
            """
            INSERT INTO pg_temp.ola_evidence_chain_modes
                (tenant_id, last_seq, v5_activated)
            VALUES (%s, %s, %s)
            """,
            (tenant_id, 1, False),
        )

        with pytest.raises(DBAPIError, match="downgrade blocked after V5"):
            with conn.begin_nested():
                insert_marker(conn, 2, "__ola_evidence_v4__")

        conn.exec_driver_sql("DROP TABLE pg_temp.ola_evidence_chain_modes")


def test_postgres_runtime_role_cannot_create_triggers_or_schema_objects(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'GRANT TRIGGER ON TABLE "{schema}".evidence_records TO "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="must not have TRIGGER on evidence_records"):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'REVOKE TRIGGER ON TABLE "{schema}".evidence_records FROM "{runtime_role}"'
        )

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f'GRANT CREATE ON SCHEMA "{schema}" TO "{runtime_role}"')
    with pytest.raises(RuntimeError, match="must not have CREATE on the application schema"):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f'REVOKE CREATE ON SCHEMA "{schema}" FROM "{runtime_role}"')

    database.verify_postgres_schema(runtime_engine)


def test_postgres_runtime_verifier_rejects_disabled_v5_guard(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records DISABLE TRIGGER evidence_no_v5_downgrade'
        )

    with pytest.raises(RuntimeError, match="trigger definition is invalid: evidence_no_v5_downgrade"):
        database.verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records ENABLE TRIGGER evidence_no_v5_downgrade'
        )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_guard_bootstraps_preexisting_v5_history(postgres_db):
    _database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = str(uuid.uuid4())
    v5_payload = json.dumps({
        "__ola_evidence_v5__": {
            "version": 5,
            "key_id": "test-key",
            "record_type": "customer.note",
            "producer": "ola_runtime",
        }
    })
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TRIGGER evidence_no_v5_downgrade ON evidence_records")
        conn.exec_driver_sql("DROP TRIGGER evidence_advance_v5_chain_mode ON evidence_records")
        conn.exec_driver_sql(
            """
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid.uuid4()), tenant_id, 0, "customer.note",
                v5_payload, "0" * 64, "1" * 64,
            ),
        )
        conn.exec_driver_sql("""
            CREATE TRIGGER evidence_no_v5_downgrade
            BEFORE INSERT ON evidence_records
            FOR EACH ROW EXECUTE FUNCTION ola_reject_evidence_version_downgrade()
        """)
        conn.exec_driver_sql("""
            CREATE TRIGGER evidence_advance_v5_chain_mode
            AFTER INSERT ON evidence_records
            FOR EACH ROW EXECUTE FUNCTION ola_advance_evidence_chain_mode()
        """)

    with pytest.raises(DBAPIError, match="downgrade blocked after V5"):
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                """
                INSERT INTO evidence_records
                    (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(uuid.uuid4()), tenant_id, 1, "customer.note",
                    json.dumps({"__ola_evidence_v4__": {"version": 4}}),
                    "1" * 64, "2" * 64,
                ),
            )


def test_postgres_v1_application_field_named_v5_does_not_activate_v5_mode(postgres_db):
    _database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = str(uuid.uuid4())

    def insert_payload(seq, payload):
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                """
                INSERT INTO evidence_records
                    (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(uuid.uuid4()), tenant_id, seq, "customer.note",
                    json.dumps(payload), "0" * 64 if seq == 0 else "1" * 64,
                    str(seq + 1).zfill(64),
                ),
            )

    insert_payload(0, {
        "legacy_application_data": True,
        "__ola_evidence_v5__": {"version": 5},
    })
    insert_payload(1, {"__ola_evidence_v4__": {"version": 4}})

    with migration_engine.connect() as conn:
        state = conn.exec_driver_sql(
            "SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).one()
    assert tuple(state) == (1, False)


def test_postgres_v4_payload_collision_does_not_activate_v5_mode(postgres_db):
    _database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = str(uuid.uuid4())

    def insert_payload(seq, payload):
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                """
                INSERT INTO evidence_records
                    (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(uuid.uuid4()), tenant_id, seq, "customer.note",
                    json.dumps(payload), "0" * 64 if seq == 0 else "1" * 64,
                    str(seq + 1).zfill(64),
                ),
            )

    insert_payload(0, {
        "__ola_evidence_v4__": {"version": 4},
        "__ola_evidence_v5__": {"version": 5},
        "application_data": "untrusted marker collision",
    })
    insert_payload(1, {"__ola_evidence_v4__": {"version": 4}})
    insert_payload(2, {"__ola_evidence_v5__": {"version": "5"}})
    insert_payload(3, {"__ola_evidence_v4__": {"version": 4}})

    with migration_engine.connect() as conn:
        mode = conn.exec_driver_sql(
            "SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).one()
    assert tuple(mode) == (3, False)

    v5_payload = {
        "__ola_evidence_v5__": {
            "version": 5,
            "key_id": "test-v5-k1",
            "record_type": "customer.note",
            "producer": "ola_runtime",
        }
    }
    insert_payload(4, v5_payload)
    insert_payload(5, v5_payload)

    with pytest.raises(DBAPIError, match="downgrade blocked after V5"):
        insert_payload(6, {"__ola_evidence_v4__": {"version": 4}})


def test_postgres_concurrent_evidence_appends_are_serialized_and_immutable(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, runtime_role, _schema = postgres_db
    from app.igor_evidence_verifier import verify_chain
    from app.models import EvidenceRecord, Tenant

    # The restricted runtime role has only SELECT/INSERT on evidence_records.
    database.verify_postgres_schema(runtime_engine)
    tenant_id = str(uuid.uuid4())
    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="PostgreSQL integration tenant"))
        db.commit()

    def append_event(index):
        return database.append_evidence_atomic(
            tenant_id, "integration.append", {"index": index},
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(append_event, range(32)))

    assert len({item["id"] for item in results}) == 32
    with database.SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    assert [row.seq for row in rows] == list(range(32))
    records = [{
        "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
        "prev_hash": row.prev_hash, "record_hash": row.record_hash,
        "record_type": row.record_type, "payload_json": row.payload_json,
    } for row in rows]
    assert verify_chain(records)[0] is True

    # The DB-level triggers still protect against privileged accidental writes.
    with migration_engine.begin() as conn:
        with pytest.raises(DBAPIError):
            conn.exec_driver_sql(
                "UPDATE evidence_records SET payload_json = '{}' WHERE id = %s",
                (rows[0].id,),
            )
    with migration_engine.begin() as conn:
        with pytest.raises(DBAPIError):
            conn.exec_driver_sql(
                "DELETE FROM evidence_records WHERE id = %s",
                (rows[0].id,),
            )

    # The runtime startup check must reject an accidentally over-privileged role.
    with _admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'GRANT UPDATE, TRUNCATE ON TABLE "{_schema}".evidence_records TO "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="must not have UPDATE, DELETE or TRUNCATE"):
        database.verify_postgres_schema(runtime_engine)
    with _admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'REVOKE UPDATE, TRUNCATE ON TABLE "{_schema}".evidence_records FROM "{runtime_role}"'
        )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_runtime_owned_security_definer_trigger_function(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'GRANT CREATE ON SCHEMA "{schema}" TO "{runtime_role}"'
        )
        conn.exec_driver_sql(
            f'ALTER FUNCTION "{schema}".ola_advance_evidence_chain_mode() OWNER TO "{runtime_role}"'
        )
        conn.exec_driver_sql(
            f'REVOKE CREATE ON SCHEMA "{schema}" FROM "{runtime_role}"'
        )

    with pytest.raises(
        RuntimeError,
        match="runtime role must not own or inherit ownership of evidence trigger functions",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_concurrent_v5_locked_writes_are_serialized(postgres_db, monkeypatch):
    import base64

    database, runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    from app.evidence_v5 import KeyringV5
    from app.evidence_writer_v5 import append_evidence_v5_locked
    from app.igor_evidence_verifier import verify_chain
    from app.models import EvidenceRecord, Tenant

    key_id = "pg-concurrent-v5-k1"
    key = b"ola-v5-postgres-concurrency-test-key-material-32-bytes"
    ring = KeyringV5({key_id: key}, key_id)
    monkeypatch.setenv(
        "OLA_EVIDENCE_V5_KEYRING_JSON",
        json.dumps({key_id: base64.b64encode(key).decode("ascii")}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V5_ACTIVE_KEY_ID", key_id)

    tenant_id = str(uuid.uuid4())
    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="PostgreSQL V5 concurrency tenant"))
        db.commit()

    def append_event(index):
        with database.SessionLocal() as db:
            database.begin_write_transaction(db, tenant_id=tenant_id)
            result = append_evidence_v5_locked(
                db, tenant_id, "provenance.runtime",
                {"writer_index": index}, keyring=ring,
            )
            db.commit()
            return result

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(append_event, range(32)))

    assert len(results) == 32
    assert len({item["id"] for item in results}) == 32
    assert {item["version"] for item in results} == {5}

    with database.SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()

    assert [row.seq for row in rows] == list(range(32))
    assert {row.record_type for row in rows} == {"provenance.runtime"}
    assert all(
        json.loads(row.payload_json)["__ola_evidence_v5__"]["version"] == 5
        for row in rows
    )
    records = [{
        "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
        "record_type": row.record_type, "payload_json": row.payload_json,
        "prev_hash": row.prev_hash, "record_hash": row.record_hash,
    } for row in rows]
    assert verify_chain(records) == (True, "ok")


def test_postgres_api_key_lifecycle_schema_is_nullable_bigint(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db

    from sqlalchemy import inspect

    columns = {
        column["name"]: column
        for column in inspect(runtime_engine).get_columns("api_keys")
    }
    for column_name in ("revoked_at", "expires_at"):
        assert isinstance(columns[column_name]["type"], BigInteger)
        assert columns[column_name]["nullable"] is True

    with runtime_engine.connect() as connection:
        migration = connection.exec_driver_sql(
            "SELECT 1 FROM ola_schema_migrations WHERE version = %s",
            ("ola_api_key_lifecycle_v1",),
        ).first()
    assert migration is not None


def test_postgres_runtime_role_must_be_select_only_on_api_keys(postgres_db):
    _database, runtime_engine, migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'REVOKE SELECT ON TABLE "{schema}".api_keys FROM "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="runtime role must have SELECT on api_keys"):
        verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT SELECT ON TABLE "{schema}".api_keys TO "{runtime_role}"'
        )
        connection.exec_driver_sql(
            f'GRANT UPDATE ON TABLE "{schema}".api_keys TO "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="runtime role must have SELECT-only on api_keys"):
        verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'REVOKE UPDATE ON TABLE "{schema}".api_keys FROM "{runtime_role}"'
        )
    verify_postgres_schema(runtime_engine)

    with migration_engine.connect() as connection:
        server_version_num = int(connection.exec_driver_sql("SHOW server_version_num").scalar_one())
    if server_version_num >= 170000:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'GRANT MAINTAIN ON TABLE "{schema}".api_keys TO "{runtime_role}"'
            )
        with pytest.raises(RuntimeError, match="runtime role must have SELECT-only on api_keys"):
            verify_postgres_schema(runtime_engine)
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE MAINTAIN ON TABLE "{schema}".api_keys FROM "{runtime_role}"'
            )
        verify_postgres_schema(runtime_engine)


def test_postgres_runtime_role_cannot_set_role_to_any_api_keys_dml_grant(postgres_db):
    _database, runtime_engine, migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    grant_role = "ola_api_key_mutator_" + uuid.uuid4().hex
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(f'CREATE ROLE "{grant_role}" NOLOGIN')
        connection.exec_driver_sql(
            f'GRANT UPDATE ON TABLE "{schema}".api_keys TO "{grant_role}"'
        )
        connection.exec_driver_sql(
            f'GRANT "{grant_role}" TO "{runtime_role}" WITH INHERIT FALSE, SET TRUE'
        )

    try:
        with migration_engine.connect() as connection:
            inherited_privilege, set_role_membership = connection.execute(
                text("""
                    SELECT has_table_privilege(:runtime_role, :table_name, 'UPDATE'),
                           pg_has_role(:runtime_role, :grant_role, 'MEMBER')
                """),
                {
                    "runtime_role": runtime_role,
                    "table_name": f"{schema}.api_keys",
                    "grant_role": grant_role,
                },
            ).one()
        assert inherited_privilege is False
        assert set_role_membership is True

        with pytest.raises(RuntimeError, match="must not be a member of any api_keys DML grant role"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE "{grant_role}" FROM "{runtime_role}"'
            )
            connection.exec_driver_sql(
                f'REVOKE UPDATE ON TABLE "{schema}".api_keys FROM "{grant_role}"'
            )
            connection.exec_driver_sql(f'DROP ROLE "{grant_role}"')
    verify_postgres_schema(runtime_engine)

def test_postgres_runtime_verifier_uses_actual_api_keys_oid(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT UPDATE (key_hash) ON TABLE "{schema}".api_keys TO PUBLIC'
        )
    try:
        # Temporary relations take precedence over unqualified relation names.
        # The verifier must inspect the real api_keys relation by OID, not this
        # empty temporary table.
        with runtime_engine.connect() as runtime_connection:
            runtime_connection.exec_driver_sql(
                "CREATE TEMP TABLE api_keys (key_hash TEXT)"
            )
            with pytest.raises(RuntimeError, match="runtime role must have SELECT-only on api_keys"):
                verify_postgres_schema(runtime_connection)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE UPDATE (key_hash) ON TABLE "{schema}".api_keys FROM PUBLIC'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_verifier_uses_actual_api_keys_oid_for_public_maintain(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with runtime_engine.connect() as connection:
        server_version_num = int(connection.exec_driver_sql("SHOW server_version_num").scalar_one())
    if server_version_num < 170000:
        pytest.skip("MAINTAIN table privilege requires PostgreSQL 17+")

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT MAINTAIN ON TABLE "{schema}".api_keys TO PUBLIC'
        )
    try:
        # A temporary relation shadows unqualified names. PUBLIC MAINTAIN on
        # the permanent api_keys table must still be detected by its OID.
        with runtime_engine.connect() as runtime_connection:
            runtime_connection.exec_driver_sql(
                "CREATE TEMP TABLE api_keys (key_hash TEXT)"
            )
            with pytest.raises(RuntimeError, match="runtime role must have SELECT-only on api_keys"):
                verify_postgres_schema(runtime_connection)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE MAINTAIN ON TABLE "{schema}".api_keys FROM PUBLIC'
            )
    verify_postgres_schema(runtime_engine)


@pytest.mark.parametrize("privilege", ["INSERT", "UPDATE", "REFERENCES"])
def test_postgres_runtime_role_must_not_have_column_level_dml_on_api_keys(postgres_db, privilege):
    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT {privilege} (key_hash) ON TABLE "{schema}".api_keys TO "{runtime_role}"'
        )
    try:
        with pytest.raises(RuntimeError, match="runtime role must have SELECT-only on api_keys"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE {privilege} (key_hash) ON TABLE "{schema}".api_keys FROM "{runtime_role}"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_role_rejects_public_column_level_dml_on_api_keys(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT UPDATE (key_hash) ON TABLE "{schema}".api_keys TO PUBLIC'
        )
    try:
        with pytest.raises(RuntimeError, match="runtime role must have SELECT-only on api_keys"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE UPDATE (key_hash) ON TABLE "{schema}".api_keys FROM PUBLIC'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_role_cannot_set_role_to_column_level_api_keys_dml_grant(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    grant_role = "ola_api_key_column_mutator_" + uuid.uuid4().hex
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(f'CREATE ROLE "{grant_role}" NOLOGIN')
        connection.exec_driver_sql(
            f'GRANT UPDATE (key_hash) ON TABLE "{schema}".api_keys TO "{grant_role}"'
        )
        connection.exec_driver_sql(
            f'GRANT "{grant_role}" TO "{runtime_role}" WITH INHERIT FALSE, SET TRUE'
        )

    try:
        with admin_engine.connect() as connection:
            inherited_privilege, set_role_membership = connection.exec_driver_sql(
                "SELECT has_any_column_privilege(%s, %s, 'UPDATE'), "
                "pg_has_role(%s, %s, 'MEMBER')",
                (runtime_role, f"{schema}.api_keys", runtime_role, grant_role),
            ).one()
        assert inherited_privilege is False
        assert set_role_membership is True

        with pytest.raises(RuntimeError, match="must not be a member of any api_keys DML grant role"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE "{grant_role}" FROM "{runtime_role}"'
            )
            connection.exec_driver_sql(
                f'REVOKE UPDATE (key_hash) ON TABLE "{schema}".api_keys FROM "{grant_role}"'
            )
            connection.exec_driver_sql(f'DROP ROLE "{grant_role}"')
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_migration_is_idempotent(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    from app.database import migrate_postgres_schema, verify_postgres_schema

    migrate_postgres_schema(migration_engine)
    verify_postgres_schema(runtime_engine)

    with migration_engine.connect() as connection:
        owners = connection.exec_driver_sql(
            """
            SELECT p.proname, pg_get_userbyid(p.proowner)
            FROM pg_proc AS p
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.nspname = %s
              AND p.proname IN (
                  'ola_issue_cockpit_reader_key',
                  'ola_revoke_cockpit_reader_key'
              )
            ORDER BY p.proname
            """,
            (schema,),
        ).all()
        create_privilege = connection.exec_driver_sql(
            "SELECT has_schema_privilege(%s, %s, 'CREATE')",
            ("ola_cockpit_key_admin_owner", schema),
        ).scalar_one()

    assert tuple(owners) == (
        ("ola_issue_cockpit_reader_key", "ola_cockpit_key_admin_owner"),
        ("ola_revoke_cockpit_reader_key", "ola_cockpit_key_admin_owner"),
    )
    assert create_privilege is False


def test_postgres_runtime_rejects_untrusted_create_on_application_schema(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    for grantee in ("PUBLIC", f'"{runtime_role}"'):
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'GRANT CREATE ON SCHEMA "{schema}" TO {grantee}'
            )
        try:
            with pytest.raises(RuntimeError, match="application schema CREATE must be restricted to the schema owner"):
                verify_postgres_schema(runtime_engine)
        finally:
            with admin_engine.begin() as connection:
                connection.exec_driver_sql(
                    f'REVOKE CREATE ON SCHEMA "{schema}" FROM {grantee}'
                )
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_owner_is_nonlogin_and_minimally_privileged(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    owner_role = "ola_cockpit_key_admin_owner"
    with admin_engine.connect() as connection:
        role_state = connection.exec_driver_sql(
            """
            SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole,
                   rolreplication, rolbypassrls,
                   EXISTS (
                       SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid
                   )
            FROM pg_roles
            WHERE rolname = %s
            """,
            (owner_role,),
        ).one()
        function_owners = connection.exec_driver_sql(
            """
            SELECT DISTINCT pg_get_userbyid(p.proowner)
            FROM pg_proc AS p
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.nspname = %s
              AND p.proname IN (
                  'ola_issue_cockpit_reader_key',
                  'ola_revoke_cockpit_reader_key'
              )
            """,
            (schema,),
        ).scalars().all()
        owner_acl = connection.exec_driver_sql(
            """
            SELECT has_schema_privilege(%s, %s, 'CREATE'),
                   has_table_privilege(%s, %s, 'SELECT'),
                   has_column_privilege(%s, %s, 'id', 'SELECT'),
                   has_column_privilege(%s, %s, 'role', 'SELECT'),
                   has_column_privilege(%s, %s, 'revoked_at', 'SELECT'),
                   has_column_privilege(%s, %s, 'key_hash', 'SELECT'),
                   has_column_privilege(%s, %s, 'key_hash', 'INSERT'),
                   has_column_privilege(%s, %s, 'revoked_at', 'UPDATE'),
                   has_table_privilege(%s, %s, 'DELETE')
            """,
            (
                owner_role, schema,
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
                owner_role, f"{schema}.api_keys",
            ),
        ).one()

    assert tuple(role_state) == (False, False, False, False, False, False, False)
    assert function_owners == [owner_role]
    assert tuple(owner_acl) == (
        False, False,
        True, True, True,
        False, True, True, False,
    )

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT SELECT (key_hash) ON TABLE "{schema}".api_keys TO "{owner_role}"'
        )
    try:
        with pytest.raises(RuntimeError, match="function owner violates least-privilege ACL"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE SELECT (key_hash) ON TABLE "{schema}".api_keys FROM "{owner_role}"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_owner_must_not_have_column_grant_options(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    owner_role = "ola_cockpit_key_admin_owner"
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT INSERT (key_hash) ON TABLE "{schema}".api_keys '
            f'TO "{owner_role}" WITH GRANT OPTION'
        )
    try:
        # A narrowly scoped column privilege is still unsafe when the
        # SECURITY DEFINER owner can delegate it to another database role.
        with pytest.raises(RuntimeError, match="function owner violates least-privilege ACL"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE GRANT OPTION FOR INSERT (key_hash) ON TABLE "{schema}".api_keys '
                f'FROM "{owner_role}"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_owner_must_not_have_sequence_access(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    owner_role = "ola_cockpit_key_admin_owner"
    sequence_name = "ola_owner_privilege_probe"
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'CREATE SEQUENCE "{schema}".{sequence_name}'
        )
        connection.exec_driver_sql(
            f'GRANT USAGE ON SEQUENCE "{schema}".{sequence_name} TO "{owner_role}"'
        )
    try:
        with pytest.raises(RuntimeError, match="function owner violates least-privilege ACL"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE USAGE ON SEQUENCE "{schema}".{sequence_name} FROM "{owner_role}"'
            )
            connection.exec_driver_sql(
                f'DROP SEQUENCE "{schema}".{sequence_name}'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_owner_must_not_execute_trigger_functions(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT EXECUTE ON FUNCTION "{schema}".ola_advance_evidence_chain_mode() '
            'TO "ola_cockpit_key_admin_owner"'
        )
    try:
        with pytest.raises(RuntimeError, match="function owner violates least-privilege ACL"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE EXECUTE ON FUNCTION "{schema}".ola_advance_evidence_chain_mode() '
                'FROM "ola_cockpit_key_admin_owner"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_owner_rejects_untrusted_set_member(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, _schema = postgres_db
    from app.database import verify_postgres_schema

    rogue_role = "ola_untrusted_key_owner_member_" + uuid.uuid4().hex[:12]
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'CREATE ROLE "{rogue_role}" NOLOGIN NOSUPERUSER NOCREATEDB '
            'NOCREATEROLE NOREPLICATION NOBYPASSRLS'
        )
        connection.exec_driver_sql(
            f'GRANT "ola_cockpit_key_admin_owner" TO "{rogue_role}" '
            'WITH INHERIT TRUE, SET FALSE'
        )
    try:
        with admin_engine.connect() as connection:
            can_inherit, can_set = connection.exec_driver_sql(
                "SELECT pg_has_role(%s, %s, 'USAGE'), pg_has_role(%s, %s, 'SET')",
                (rogue_role, "ola_cockpit_key_admin_owner", rogue_role, "ola_cockpit_key_admin_owner"),
            ).one()
        assert can_inherit is True
        assert can_set is False
        with pytest.raises(RuntimeError, match="function owner violates least-privilege ACL"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE "ola_cockpit_key_admin_owner" FROM "{rogue_role}"'
            )
            connection.exec_driver_sql(f'DROP ROLE IF EXISTS "{rogue_role}"')
    verify_postgres_schema(runtime_engine)


def test_postgres_cockpit_key_admin_owner_must_not_have_maintain(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    with runtime_engine.connect() as connection:
        server_version_num = int(
            connection.exec_driver_sql("SHOW server_version_num").scalar_one()
        )
    if server_version_num < 170000:
        pytest.skip("MAINTAIN table privilege requires PostgreSQL 17+")

    owner_role = "ola_cockpit_key_admin_owner"
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT MAINTAIN ON TABLE "{schema}".api_keys TO "{owner_role}"'
        )
    try:
        with pytest.raises(RuntimeError, match="function owner violates least-privilege ACL"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE MAINTAIN ON TABLE "{schema}".api_keys FROM "{owner_role}"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_cannot_set_role_to_key_admin_function_executor(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    grant_role = "ola_key_admin_exec_" + uuid.uuid4().hex[:12]
    issue_signature = (
        f'"{schema}".ola_issue_cockpit_reader_key('
        "character varying, character varying, character varying, bigint)"
    )
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(f'CREATE ROLE "{grant_role}" NOLOGIN')
        connection.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {issue_signature} TO \"{grant_role}\""
        )
        connection.exec_driver_sql(
            f'GRANT "{grant_role}" TO "{runtime_role}" WITH INHERIT FALSE, SET TRUE'
        )

    try:
        with admin_engine.connect() as connection:
            can_execute, can_set_role = connection.exec_driver_sql(
                """
                SELECT has_function_privilege(%s, p.oid, 'EXECUTE'),
                       pg_has_role(%s, %s, 'MEMBER')
                FROM pg_proc AS p
                JOIN pg_namespace AS n ON n.oid = p.pronamespace
                WHERE n.nspname = %s
                  AND p.proname = 'ola_issue_cockpit_reader_key'
                """,
                (runtime_role, runtime_role, grant_role, schema),
            ).one()
        assert can_execute is False
        assert can_set_role is True

        with pytest.raises(RuntimeError, match="must not own or execute cockpit_reader key-admin functions"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE "{grant_role}" FROM "{runtime_role}"'
            )
            connection.exec_driver_sql(
                f"REVOKE EXECUTE ON FUNCTION {issue_signature} FROM \"{grant_role}\""
            )
            connection.exec_driver_sql(f'DROP ROLE IF EXISTS "{grant_role}"')
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_role_cannot_execute_cockpit_reader_key_admin_functions(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    issue_signature = (
        f'"{schema}".ola_issue_cockpit_reader_key('
        "character varying, character varying, character varying, bigint)"
    )
    revoke_signature = (
        f'"{schema}".ola_revoke_cockpit_reader_key(character varying)'
    )

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f"GRANT EXECUTE ON FUNCTION {issue_signature} TO PUBLIC"
        )
    try:
        with pytest.raises(RuntimeError, match="cockpit_reader key-admin function is unsafe"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f"REVOKE EXECUTE ON FUNCTION {issue_signature} FROM PUBLIC"
            )
    verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT EXECUTE ON FUNCTION {revoke_signature} TO "{runtime_role}"'
        )
    try:
        with pytest.raises(RuntimeError, match="must not own or execute cockpit_reader key-admin functions"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE EXECUTE ON FUNCTION {revoke_signature} FROM "{runtime_role}"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_rejects_key_admin_execute_on_unrelated_function(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    # PUBLIC's default function EXECUTE must be removed too, not only direct
    # grants to the canonical key-admin login.
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT EXECUTE ON FUNCTION "{schema}".ola_advance_evidence_chain_mode() TO PUBLIC'
        )
    try:
        with pytest.raises(RuntimeError, match="ola_key_admin must be an isolated LOGIN"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE EXECUTE ON FUNCTION "{schema}".ola_advance_evidence_chain_mode() FROM PUBLIC'
            )
    verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'GRANT EXECUTE ON FUNCTION "{schema}".ola_advance_evidence_chain_mode() '
            'TO "ola_key_admin"'
        )
    try:
        with pytest.raises(RuntimeError, match="ola_key_admin must be an isolated LOGIN"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE EXECUTE ON FUNCTION "{schema}".ola_advance_evidence_chain_mode() '
                'FROM "ola_key_admin"'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_runtime_rejects_public_execute_on_unrelated_procedure(postgres_db):
    _database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    procedure_name = "ola_key_admin_unrelated_proc"
    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'CREATE PROCEDURE "{schema}".{procedure_name}() LANGUAGE plpgsql AS $$ BEGIN NULL; END; $$'
        )
        connection.exec_driver_sql(
            f'GRANT EXECUTE ON PROCEDURE "{schema}".{procedure_name}() TO PUBLIC'
        )
    try:
        with pytest.raises(RuntimeError, match="ola_key_admin must be an isolated LOGIN"):
            verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f'REVOKE EXECUTE ON PROCEDURE "{schema}".{procedure_name}() FROM PUBLIC'
            )
            connection.exec_driver_sql(
                f'DROP PROCEDURE "{schema}".{procedure_name}()'
            )
    verify_postgres_schema(runtime_engine)


def test_postgres_restricted_key_admin_can_issue_and_revoke_without_hash_or_evidence_access(
    postgres_db, monkeypatch,
):
    _database, _runtime_engine, migration_engine, admin_engine, _runtime_role, schema = postgres_db
    from scripts.manage_cockpit_reader_key import issue_reader_key, revoke_reader_key

    monkeypatch.setenv("OLA_API_KEY_PEPPER", "test-only-secret-0123456789abcdef-abcdefgh")
    tenant_id = str(uuid.uuid4())
    key_admin_role = "ola_key_admin"

    with admin_engine.begin() as connection:
        connection.exec_driver_sql(
            f'INSERT INTO "{schema}".tenants (id, name) VALUES (%s, %s)',
            (tenant_id, "restricted-key-admin-test"),
        )

    key_admin_engine = create_engine(
        POSTGRES_URL,
        pool_pre_ping=True,
        connect_args={"options": f"-csearch_path={schema}"},
    )

    @event.listens_for(key_admin_engine, "connect")
    def assume_restricted_key_admin(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute(f'SET ROLE "{key_admin_role}"')
        cursor.close()
        dbapi_connection.commit()

    try:
        issued = issue_reader_key(key_admin_engine, tenant_id, 3600)
        first_revoke = revoke_reader_key(key_admin_engine, issued["key_id"])
        second_revoke = revoke_reader_key(key_admin_engine, issued["key_id"])

        assert issued["role"] == "cockpit_reader"
        assert first_revoke["status"] == "REVOKED"
        assert second_revoke["status"] == "ALREADY_REVOKED"
        assert first_revoke["revoked_at"] == second_revoke["revoked_at"]

        from app.api_key_hashing import api_key_fingerprint
        with migration_engine.connect() as connection:
            stored = connection.exec_driver_sql(
                "SELECT key_hash, role, revoked_at FROM api_keys WHERE id = %s",
                (issued["key_id"],),
            ).one()
        assert stored.key_hash == api_key_fingerprint(issued["api_key"])
        assert stored.key_hash != issued["api_key"]
        assert stored.role == "cockpit_reader"
        assert stored.revoked_at == first_revoke["revoked_at"]

        # The SECURITY DEFINER function must refuse to revoke non-reader roles.
        tenant_key_id = str(uuid.uuid4())
        with migration_engine.begin() as connection:
            connection.exec_driver_sql(
                """
                INSERT INTO api_keys
                    (id, tenant_id, key_hash, role, revoked_at, expires_at)
                VALUES (%s, %s, %s, 'tenant', NULL, NULL)
                """,
                (tenant_key_id, tenant_id, "3" * 64),
            )
        with pytest.raises(DBAPIError):
            revoke_reader_key(key_admin_engine, tenant_key_id)
        with migration_engine.connect() as connection:
            tenant_key_revoked_at = connection.exec_driver_sql(
                "SELECT revoked_at FROM api_keys WHERE id = %s",
                (tenant_key_id,),
            ).scalar_one()
        assert tenant_key_revoked_at is None

        # A caller-controlled temporary relation must not shadow the protected
        # permanent tables inside the SECURITY DEFINER issue procedure.
        shadow_key_id = str(uuid.uuid4())
        with key_admin_engine.connect() as connection:
            connection.exec_driver_sql(
                "CREATE TEMP TABLE api_keys (id VARCHAR(36), tenant_id VARCHAR(36), "
                "key_hash VARCHAR(64), role VARCHAR(32), revoked_at BIGINT, expires_at BIGINT)"
            )
            connection.exec_driver_sql("CREATE TEMP TABLE tenants (id VARCHAR(36))")
            shadow_expires_at = connection.exec_driver_sql(
                f'SELECT "{schema}".ola_issue_cockpit_reader_key(%s, %s, %s, %s)',
                (shadow_key_id, tenant_id, "2" * 64, 3600),
            ).scalar_one()
            assert shadow_expires_at > 0
            shadow_revoke = connection.exec_driver_sql(
                f'SELECT status, revoked_at FROM "{schema}".ola_revoke_cockpit_reader_key(%s)',
                (shadow_key_id,),
            ).one()
            assert shadow_revoke.status == "REVOKED"
            connection.exec_driver_sql("DROP TABLE pg_temp.api_keys, pg_temp.tenants")
        with migration_engine.connect() as connection:
            shadow_stored = connection.exec_driver_sql(
                "SELECT role, expires_at, revoked_at FROM api_keys WHERE id = %s",
                (shadow_key_id,),
            ).one()
        assert shadow_stored.role == "cockpit_reader"
        assert shadow_stored.expires_at == shadow_expires_at
        assert shadow_stored.revoked_at == shadow_revoke.revoked_at

        denied_queries = (
            "SELECT key_hash FROM api_keys",
            "SELECT role FROM api_keys",
            "SELECT id FROM tenants",
            "SELECT * FROM evidence_records",
            "CREATE TABLE key_admin_must_not_ddl (id INTEGER)",
        )
        for query in denied_queries:
            with pytest.raises(DBAPIError):
                with key_admin_engine.connect() as connection:
                    connection.exec_driver_sql(query).all()

        with pytest.raises(DBAPIError):
            with key_admin_engine.begin() as connection:
                connection.exec_driver_sql(
                    """
                    INSERT INTO api_keys
                        (id, tenant_id, key_hash, role, revoked_at, expires_at)
                    VALUES (%s, %s, %s, 'execution_approver', NULL, %s)
                    """,
                    (
                        str(uuid.uuid4()), tenant_id, "0" * 64, 1,
                    ),
                )

        with pytest.raises(DBAPIError):
            with key_admin_engine.begin() as connection:
                connection.exec_driver_sql(
                    "UPDATE api_keys SET role = 'execution_approver' WHERE id = %s",
                    (issued["key_id"],),
                )

        with pytest.raises(DBAPIError):
            with key_admin_engine.connect() as connection:
                connection.exec_driver_sql(
                    f'SELECT "{schema}".ola_issue_cockpit_reader_key(%s, %s, %s, %s)',
                    (str(uuid.uuid4()), tenant_id, "1" * 64, 90 * 24 * 60 * 60),
                ).scalar_one()
    finally:
        key_admin_engine.dispose()



def test_postgres_schema_verifier_rejects_changed_lifecycle_body_even_with_all_guards(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    from app.database import _cockpit_reader_key_admin_function_bodies, verify_postgres_schema

    quoted_schema = runtime_engine.dialect.identifier_preparer.quote_schema(schema)
    canonical_body = _cockpit_reader_key_admin_function_bodies(quoted_schema)[
        "ola_issue_cockpit_reader_key"
    ]
    tampered_body = canonical_body.replace(
        "BEGIN\n",
        "BEGIN\n    PERFORM 1;\n",
        1,
    )
    assert tampered_body != canonical_body
    unsafe_definition = f"""
        CREATE OR REPLACE FUNCTION "{schema}".ola_issue_cockpit_reader_key(
            p_key_id VARCHAR(36),
            p_tenant_id VARCHAR(36),
            p_key_hash VARCHAR(64),
            p_ttl_seconds BIGINT
        )
        RETURNS BIGINT
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $ola$${tampered_body}$ola$;
    """
    try:
        with migration_engine.begin() as connection:
            connection.exec_driver_sql('SET ROLE "ola_cockpit_key_admin_owner"')
            connection.exec_driver_sql(unsafe_definition)
            connection.exec_driver_sql("RESET ROLE")
        with pytest.raises(
            RuntimeError,
            match="cockpit_reader key-admin function is unsafe: ola_issue_cockpit_reader_key",
        ):
            verify_postgres_schema(runtime_engine)
    finally:
        _database.migrate_postgres_schema(migration_engine)
        verify_postgres_schema(runtime_engine)


def test_postgres_schema_verifier_rejects_issue_function_without_ttl_and_fingerprint_guards(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    unsafe_definition = f"""
        CREATE OR REPLACE FUNCTION "{schema}".ola_issue_cockpit_reader_key(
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
            IF p_ttl_seconds > 2592000 THEN
                RAISE EXCEPTION 'expires-in-seconds exceeds maximum';
            END IF;
            v_now := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
            v_expires_at := v_now + p_ttl_seconds;
            INSERT INTO "{schema}".api_keys
                (id, tenant_id, key_hash, role, revoked_at, expires_at)
            VALUES
                (p_key_id, p_tenant_id, p_key_hash, 'cockpit_reader', NULL, v_expires_at);
            RETURN v_expires_at;
        END;
        $ola$;
    """
    try:
        with migration_engine.begin() as connection:
            connection.exec_driver_sql('SET ROLE "ola_cockpit_key_admin_owner"')
            connection.exec_driver_sql(unsafe_definition)
            connection.exec_driver_sql("RESET ROLE")
        with pytest.raises(
            RuntimeError,
            match="cockpit_reader key-admin function is unsafe: ola_issue_cockpit_reader_key",
        ):
            verify_postgres_schema(runtime_engine)
    finally:
        _database.migrate_postgres_schema(migration_engine)
        verify_postgres_schema(runtime_engine)


def test_postgres_schema_verifier_rejects_revoke_function_without_role_guard(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    unsafe_definition = f"""
        CREATE OR REPLACE FUNCTION "{schema}".ola_revoke_cockpit_reader_key(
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
            FROM "{schema}".api_keys AS key_row
            WHERE key_row.id = p_key_id
            FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'API key id not found';
            END IF;
            IF v_revoked_at IS NOT NULL THEN
                RETURN QUERY SELECT 'ALREADY_REVOKED'::TEXT, v_revoked_at;
                RETURN;
            END IF;
            v_revoked_at := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
            UPDATE "{schema}".api_keys AS key_row
            SET revoked_at = v_revoked_at
            WHERE key_row.id = p_key_id
              AND key_row.role = 'cockpit_reader'
              AND key_row.revoked_at IS NULL;
            RETURN QUERY SELECT 'REVOKED'::TEXT, v_revoked_at;
        END;
        $ola$;
    """
    try:
        with migration_engine.begin() as connection:
            connection.exec_driver_sql('SET ROLE "ola_cockpit_key_admin_owner"')
            connection.exec_driver_sql(unsafe_definition)
            connection.exec_driver_sql("RESET ROLE")
        with pytest.raises(
            RuntimeError,
            match="cockpit_reader key-admin function is unsafe: ola_revoke_cockpit_reader_key",
        ):
            verify_postgres_schema(runtime_engine)
    finally:
        _database.migrate_postgres_schema(migration_engine)
        verify_postgres_schema(runtime_engine)


def test_postgres_schema_verifier_rejects_unqualified_cockpit_reader_issue_target(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    unsafe_definition = f"""
        CREATE OR REPLACE FUNCTION "{schema}".ola_issue_cockpit_reader_key(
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
                RAISE EXCEPTION 'expires-in-seconds must be between 3600 and 2592000';
            END IF;
            IF p_key_hash IS NULL OR p_key_hash !~ '^[0-9a-f]{{64}}$' THEN
                RAISE EXCEPTION 'key fingerprint must be a lowercase SHA-256 hex digest';
            END IF;
            v_now := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
            v_expires_at := v_now + p_ttl_seconds;
            INSERT INTO api_keys
                (id, tenant_id, key_hash, role, revoked_at, expires_at)
            VALUES
                (p_key_id, p_tenant_id, p_key_hash, 'cockpit_reader', NULL, v_expires_at);
            RETURN v_expires_at;
        END;
        $ola$;
    """
    try:
        with migration_engine.begin() as connection:
            connection.exec_driver_sql('SET ROLE "ola_cockpit_key_admin_owner"')
            connection.exec_driver_sql(unsafe_definition)
            connection.exec_driver_sql("RESET ROLE")
        with runtime_engine.connect() as runtime_connection:
            runtime_connection.exec_driver_sql(
                "CREATE TEMP TABLE api_keys (id VARCHAR(36), tenant_id VARCHAR(36), "
                "key_hash VARCHAR(64), role VARCHAR(32), revoked_at BIGINT, expires_at BIGINT)"
            )
            with pytest.raises(RuntimeError, match="cockpit_reader key-admin function is unsafe: ola_issue_cockpit_reader_key"):
                verify_postgres_schema(runtime_connection)
    finally:
        _database.migrate_postgres_schema(migration_engine)
        verify_postgres_schema(runtime_engine)


def test_postgres_schema_verifier_rejects_unqualified_cockpit_reader_revoke_target(postgres_db):
    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    from app.database import verify_postgres_schema

    unsafe_definition = f"""
        CREATE OR REPLACE FUNCTION "{schema}".ola_revoke_cockpit_reader_key(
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
            FROM api_keys AS key_row
            WHERE key_row.id = p_key_id
            FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'API key id not found';
            END IF;
            IF v_role IS DISTINCT FROM 'cockpit_reader' THEN
                RAISE EXCEPTION 'refusing to revoke a key that is not cockpit_reader';
            END IF;
            IF v_revoked_at IS NOT NULL THEN
                RETURN QUERY SELECT 'ALREADY_REVOKED'::TEXT, v_revoked_at;
                RETURN;
            END IF;
            v_revoked_at := floor(extract(epoch FROM pg_catalog.clock_timestamp()))::BIGINT;
            UPDATE api_keys AS key_row
            SET revoked_at = v_revoked_at
            WHERE key_row.id = p_key_id
              AND key_row.role = 'cockpit_reader'
              AND key_row.revoked_at IS NULL;
            RETURN QUERY SELECT 'REVOKED'::TEXT, v_revoked_at;
        END;
        $ola$;
    """
    try:
        with migration_engine.begin() as connection:
            connection.exec_driver_sql('SET ROLE "ola_cockpit_key_admin_owner"')
            connection.exec_driver_sql(unsafe_definition)
            connection.exec_driver_sql("RESET ROLE")
        with runtime_engine.connect() as runtime_connection:
            runtime_connection.exec_driver_sql(
                "CREATE TEMP TABLE api_keys (id VARCHAR(36), tenant_id VARCHAR(36), "
                "key_hash VARCHAR(64), role VARCHAR(32), revoked_at BIGINT, expires_at BIGINT)"
            )
            with pytest.raises(RuntimeError, match="cockpit_reader key-admin function is unsafe: ola_revoke_cockpit_reader_key"):
                verify_postgres_schema(runtime_connection)
    finally:
        _database.migrate_postgres_schema(migration_engine)
        verify_postgres_schema(runtime_engine)
