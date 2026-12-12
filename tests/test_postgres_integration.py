"""Real PostgreSQL tests. Set OLA_TEST_POSTGRES_URL to enable them."""
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, event, select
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
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        conn.exec_driver_sql(f'CREATE ROLE "{runtime_role}" NOLOGIN')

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
            # deliberately transfer a trigger function to the runtime role.
            conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            conn.exec_driver_sql(f'DROP OWNED BY "{runtime_role}"')
            conn.exec_driver_sql(f'DROP ROLE IF EXISTS "{runtime_role}"')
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


def _insert_preflight_evidence_record(migration_engine, tenant_id, payload):
    import json
    import uuid

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid.uuid4()), tenant_id, 0, "customer.note",
                json.dumps(payload), "0" * 64, "1" * 64,
            ),
        )


def test_postgres_evidence_v5_preflight_is_read_only_and_accepts_empty_cache(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.connect() as conn:
        before_evidence = conn.exec_driver_sql("SELECT COUNT(*) FROM evidence_records").scalar_one()
        before_modes = conn.exec_driver_sql("SELECT COUNT(*) FROM ola_evidence_chain_modes").scalar_one()
        report = database.preflight_postgres_evidence_v5_migration(conn)
        after_evidence = conn.exec_driver_sql("SELECT COUNT(*) FROM evidence_records").scalar_one()
        after_modes = conn.exec_driver_sql("SELECT COUNT(*) FROM ola_evidence_chain_modes").scalar_one()

    assert report["read_only"] is True
    assert report["ready_for_operator_review"] is True
    assert report["mode_cache_mismatch"] is False
    assert report["orphan_mode_cache_entries"] == []
    assert before_evidence == after_evidence == report["evidence_record_count"] == 0
    assert before_modes == after_modes == report["mode_cache_entry_count"] == 0


def test_postgres_evidence_v5_preflight_marks_orphan_mode_cache_entry_without_repair(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    orphan_tenant = "orphan-" + __import__("uuid").uuid4().hex[:24]
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO ola_evidence_chain_modes (tenant_id, last_seq, v5_activated)
            VALUES (%s, %s, %s)
            """,
            (orphan_tenant, 7, False),
        )

    with migration_engine.connect() as conn:
        before = conn.exec_driver_sql(
            "SELECT tenant_id, last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (orphan_tenant,),
        ).one()
        report = database.preflight_postgres_evidence_v5_migration(conn)
        after = conn.exec_driver_sql(
            "SELECT tenant_id, last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (orphan_tenant,),
        ).one()

    assert report["mode_cache_mismatch"] is True
    assert report["ready_for_operator_review"] is False
    assert "orphan_mode_cache_entries" in report["blockers"]
    assert report["orphan_mode_cache_entries"] == [{
        "tenant_id": orphan_tenant,
        "last_seq": 7,
        "v5_activated": False,
        "state": "orphan_mode_cache_entry",
    }]
    assert tuple(before) == tuple(after) == (orphan_tenant, 7, False)


def test_postgres_evidence_v5_preflight_blocks_last_seq_cache_mismatch(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = "mismatch-" + __import__("uuid").uuid4().hex[:20]
    _insert_preflight_evidence_record(migration_engine, tenant_id, {"legacy": "v4"})

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE ola_evidence_chain_modes SET last_seq = 9 WHERE tenant_id = %s",
            (tenant_id,),
        )
    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["mode_cache_mismatch"] is True
    assert report["ready_for_operator_review"] is False
    assert report["cache_mismatches"][0]["tenant_id"] == tenant_id
    assert report["cache_mismatches"][0]["last_seq_mismatch"] is True
    assert report["cache_mismatches"][0]["v5_activation_mismatch"] is False


def test_postgres_evidence_v5_preflight_blocks_v5_activation_cache_mismatch(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = "mismatch-" + __import__("uuid").uuid4().hex[:20]
    _insert_preflight_evidence_record(migration_engine, tenant_id, {"legacy": "v4"})

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE ola_evidence_chain_modes SET v5_activated = TRUE WHERE tenant_id = %s",
            (tenant_id,),
        )
    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["mode_cache_mismatch"] is True
    assert report["ready_for_operator_review"] is False
    assert report["cache_mismatches"][0]["tenant_id"] == tenant_id
    assert report["cache_mismatches"][0]["last_seq_mismatch"] is False
    assert report["cache_mismatches"][0]["v5_activation_mismatch"] is True


@pytest.mark.parametrize("payload", [
    {"application_data": "legacy v1"},
    {"__ola_evidence_v2__": {"version": 2}},
    {"__ola_evidence_v3__": {"version": 3}},
    {"__ola_evidence_v4__": {"version": 4}},
    {
        "__ola_evidence_v5__": {
            "version": 5,
            "key_id": "preflight-test-key",
            "record_type": "customer.note",
            "producer": "ola_runtime",
        }
    },
])
def test_postgres_migration_blocks_missing_mode_cache_for_any_evidence_version(postgres_db, payload):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = "legacy-" + __import__("uuid").uuid4().hex[:20]
    _insert_preflight_evidence_record(migration_engine, tenant_id, payload)

    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)
    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is True
    assert "mode_cache_table_missing" in report["blockers"]

    with pytest.raises(RuntimeError, match="preflight blocked: mode_cache_table_missing"):
        database.migrate_postgres_schema(migration_engine)

    inspector = __import__("sqlalchemy").inspect(migration_engine)
    assert inspector.has_table("evidence_records")
    assert not inspector.has_table("ola_evidence_chain_modes")


def test_postgres_evidence_v5_preflight_allows_missing_cache_only_with_empty_history(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")
    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["evidence_record_count"] == 0
    assert report["mode_cache_table_present"] is False
    assert report["ready_for_operator_review"] is True
    assert report["mode_cache_mismatch"] is False


def test_postgres_evidence_v5_preflight_rejects_invalid_cache_schema(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")
        conn.exec_driver_sql("""
            CREATE TABLE ola_evidence_chain_modes (
                tenant_id VARCHAR(36) PRIMARY KEY
            )
        """)

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is True
    assert "mode_cache_schema_invalid" in report["blockers"]




def test_postgres_evidence_v5_preflight_rejects_nullable_or_wrong_cache_columns(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")
        conn.exec_driver_sql("""
            CREATE TABLE ola_evidence_chain_modes (
                tenant_id VARCHAR(36) PRIMARY KEY,
                last_seq BIGINT,
                v5_activated BOOLEAN NOT NULL DEFAULT FALSE
            )
        """)

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is True
    assert "mode_cache_schema_invalid" in report["blockers"]


def test_postgres_evidence_v5_preflight_rejects_cache_without_primary_key(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")
        conn.exec_driver_sql("""
            CREATE TABLE ola_evidence_chain_modes (
                tenant_id VARCHAR(36) NOT NULL,
                last_seq INTEGER NOT NULL,
                v5_activated BOOLEAN NOT NULL DEFAULT FALSE
            )
        """)

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is True
    assert "mode_cache_schema_invalid" in report["blockers"]


def test_postgres_migration_creates_missing_cache_only_for_empty_history(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)
    assert report["evidence_record_count"] == 0
    assert report["ready_for_operator_review"] is True

    database.migrate_postgres_schema(migration_engine)

    inspector = __import__("sqlalchemy").inspect(migration_engine)
    assert inspector.has_table("ola_evidence_chain_modes")
    with migration_engine.connect() as conn:
        assert conn.exec_driver_sql(
            "SELECT COUNT(*) FROM ola_evidence_chain_modes"
        ).scalar_one() == 0



@pytest.mark.parametrize("payload", [
    {"application_data": "legacy v1"},
    {"__ola_evidence_v2__": {"version": 2}},
    {"__ola_evidence_v3__": {"version": 3}},
    {"__ola_evidence_v4__": {"version": 4}},
    {
        "__ola_evidence_v5__": {
            "version": 5,
            "key_id": "preflight-missing-entry",
            "record_type": "customer.note",
            "producer": "ola_runtime",
        }
    },
])
def test_postgres_preflight_blocks_missing_tenant_cache_row_without_repair(postgres_db, payload):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_id = "missing-" + __import__("uuid").uuid4().hex[:20]
    _insert_preflight_evidence_record(migration_engine, tenant_id, payload)

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "DELETE FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        )

    with migration_engine.connect() as conn:
        before_evidence = conn.exec_driver_sql(
            "SELECT COUNT(*) FROM evidence_records WHERE tenant_id = %s",
            (tenant_id,),
        ).scalar_one()
        before_cache = conn.exec_driver_sql(
            "SELECT COUNT(*) FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).scalar_one()
        report = database.preflight_postgres_evidence_v5_migration(conn)
        after_evidence = conn.exec_driver_sql(
            "SELECT COUNT(*) FROM evidence_records WHERE tenant_id = %s",
            (tenant_id,),
        ).scalar_one()
        after_cache = conn.exec_driver_sql(
            "SELECT COUNT(*) FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).scalar_one()

    assert report["mode_cache_mismatch"] is True
    assert report["ready_for_operator_review"] is False
    assert "missing_mode_cache_entries" in report["blockers"]
    assert {
        "tenant_id": tenant_id,
        "evidence_last_seq": 0,
        "evidence_v5_activated": "__ola_evidence_v5__" in payload,
        "state": "missing_mode_cache_entry",
    } in report["missing_mode_cache_entries"]
    assert before_evidence == after_evidence == 1
    assert before_cache == after_cache == 0

    with pytest.raises(RuntimeError, match="preflight blocked: missing_mode_cache_entries"):
        database.migrate_postgres_schema(migration_engine)

    with migration_engine.connect() as conn:
        assert conn.exec_driver_sql(
            "SELECT COUNT(*) FROM ola_evidence_chain_modes WHERE tenant_id = %s",
            (tenant_id,),
        ).scalar_one() == 0



def test_postgres_evidence_v5_preflight_rejects_noncanonical_cache_column_types(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ola_evidence_chain_modes")
        conn.exec_driver_sql("""
            CREATE TABLE ola_evidence_chain_modes (
                tenant_id TEXT NOT NULL PRIMARY KEY,
                last_seq BIGINT NOT NULL,
                v5_activated SMALLINT NOT NULL DEFAULT 0
            )
        """)

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is True
    assert "mode_cache_schema_invalid" in report["blockers"]



def test_postgres_evidence_v5_preflight_rejects_noncanonical_evidence_seq_type(postgres_db):
    database, _runtime_engine, migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "ALTER COLUMN seq TYPE TEXT USING seq::text"
        )

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is False
    assert "evidence_records_schema_invalid" in report["blockers"]


def test_postgres_evidence_v5_preflight_rejects_missing_tenant_sequence_uniqueness(postgres_db):
    database, _runtime_engine, migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DROP CONSTRAINT uq_evidence_tenant_seq"
        )

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert report["mode_cache_mismatch"] is False
    assert "evidence_records_schema_invalid" in report["blockers"]

def test_postgres_preflight_rejects_partial_unique_evidence_index(postgres_db):
    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "ALTER TABLE evidence_records DROP CONSTRAINT uq_evidence_tenant_seq"
        )
        conn.exec_driver_sql(
            "CREATE UNIQUE INDEX ix_evidence_partial_tenant_seq "
            "ON evidence_records (tenant_id, seq) WHERE seq > 0"
        )

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert "evidence_records_schema_invalid" in report["blockers"]


def test_postgres_preflight_rejects_invalid_unique_evidence_index(postgres_db):
    database, _runtime_engine, migration_engine, admin_engine, _runtime_role, schema = postgres_db
    tenant_id = str(uuid.uuid4())
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DROP CONSTRAINT uq_evidence_tenant_seq"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DISABLE TRIGGER evidence_no_v5_downgrade"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DISABLE TRIGGER evidence_advance_v5_chain_mode"
        )
        for _ in range(2):
            conn.exec_driver_sql(
                f'INSERT INTO "{schema}".evidence_records '
                "(id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (
                    str(uuid.uuid4()),
                    tenant_id,
                    7,
                    "ci_invalid_unique_index",
                    "{}",
                    "0" * 64,
                    "1" * 64,
                ),
            )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "ENABLE TRIGGER evidence_no_v5_downgrade"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "ENABLE TRIGGER evidence_advance_v5_chain_mode"
        )

    with admin_engine.connect() as base_connection:
        connection = base_connection.execution_options(isolation_level="AUTOCOMMIT")
        with pytest.raises(DBAPIError):
            connection.exec_driver_sql(
                f'CREATE UNIQUE INDEX CONCURRENTLY ix_evidence_invalid_tenant_seq '
                f'ON "{schema}".evidence_records (tenant_id, seq)'
            )

    with admin_engine.connect() as conn:
        invalid = conn.exec_driver_sql(
            """
            SELECT i.indisvalid
            FROM pg_catalog.pg_index AS i
            JOIN pg_catalog.pg_class AS t ON t.oid = i.indrelid
            JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
            JOIN pg_catalog.pg_class AS x ON x.oid = i.indexrelid
            WHERE n.nspname = %s
              AND t.relname = 'evidence_records'
              AND x.relname = 'ix_evidence_invalid_tenant_seq'
            """,
            (schema,),
        ).scalar_one()
        assert invalid is False
        reflected = [
            index for index in __import__("sqlalchemy").inspect(conn).get_indexes(
                "evidence_records", schema=schema
            )
            if index.get("name") == "ix_evidence_invalid_tenant_seq"
        ]
        assert len(reflected) == 1
        assert reflected[0].get("dialect_options", {}).get("postgresql_invalid") is True

    # Keep cache state consistent so the invalid-index assertion cannot be
    # satisfied by the independent missing-tenant-cache blocker.
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO ola_evidence_chain_modes (tenant_id, last_seq, v5_activated)
            VALUES (%s, %s, %s)
            """,
            (tenant_id, 7, False),
        )

    with migration_engine.connect() as conn:
        report = database.preflight_postgres_evidence_v5_migration(conn)

    assert report["ready_for_operator_review"] is False
    assert "evidence_records_schema_invalid" in report["blockers"]


@pytest.mark.parametrize(("function_name", "trigger_name"), [
    ("ola_reject_evidence_mutation", "evidence_no_update"),
    ("ola_reject_evidence_version_downgrade", "evidence_no_v5_downgrade"),
    ("ola_advance_evidence_chain_mode", "evidence_advance_v5_chain_mode"),
])
def test_postgres_startup_rejects_modified_evidence_trigger_function_source(
    postgres_db, function_name, trigger_name,
):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        original_source = conn.exec_driver_sql(
            """
            SELECT p.prosrc
            FROM pg_proc AS p
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.nspname = %s AND p.proname = %s AND p.pronargs = 0
            """,
            (schema, function_name),
        ).scalar_one()
        if "RETURN NEW;" in original_source:
            modified_source = original_source.replace(
                "RETURN NEW;", "PERFORM 1;\n        RETURN NEW;", 1,
            )
        else:
            modified_source = original_source.replace(
                "RAISE EXCEPTION", "PERFORM 1;\n        RAISE EXCEPTION", 1,
            )
        assert modified_source != original_source
        security_clause = (
            " SECURITY DEFINER SET search_path = pg_catalog"
            if function_name != "ola_reject_evidence_mutation"
            else ""
        )
        conn.exec_driver_sql(
            f'CREATE OR REPLACE FUNCTION "{schema}"."{function_name}"() '
            f'RETURNS trigger LANGUAGE plpgsql{security_clause} '
            f'AS $ola${modified_source}$ola$;'
        )

    with pytest.raises(
        RuntimeError,
        match=f"evidence trigger definition is invalid: {trigger_name}",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_extra_event_on_v5_guard_trigger(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DROP TRIGGER evidence_no_v5_downgrade ON "{schema}".evidence_records'
        )
        conn.exec_driver_sql(
            f'''
            CREATE TRIGGER evidence_no_v5_downgrade
            BEFORE INSERT OR UPDATE ON "{schema}".evidence_records
            FOR EACH ROW EXECUTE FUNCTION
                "{schema}".ola_reject_evidence_version_downgrade()
            '''
        )

    with pytest.raises(
        RuntimeError,
        match="evidence trigger definition is invalid: evidence_no_v5_downgrade",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_narrowed_update_of_evidence_trigger(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DROP TRIGGER evidence_no_update ON "{schema}".evidence_records'
        )
        conn.exec_driver_sql(
            f'''
            CREATE TRIGGER evidence_no_update
            BEFORE UPDATE OF record_hash ON "{schema}".evidence_records
            FOR EACH ROW EXECUTE FUNCTION
                "{schema}".ola_reject_evidence_mutation()
            '''
        )

    with pytest.raises(
        RuntimeError,
        match="evidence trigger definition is invalid: evidence_no_update",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_evidence_trigger_function_from_foreign_schema(
    postgres_db,
):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    foreign_schema = schema + "_foreign"
    try:
        with admin_engine.begin() as conn:
            original_source = conn.exec_driver_sql(
                """
                SELECT p.prosrc
                FROM pg_proc AS p
                JOIN pg_namespace AS n ON n.oid = p.pronamespace
                WHERE n.nspname = %s
                  AND p.proname = 'ola_reject_evidence_mutation'
                  AND p.pronargs = 0
                """,
                (schema,),
            ).scalar_one()
            conn.exec_driver_sql(f'CREATE SCHEMA "{foreign_schema}"')
            conn.exec_driver_sql(
                f'''
                CREATE FUNCTION "{foreign_schema}".ola_reject_evidence_mutation()
                RETURNS trigger LANGUAGE plpgsql
                AS $ola${original_source}$ola$;
                '''
            )
            conn.exec_driver_sql(
                f'DROP TRIGGER evidence_no_update ON "{schema}".evidence_records'
            )
            conn.exec_driver_sql(
                f'''
                CREATE TRIGGER evidence_no_update
                BEFORE UPDATE ON "{schema}".evidence_records
                FOR EACH ROW EXECUTE FUNCTION
                    "{foreign_schema}".ola_reject_evidence_mutation()
                '''
            )

        with pytest.raises(
            RuntimeError,
            match="evidence trigger definition is invalid: evidence_no_update",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(
                f'DROP SCHEMA IF EXISTS "{foreign_schema}" CASCADE'
            )


def test_postgres_startup_rejects_unexpected_evidence_trigger(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'''
            CREATE TRIGGER evidence_unexpected_insert
            BEFORE INSERT ON "{schema}".evidence_records
            FOR EACH ROW EXECUTE FUNCTION "{schema}".ola_reject_evidence_mutation()
            '''
        )

    with pytest.raises(
        RuntimeError,
        match="PostgreSQL evidence trigger set is invalid",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_partial_unique_evidence_index(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DROP CONSTRAINT uq_evidence_tenant_seq"
        )
        conn.exec_driver_sql(
            f'CREATE UNIQUE INDEX ix_evidence_partial_tenant_seq '
            f'ON "{schema}".evidence_records (tenant_id, seq) WHERE seq > 0'
        )

    with pytest.raises(
        RuntimeError,
        match="missing required unique constraints/indexes",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_invalid_unique_evidence_index(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    tenant_id = str(uuid.uuid4())
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DROP CONSTRAINT uq_evidence_tenant_seq"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DISABLE TRIGGER evidence_no_v5_downgrade"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DISABLE TRIGGER evidence_advance_v5_chain_mode"
        )
        for _ in range(2):
            conn.exec_driver_sql(
                f'INSERT INTO "{schema}".evidence_records '
                "(id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (
                    str(uuid.uuid4()), tenant_id, 7, "ci_invalid_unique_index",
                    "{}", "0" * 64, "1" * 64,
                ),
            )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "ENABLE TRIGGER evidence_no_v5_downgrade"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "ENABLE TRIGGER evidence_advance_v5_chain_mode"
        )

    with admin_engine.connect() as base_connection:
        connection = base_connection.execution_options(isolation_level="AUTOCOMMIT")
        with pytest.raises(DBAPIError):
            connection.exec_driver_sql(
                f'CREATE UNIQUE INDEX CONCURRENTLY ix_evidence_invalid_tenant_seq '
                f'ON "{schema}".evidence_records (tenant_id, seq)'
            )

    with admin_engine.connect() as conn:
        invalid = conn.exec_driver_sql(
            """
            SELECT i.indisvalid
            FROM pg_catalog.pg_index AS i
            JOIN pg_catalog.pg_class AS t ON t.oid = i.indrelid
            JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
            JOIN pg_catalog.pg_class AS x ON x.oid = i.indexrelid
            WHERE n.nspname = %s
              AND t.relname = 'evidence_records'
              AND x.relname = 'ix_evidence_invalid_tenant_seq'
            """,
            (schema,),
        ).scalar_one()
        assert invalid is False
        reflected = [
            index for index in __import__("sqlalchemy").inspect(conn).get_indexes(
                "evidence_records", schema=schema
            )
            if index.get("name") == "ix_evidence_invalid_tenant_seq"
        ]
        assert len(reflected) == 1
        assert reflected[0].get("dialect_options", {}).get("postgresql_invalid") is True

    with pytest.raises(
        RuntimeError,
        match="missing required unique constraints/indexes",
    ):
        database.verify_postgres_schema(runtime_engine)


def test_postgres_startup_rejects_noncanonical_evidence_primary_key(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "DROP CONSTRAINT evidence_records_pkey"
        )
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records '
            "ADD CONSTRAINT evidence_records_pkey PRIMARY KEY (tenant_id, id)"
        )

    with pytest.raises(
        RuntimeError,
        match="PostgreSQL table evidence_records is missing its required primary key",
    ):
        database.verify_postgres_schema(runtime_engine)

@pytest.mark.parametrize(
    ("column_name", "mutation_sql"),
    [
        ("record_type", "ALTER COLUMN record_type TYPE VARCHAR(101)"),
        ("seq", "ALTER COLUMN seq TYPE BIGINT"),
        ("payload_json", "ALTER COLUMN payload_json DROP NOT NULL"),
    ],
)


def test_postgres_startup_rejects_noncanonical_evidence_column_contract(
    postgres_db, column_name, mutation_sql,
):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".evidence_records {mutation_sql}'
        )

    with pytest.raises(
        RuntimeError,
        match="PostgreSQL table evidence_records has an invalid column contract",
    ):
        database.verify_postgres_schema(runtime_engine)
