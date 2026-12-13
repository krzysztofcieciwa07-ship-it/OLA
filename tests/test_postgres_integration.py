"""Real PostgreSQL tests. Set OLA_TEST_POSTGRES_URL to enable them."""
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, event, select, text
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
            # Human Gate membership is managed out-of-band; runtime must read only.
            conn.exec_driver_sql(
                f'REVOKE ALL ON TABLE "{schema}".human_gate_memberships FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT ON TABLE "{schema}".human_gate_memberships TO "{runtime_role}"'
            )
            # Approval nonces are append-only: runtime may read/insert, never mutate/delete.
            conn.exec_driver_sql(
                f'REVOKE ALL ON TABLE "{schema}".human_gate_approval_nonce_ledger FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT, INSERT ON TABLE "{schema}".human_gate_approval_nonce_ledger TO "{runtime_role}"'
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
        try:
            if runtime_engine is not None:
                runtime_engine.dispose()
            migration_engine.dispose()
            # A leaked PostgreSQL transaction can hold relation locks and make
            # DROP SCHEMA wait until the entire CI job is cancelled. Bound cleanup
            # and emit the remaining sessions/locks so the exact blocker is visible.
            with admin_engine.connect() as conn:
                conn.exec_driver_sql("SET lock_timeout = '10s'")
                conn.exec_driver_sql("SET statement_timeout = '30s'")
                conn.commit()
                try:
                    with conn.begin():
                        # Drop the isolated schema first: security regression tests may
                        # deliberately transfer a trigger function to the runtime role.
                        conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
                except DBAPIError as exc:
                    conn.rollback()
                    sessions = conn.execute(text("""
                        SELECT pid, usename, application_name, state,
                               wait_event_type, wait_event,
                               EXTRACT(EPOCH FROM (clock_timestamp() - xact_start)) AS xact_age_seconds,
                               LEFT(query, 500) AS query
                        FROM pg_stat_activity
                        WHERE datname = current_database()
                          AND pid <> pg_backend_pid()
                          AND (xact_start IS NOT NULL OR state <> 'idle')
                        ORDER BY xact_start NULLS LAST
                    """)).mappings().all()
                    locks = conn.execute(text("""
                        SELECT activity.pid, namespace.nspname, relation.relname,
                               locks.mode, locks.granted, activity.state,
                               LEFT(activity.query, 500) AS query
                        FROM pg_locks AS locks
                        JOIN pg_stat_activity AS activity ON activity.pid = locks.pid
                        LEFT JOIN pg_class AS relation ON relation.oid = locks.relation
                        LEFT JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
                        WHERE namespace.nspname = :schema
                          AND activity.pid <> pg_backend_pid()
                        ORDER BY activity.pid, relation.relname, locks.mode
                    """), {"schema": schema}).mappings().all()
                    raise RuntimeError(
                        f"PostgreSQL test cleanup could not drop schema {schema!r}; "
                        f"active_sessions={list(sessions)!r}; schema_locks={list(locks)!r}"
                    ) from exc
                with conn.begin():
                    conn.exec_driver_sql(f'DROP OWNED BY "{runtime_role}"')
                    conn.exec_driver_sql(f'DROP ROLE IF EXISTS "{runtime_role}"')

        finally:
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

    # The chain-mode cache is only mutated by its owner-controlled SECURITY DEFINER
    # trigger; the runtime role must not be able to install another trigger.
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'GRANT TRIGGER ON TABLE "{schema}".ola_evidence_chain_modes TO "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="must not have TRIGGER on ola_evidence_chain_modes"):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'REVOKE TRIGGER ON TABLE "{schema}".ola_evidence_chain_modes FROM "{runtime_role}"'
        )

    for table_name in ("evidence_records", "ola_evidence_chain_modes"):
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(
                f'GRANT REFERENCES ON TABLE "{schema}"."{table_name}" TO "{runtime_role}"'
            )
        with pytest.raises(RuntimeError, match="must not have REFERENCES on protected evidence tables"):
            database.verify_postgres_schema(runtime_engine)
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(
                f'REVOKE REFERENCES ON TABLE "{schema}"."{table_name}" FROM "{runtime_role}"'
            )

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




def test_postgres_membership_rls_verifier_rejects_extra_permissive_policy(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db

    with migration_engine.begin() as conn:
        conn.exec_driver_sql("""
            CREATE POLICY human_gate_memberships_unrestricted_test
            ON human_gate_memberships
            FOR SELECT
            USING (true)
        """)

    with pytest.raises(RuntimeError, match="missing, duplicated or invalid"):
        database.verify_postgres_schema(runtime_engine)

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "DROP POLICY human_gate_memberships_unrestricted_test ON human_gate_memberships"
        )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_membership_rls_verifier_rejects_role_scoped_policy(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DROP POLICY human_gate_memberships_tenant_isolation ON "{schema}".human_gate_memberships'
        )
        migration_user = conn.exec_driver_sql("SELECT current_user").scalar_one()
        quoted_role = conn.dialect.identifier_preparer.quote(migration_user)
        conn.exec_driver_sql(f'''
            CREATE POLICY human_gate_memberships_tenant_isolation
            ON "{schema}".human_gate_memberships
            FOR ALL TO {quoted_role}
            USING (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
            WITH CHECK (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
        ''')

    try:
        with pytest.raises(RuntimeError, match="missing, duplicated or invalid"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f'DROP POLICY human_gate_memberships_tenant_isolation ON "{schema}".human_gate_memberships'
            )
            conn.exec_driver_sql(f'''
                CREATE POLICY human_gate_memberships_tenant_isolation
                ON "{schema}".human_gate_memberships
                FOR ALL
                USING (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
                WITH CHECK (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
            ''')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_membership_rls_verifier_rejects_restrictive_policy(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DROP POLICY human_gate_memberships_tenant_isolation ON "{schema}".human_gate_memberships'
        )
        conn.exec_driver_sql(f'''
            CREATE POLICY human_gate_memberships_tenant_isolation
            ON "{schema}".human_gate_memberships
            AS RESTRICTIVE
            FOR ALL TO PUBLIC
            USING (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
            WITH CHECK (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
        ''')

    try:
        with pytest.raises(RuntimeError, match="missing, duplicated or invalid"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f'DROP POLICY human_gate_memberships_tenant_isolation ON "{schema}".human_gate_memberships'
            )
            conn.exec_driver_sql(f'''
                CREATE POLICY human_gate_memberships_tenant_isolation
                ON "{schema}".human_gate_memberships
                FOR ALL
                USING (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
                WITH CHECK (tenant_id::text = current_setting('ola.human_gate_tenant_id', true))
            ''')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_verifier_rejects_disabled_membership_truncate_trigger(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_memberships DISABLE TRIGGER human_gate_membership_no_truncate'
        )
    try:
        with pytest.raises(RuntimeError, match="trigger is disabled"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f'ALTER TABLE "{schema}".human_gate_memberships ENABLE TRIGGER human_gate_membership_no_truncate'
            )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_verifier_rejects_disabled_nonce_truncate_trigger(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_approval_nonce_ledger DISABLE TRIGGER human_gate_approval_nonce_no_truncate'
        )
    try:
        with pytest.raises(RuntimeError, match="trigger is disabled"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f'ALTER TABLE "{schema}".human_gate_approval_nonce_ledger ENABLE TRIGGER human_gate_approval_nonce_no_truncate'
            )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_runtime_rejects_trigger_and_references_privileges(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    grants = (
        ("human_gate_memberships", "TRIGGER"),
        ("human_gate_memberships", "REFERENCES"),
        ("human_gate_approval_nonce_ledger", "TRIGGER"),
        ("human_gate_approval_nonce_ledger", "REFERENCES"),
    )
    try:
        for table_name, privilege in grants:
            with admin_engine.begin() as conn:
                conn.exec_driver_sql(
                    f'GRANT {privilege} ON TABLE "{schema}"."{table_name}" TO "{runtime_role}"'
                )
            expected_message = (
                "membership table must be SELECT-only"
                if table_name == "human_gate_memberships"
                else "nonce ledger requires SELECT/INSERT only"
            )
            with pytest.raises(RuntimeError, match=expected_message):
                database.verify_postgres_schema(runtime_engine)
            with admin_engine.begin() as conn:
                conn.exec_driver_sql(
                    f'REVOKE {privilege} ON TABLE "{schema}"."{table_name}" FROM "{runtime_role}"'
                )
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            for table_name, privilege in grants:
                conn.exec_driver_sql(
                    f'REVOKE {privilege} ON TABLE "{schema}"."{table_name}" FROM "{runtime_role}"'
                )


def test_postgres_human_gate_rls_verifier_rejects_inherited_ddl_and_replication_roles(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, _schema = postgres_db

    for attribute in ("CREATEROLE", "CREATEDB", "REPLICATION"):
        inherited_role = "ola_priv_" + uuid.uuid4().hex[:12]
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(
                f'CREATE ROLE "{inherited_role}" NOLOGIN {attribute}'
            )
            conn.exec_driver_sql(
                f'GRANT "{inherited_role}" TO "{runtime_role}"'
            )
        try:
            with pytest.raises(
                RuntimeError,
                match="must not have or inherit CREATEROLE/CREATEDB/REPLICATION",
            ):
                database.verify_postgres_schema(runtime_engine)
        finally:
            with admin_engine.begin() as conn:
                conn.exec_driver_sql(
                    f'REVOKE "{inherited_role}" FROM "{runtime_role}"'
                )
                conn.exec_driver_sql(f'DROP ROLE "{inherited_role}"')
        database.verify_postgres_schema(runtime_engine)


def test_postgres_membership_rls_verifier_rejects_bypassrls_runtime_role(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, _schema = postgres_db

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f'ALTER ROLE "{runtime_role}" BYPASSRLS')

    try:
        with pytest.raises(RuntimeError, match="Human Gate membership runtime role must not own/inherit table ownership or inherit SUPERUSER/BYPASSRLS"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f'ALTER ROLE "{runtime_role}" NOBYPASSRLS')

    database.verify_postgres_schema(runtime_engine)

def test_postgres_membership_rls_is_tenant_scoped_and_transaction_local(postgres_db):
    from sqlalchemy import select, text
    from app.models import HumanGateMembership, Tenant

    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_a = str(uuid.uuid4())
    tenant_b = str(uuid.uuid4())
    principal_a = str(uuid.uuid4())
    principal_b = str(uuid.uuid4())

    with migration_engine.begin() as conn:
        conn.execute(
            Tenant.__table__.insert(),
            [
                {"id": tenant_a, "name": "RLS tenant A"},
                {"id": tenant_b, "name": "RLS tenant B"},
            ],
        )
        for tenant_id, principal_id, tenant_suffix, fingerprint in (
            (tenant_a, principal_a, "a", "a" * 64),
            (tenant_b, principal_b, "b", "b" * 64),
        ):
            # Even an out-of-band administrator/owner must scope writes when
            # FORCE ROW LEVEL SECURITY is enabled on the membership table.
            conn.execute(
                text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )
            conn.execute(
                HumanGateMembership.__table__.insert(),
                {
                    "id": principal_id,
                    "tenant_id": tenant_id,
                    "issuer": f"https://issuer.example.test/tenant-{tenant_suffix}",
                    "subject_fingerprint": fingerprint,
                    "fingerprint_key_id": "identity-k1",
                    "role": "execution_approver",
                    "membership_version": 1,
                    "active": True,
                    "revoked_at": None,
                    "created_at": 1795318200,
                },
            )

    with database.SessionLocal() as db:
        # No transaction-local tenant context must fail closed to zero rows.
        assert db.scalars(select(HumanGateMembership)).all() == []

        database.set_human_gate_tenant_scope(db, tenant_a)
        with pytest.raises(RuntimeError, match="cannot change within the same transaction"):
            database.set_human_gate_tenant_scope(db, tenant_b)
        rows_a = db.scalars(select(HumanGateMembership)).all()
        assert [row.id for row in rows_a] == [principal_a]
        db.commit()

        # SET LOCAL semantics: context must not leak into a fresh transaction.
        assert db.scalars(select(HumanGateMembership)).all() == []
        database.set_human_gate_tenant_scope(db, tenant_b)
        rows_b = db.scalars(select(HumanGateMembership)).all()
        assert [row.id for row in rows_b] == [principal_b]
        db.commit()

        # A second tenant context cannot read tenant A by primary key either.
        db.expunge_all()
        database.set_human_gate_tenant_scope(db, tenant_b)
        assert db.get(HumanGateMembership, principal_a) is None



def test_postgres_runtime_rejects_write_access_to_human_gate_memberships(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db

    # Membership rows are administered out-of-band; runtime must be SELECT-only.
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'GRANT INSERT ON TABLE "{schema}".human_gate_memberships TO "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="Human Gate membership table must be SELECT-only for runtime role"):
        database.verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'REVOKE INSERT ON TABLE "{schema}".human_gate_memberships FROM "{runtime_role}"'
        )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_schema_fails_closed_when_human_gate_approval_nonce_ledger_is_missing(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DROP TABLE IF EXISTS "{schema}".human_gate_approval_nonce_ledger CASCADE'
        )

    with pytest.raises(RuntimeError, match="human_gate_approval_nonce_ledger"):
        database.verify_postgres_schema(runtime_engine)



def test_postgres_human_gate_approval_nonce_is_atomic_append_only_and_tenant_scoped(postgres_db):
    database, runtime_engine, migration_engine, admin_engine, runtime_role, schema = postgres_db
    from app.approval_nonce_ledger import (
        ApprovalNonceReplayError,
        PostgresApprovalNonceLedger,
    )
    from app.models import HumanGateApprovalNonce, Tenant

    tenant_id = str(uuid.uuid4())
    approval_id = str(uuid.uuid4())
    nonce = str(uuid.uuid4())
    operation_id = str(uuid.uuid4())
    envelope_sha256 = "a" * 64
    now = 1795318200
    ledger = PostgresApprovalNonceLedger()

    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="Human Gate approval nonce tenant"))
        db.commit()

    def consume_once(_index):
        with database.SessionLocal() as db:
            try:
                row_id = ledger.consume(
                    db,
                    tenant_id=tenant_id,
                    approval_id=approval_id,
                    nonce=nonce,
                    operation_id=operation_id,
                    action="EXECUTE_PAID_ORDER",
                    resource_type="checkout_order",
                    resource_id=str(uuid.uuid4()),
                    envelope_sha256=envelope_sha256,
                    consumed_at=now,
                )
                db.commit()
                return ("consumed", row_id)
            except ApprovalNonceReplayError:
                db.rollback()
                return ("replay", None)

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(consume_once, range(8)))

    consumed = [item for item in outcomes if item[0] == "consumed"]
    replayed = [item for item in outcomes if item[0] == "replay"]
    assert len(consumed) == 1
    assert len(replayed) == 7

    with database.SessionLocal() as db:
        db.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        rows = db.scalars(
            select(HumanGateApprovalNonce).where(
                HumanGateApprovalNonce.tenant_id == tenant_id
            )
        ).all()
        assert len(rows) == 1
        assert rows[0].approval_id == approval_id
        assert rows[0].nonce == nonce
        assert rows[0].operation_id == operation_id
        assert rows[0].envelope_sha256 == envelope_sha256

    # Either one-use key is sufficient to reject another consumption.
    with database.SessionLocal() as db:
        with pytest.raises(ApprovalNonceReplayError):
            ledger.consume(
                db, tenant_id=tenant_id, approval_id=approval_id,
                nonce=str(uuid.uuid4()), operation_id=str(uuid.uuid4()),
                action="EXECUTE_PAID_ORDER", resource_type="checkout_order",
                resource_id=str(uuid.uuid4()), envelope_sha256=envelope_sha256,
                consumed_at=now + 1,
            )
        db.rollback()
    with database.SessionLocal() as db:
        with pytest.raises(ApprovalNonceReplayError):
            ledger.consume(
                db, tenant_id=tenant_id, approval_id=str(uuid.uuid4()),
                nonce=nonce, operation_id=str(uuid.uuid4()),
                action="EXECUTE_PAID_ORDER", resource_type="checkout_order",
                resource_id=str(uuid.uuid4()), envelope_sha256=envelope_sha256,
                consumed_at=now + 2,
            )
        db.rollback()

    # The database blocks privileged accidental mutation as a second layer.
    with migration_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        with pytest.raises(DBAPIError):
            conn.exec_driver_sql(
                'UPDATE human_gate_approval_nonce_ledger SET consumed_at = 1 WHERE tenant_id = %s',
                (tenant_id,),
            )
    with migration_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        with pytest.raises(DBAPIError):
            conn.exec_driver_sql(
                'DELETE FROM human_gate_approval_nonce_ledger WHERE tenant_id = %s',
                (tenant_id,),
            )

    # Owner/migration-level TRUNCATE is blocked independently of runtime grants.
    with migration_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        with pytest.raises(DBAPIError, match="append-only and cannot be truncated"):
            conn.exec_driver_sql(f'TRUNCATE TABLE "{schema}".human_gate_approval_nonce_ledger')

    database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'GRANT UPDATE, DELETE, TRUNCATE ON TABLE "{schema}".human_gate_approval_nonce_ledger TO "{runtime_role}"'
        )
    with pytest.raises(RuntimeError, match="Human Gate approval nonce ledger requires SELECT/INSERT only"):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE "{schema}".human_gate_approval_nonce_ledger FROM "{runtime_role}"'
        )
    database.verify_postgres_schema(runtime_engine)


def test_human_gate_approval_nonce_ledger_fails_closed_without_postgresql():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app.approval_nonce_ledger import (
        ApprovalNonceLedgerUnavailable,
        PostgresApprovalNonceLedger,
    )

    engine = create_engine("sqlite:///:memory:")
    try:
        with Session(engine) as db:
            with pytest.raises(ApprovalNonceLedgerUnavailable, match="requires PostgreSQL"):
                PostgresApprovalNonceLedger().consume(
                    db,
                    tenant_id=str(uuid.uuid4()),
                    approval_id=str(uuid.uuid4()),
                    nonce=str(uuid.uuid4()),
                    operation_id=str(uuid.uuid4()),
                    action="EXECUTE_PAID_ORDER",
                    resource_type="checkout_order",
                    resource_id=str(uuid.uuid4()),
                    envelope_sha256="b" * 64,
                    consumed_at=1795318200,
                )
    finally:
        engine.dispose()



def test_postgres_human_gate_approval_nonce_rls_is_tenant_scoped_and_fails_closed(postgres_db):
    from sqlalchemy import select, text
    from app.models import HumanGateApprovalNonce, Tenant

    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_a, tenant_b = str(uuid.uuid4()), str(uuid.uuid4())
    def row_values(tenant_id):
        return {
            "id": str(uuid.uuid4()), "tenant_id": tenant_id,
            "approval_id": str(uuid.uuid4()), "nonce": str(uuid.uuid4()),
            "operation_id": str(uuid.uuid4()), "action": "EXECUTE_PAID_ORDER",
            "resource_type": "checkout_order", "resource_id": str(uuid.uuid4()),
            "envelope_sha256": "a" * 64, "consumed_at": 1795318200,
        }
    with migration_engine.begin() as conn:
        conn.execute(Tenant.__table__.insert(), [
            {"id": tenant_a, "name": "Nonce RLS tenant A"},
            {"id": tenant_b, "name": "Nonce RLS tenant B"},
        ])
    for tenant_id in (tenant_a, tenant_b):
        with migration_engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )
            conn.execute(HumanGateApprovalNonce.__table__.insert().values(**row_values(tenant_id)))

    with database.SessionLocal() as db:
        assert db.scalars(select(HumanGateApprovalNonce)).all() == []
        with pytest.raises(DBAPIError):
            db.execute(HumanGateApprovalNonce.__table__.insert().values(**row_values(tenant_a)))
        db.rollback()
        db.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_a},
        )
        rows_a = db.scalars(select(HumanGateApprovalNonce)).all()
        assert len(rows_a) == 1 and rows_a[0].tenant_id == tenant_a
        db.commit()
        db.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_b},
        )
        rows_b = db.scalars(select(HumanGateApprovalNonce)).all()
        assert len(rows_b) == 1 and rows_b[0].tenant_id == tenant_b
        db.commit()
        db.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_b},
        )
        with pytest.raises(DBAPIError):
            db.execute(HumanGateApprovalNonce.__table__.insert().values(**row_values(tenant_a)))
        db.rollback()



def test_nonce_ledger_refuses_tenant_scope_switch_inside_same_transaction(postgres_db):
    from app.approval_nonce_ledger import (
        ApprovalNonceLedgerUnavailable,
        PostgresApprovalNonceLedger,
    )
    from app.models import HumanGateApprovalNonce, Tenant

    database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_a, tenant_b = str(uuid.uuid4()), str(uuid.uuid4())
    with migration_engine.begin() as conn:
        conn.execute(Tenant.__table__.insert(), [
            {"id": tenant_a, "name": "Nonce transaction tenant A"},
            {"id": tenant_b, "name": "Nonce transaction tenant B"},
        ])

    ledger = PostgresApprovalNonceLedger()
    envelope_sha256 = "c" * 64

    def values(tenant_id):
        return {
            "tenant_id": tenant_id,
            "approval_id": str(uuid.uuid4()),
            "nonce": str(uuid.uuid4()),
            "operation_id": str(uuid.uuid4()),
            "action": "EXECUTE_PAID_ORDER",
            "resource_type": "checkout_order",
            "resource_id": str(uuid.uuid4()),
            "envelope_sha256": envelope_sha256,
            "consumed_at": 1795318200,
        }

    with database.SessionLocal() as db:
        ledger.consume(db, **values(tenant_a))
        with pytest.raises(
            ApprovalNonceLedgerUnavailable,
            match="tenant scope cannot change within this transaction",
        ):
            ledger.consume(db, **values(tenant_b))
        db.rollback()

    # The failed cross-tenant switch must not leave the first nonce claim committed.
    with migration_engine.begin() as conn:
        remaining = conn.execute(
            text(
                "SELECT count(*) FROM human_gate_approval_nonce_ledger "
                "WHERE tenant_id = :tenant_id"
            ),
            {"tenant_id": tenant_a},
        ).scalar_one()
    assert remaining == 0


def test_postgres_nonce_ledger_rls_verifier_rejects_extra_policy_and_bypassrls(postgres_db):
    database, runtime_engine, migration_engine, admin_engine, runtime_role, _schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("""
            CREATE POLICY human_gate_nonce_unrestricted_test
            ON human_gate_approval_nonce_ledger
            FOR SELECT USING (true)
        """)
    with pytest.raises(RuntimeError, match="RLS policy is missing, duplicated or invalid"):
        database.verify_postgres_schema(runtime_engine)
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "DROP POLICY human_gate_nonce_unrestricted_test ON human_gate_approval_nonce_ledger"
        )
    database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f'ALTER ROLE "{runtime_role}" BYPASSRLS')
    try:
        with pytest.raises(RuntimeError, match="PostgreSQL Human Gate membership runtime role must not own/inherit table ownership or inherit SUPERUSER/BYPASSRLS"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f'ALTER ROLE "{runtime_role}" NOBYPASSRLS')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_runtime_rejects_inherited_owner_and_bypassrls_roles(postgres_db):
    from sqlalchemy import text
    from app import database

    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    quoted_runtime_role = admin_engine.dialect.identifier_preparer.quote(runtime_role)
    isolated_owner_role = f"ola_test_human_gate_owner_{uuid.uuid4().hex[:12]}"
    quoted_isolated_owner = admin_engine.dialect.identifier_preparer.quote(isolated_owner_role)
    bypass_role = f"ola_test_bypassrls_{uuid.uuid4().hex[:12]}"
    quoted_bypass_role = admin_engine.dialect.identifier_preparer.quote(bypass_role)

    with admin_engine.connect() as conn:
        original_owner = conn.execute(text("""
            SELECT pg_get_userbyid(c.relowner)
            FROM pg_class AS c
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            WHERE n.nspname = :schema AND c.relname = 'human_gate_memberships'
        """), {"schema": schema}).scalar_one()
        admin_user = conn.execute(text("SELECT current_user")).scalar_one()
    quoted_original_owner = admin_engine.dialect.identifier_preparer.quote(original_owner)
    quoted_admin_user = admin_engine.dialect.identifier_preparer.quote(admin_user)

    # Isolate membership-table ownership from the earlier evidence_records check.
    # Explicit membership and schema CREATE privilege make ALTER OWNER portable
    # across the CI PostgreSQL role rather than assuming the connection is superuser.
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f"CREATE ROLE {quoted_isolated_owner} NOLOGIN")
        conn.exec_driver_sql(
            f'GRANT CREATE ON SCHEMA "{schema}" TO {quoted_isolated_owner}'
        )
        conn.exec_driver_sql(f"GRANT {quoted_isolated_owner} TO {quoted_admin_user}")
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_memberships OWNER TO {quoted_isolated_owner}'
        )
        # The runtime must inherit table ownership without inheriting CREATE
        # on the application schema, which is independently prohibited.
        conn.exec_driver_sql(
            f'REVOKE CREATE ON SCHEMA "{schema}" FROM {quoted_isolated_owner}'
        )
        conn.exec_driver_sql(f"GRANT {quoted_isolated_owner} TO {quoted_runtime_role}")

    try:
        with pytest.raises(
            RuntimeError,
            match="Human Gate membership runtime role must not own/inherit table ownership or inherit SUPERUSER/BYPASSRLS",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"REVOKE {quoted_isolated_owner} FROM {quoted_runtime_role}")
            conn.exec_driver_sql(
                f'GRANT CREATE ON SCHEMA "{schema}" TO {quoted_isolated_owner}'
            )
            conn.exec_driver_sql(
                f'ALTER TABLE "{schema}".human_gate_memberships OWNER TO {quoted_original_owner}'
            )
            conn.exec_driver_sql(f"REVOKE {quoted_isolated_owner} FROM {quoted_admin_user}")
            conn.exec_driver_sql(
                f'REVOKE CREATE ON SCHEMA "{schema}" FROM {quoted_isolated_owner}'
            )
            conn.exec_driver_sql(f"DROP ROLE {quoted_isolated_owner}")
    database.verify_postgres_schema(runtime_engine)

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f"CREATE ROLE {quoted_bypass_role} NOLOGIN BYPASSRLS")
        conn.exec_driver_sql(f"GRANT {quoted_bypass_role} TO {quoted_runtime_role}")

    try:
        with pytest.raises(
            RuntimeError,
            match="Human Gate membership runtime role must not own/inherit table ownership or inherit SUPERUSER/BYPASSRLS",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"REVOKE {quoted_bypass_role} FROM {quoted_runtime_role}")
            conn.exec_driver_sql(f"DROP ROLE {quoted_bypass_role}")

    database.verify_postgres_schema(runtime_engine)


@pytest.mark.parametrize(("role_flag", "reset_flag"), [
    ("CREATEROLE", "NOCREATEROLE"),
    ("CREATEDB", "NOCREATEDB"),
    ("REPLICATION", "NOREPLICATION"),
])
def test_postgres_human_gate_runtime_rejects_administrative_role_attributes(
    postgres_db, role_flag, reset_flag,
):
    from app import database

    _database, runtime_engine, _migration_engine, admin_engine, runtime_role, _schema = postgres_db
    quoted_runtime_role = admin_engine.dialect.identifier_preparer.quote(runtime_role)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(f"ALTER ROLE {quoted_runtime_role} {role_flag}")

    try:
        with pytest.raises(
            RuntimeError,
            match="Human Gate membership runtime role must not have or inherit CREATEROLE/CREATEDB/REPLICATION",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"ALTER ROLE {quoted_runtime_role} {reset_flag}")

    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_unexpected_check_constraint(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(f'''
            ALTER TABLE "{schema}".human_gate_memberships
            ADD CONSTRAINT ck_human_gate_unexpected_test CHECK (membership_version >= 1)
        ''')
    try:
        with pytest.raises(RuntimeError, match="check constraint inventory is not exact"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(f'''
                ALTER TABLE "{schema}".human_gate_memberships
                DROP CONSTRAINT IF EXISTS ck_human_gate_unexpected_test
            ''')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_unexpected_unique_constraint(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(f'''
            ALTER TABLE "{schema}".human_gate_memberships
            ADD CONSTRAINT uq_human_gate_unexpected_test UNIQUE (issuer, fingerprint_key_id)
        ''')
    try:
        with pytest.raises(RuntimeError, match="unique constraint/index inventory is not exact"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(f'''
                ALTER TABLE "{schema}".human_gate_memberships
                DROP CONSTRAINT IF EXISTS uq_human_gate_unexpected_test
            ''')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_unexpected_foreign_key(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    probe_table = "human_gate_fk_probe"
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(f'''
            CREATE TABLE "{schema}"."{probe_table}" (
                id VARCHAR(36) PRIMARY KEY
            )
        ''')
        conn.exec_driver_sql(f'''
            ALTER TABLE "{schema}".human_gate_memberships
            ADD CONSTRAINT fk_human_gate_unexpected_test
            FOREIGN KEY (tenant_id)
            REFERENCES "{schema}"."{probe_table}" (id)
        ''')
    try:
        with pytest.raises(RuntimeError, match="foreign-key inventory is not exact"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(f'''
                ALTER TABLE "{schema}".human_gate_memberships
                DROP CONSTRAINT IF EXISTS fk_human_gate_unexpected_test
            ''')
            conn.exec_driver_sql(f'DROP TABLE IF EXISTS "{schema}"."{probe_table}"')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_unexpected_raw_subject_column(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(f'''
            ALTER TABLE "{schema}".human_gate_memberships
            ADD COLUMN raw_subject TEXT
        ''')
    try:
        with pytest.raises(RuntimeError, match="human_gate_memberships column inventory is not exact"):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(f'''
                ALTER TABLE "{schema}".human_gate_memberships
                DROP COLUMN IF EXISTS raw_subject
            ''')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_nullable_membership_version(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_memberships ALTER COLUMN membership_version DROP NOT NULL'
        )
    try:
        with pytest.raises(
            RuntimeError,
            match="membership_version has an invalid type or nullability contract",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f'ALTER TABLE "{schema}".human_gate_memberships ALTER COLUMN membership_version SET NOT NULL'
            )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_missing_membership_check_constraint(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_memberships DROP CONSTRAINT ck_human_gate_membership_version'
        )
    try:
        with pytest.raises(
            RuntimeError,
            match=r"human_gate_memberships check constraint inventory is not exact: missing=\[\x27ck_human_gate_membership_version\x27\]",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(f'''
                ALTER TABLE "{schema}".human_gate_memberships
                ADD CONSTRAINT ck_human_gate_membership_version
                CHECK (membership_version >= 1)
            ''')
    database.verify_postgres_schema(runtime_engine)


def test_postgres_human_gate_schema_verifier_rejects_malformed_nonce_ledger(postgres_db):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_approval_nonce_ledger ALTER COLUMN envelope_sha256 DROP NOT NULL'
        )
    try:
        with pytest.raises(
            RuntimeError,
            match="human_gate_approval_nonce_ledger.envelope_sha256 has an invalid type or nullability contract",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f'ALTER TABLE "{schema}".human_gate_approval_nonce_ledger ALTER COLUMN envelope_sha256 SET NOT NULL'
            )

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE "{schema}".human_gate_approval_nonce_ledger DROP CONSTRAINT ck_human_gate_approval_nonce_action'
        )
    try:
        with pytest.raises(
            RuntimeError,
            match=r"human_gate_approval_nonce_ledger check constraint inventory is not exact: missing=\[\x27ck_human_gate_approval_nonce_action\x27\]",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(f'''
                ALTER TABLE "{schema}".human_gate_approval_nonce_ledger
                ADD CONSTRAINT ck_human_gate_approval_nonce_action
                CHECK (action IN ('EXECUTE_PAID_ORDER', 'APPROVE_CUSTOMER_REPORT'))
            ''')
    database.verify_postgres_schema(runtime_engine)


@pytest.mark.parametrize(
    ("table_name", "constraint_name", "widened_expression", "restored_expression"),
    [
        (
            "human_gate_memberships",
            "ck_human_gate_membership_role",
            "role IN ('requester', 'execution_approver', 'report_reviewer') OR TRUE",
            "role IN ('requester', 'execution_approver', 'report_reviewer')",
        ),
        (
            "human_gate_memberships",
            "ck_human_gate_membership_role",
            "role IN ('requester', 'execution_approver', 'report_reviewer', 'tenant_admin')",
            "role IN ('requester', 'execution_approver', 'report_reviewer')",
        ),
        (
            "human_gate_memberships",
            "ck_human_gate_membership_role",
            "CASE WHEN role IN ('requester', 'execution_approver', 'report_reviewer') THEN TRUE ELSE TRUE END",
            "role IN ('requester', 'execution_approver', 'report_reviewer')",
        ),
        (
            "human_gate_memberships",
            "ck_human_gate_membership_version",
            "membership_version >= 1 OR TRUE",
            "membership_version >= 1",
        ),
        (
            "human_gate_memberships",
            "ck_human_gate_membership_revocation",
            "((active = TRUE AND revoked_at IS NULL) OR (active = FALSE AND revoked_at IS NOT NULL)) OR TRUE",
            "((active = TRUE AND revoked_at IS NULL) OR (active = FALSE AND revoked_at IS NOT NULL))",
        ),
        (
            "human_gate_memberships",
            "ck_human_gate_membership_revocation",
            "((active = TRUE AND revoked_at IS NOT NULL) OR (active = FALSE AND revoked_at IS NULL))",
            "((active = TRUE AND revoked_at IS NULL) OR (active = FALSE AND revoked_at IS NOT NULL))",
        ),
        (
            "human_gate_approval_nonce_ledger",
            "ck_human_gate_approval_nonce_action",
            "action IN ('EXECUTE_PAID_ORDER', 'APPROVE_CUSTOMER_REPORT') OR TRUE",
            "action IN ('EXECUTE_PAID_ORDER', 'APPROVE_CUSTOMER_REPORT')",
        ),
        (
            "human_gate_approval_nonce_ledger",
            "ck_human_gate_approval_nonce_action",
            "CASE WHEN action IN ('EXECUTE_PAID_ORDER', 'APPROVE_CUSTOMER_REPORT') THEN TRUE ELSE TRUE END",
            "action IN ('EXECUTE_PAID_ORDER', 'APPROVE_CUSTOMER_REPORT')",
        ),
        (
            "human_gate_approval_nonce_ledger",
            "ck_human_gate_approval_nonce_envelope_digest",
            "length(envelope_sha256) = 64 OR TRUE",
            "length(envelope_sha256) = 64",
        ),
        (
            "human_gate_approval_nonce_ledger",
            "ck_human_gate_approval_nonce_envelope_digest",
            "length(envelope_sha256) >= 64",
            "length(envelope_sha256) = 64",
        ),
    ],
)
def test_postgres_human_gate_schema_verifier_rejects_broadened_check_constraints(
    postgres_db, table_name, constraint_name, widened_expression, restored_expression,
):
    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, schema = postgres_db
    qualified_table = f'"{schema}"."{table_name}"'
    quoted_constraint = f'"{constraint_name}"'

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            f"ALTER TABLE {qualified_table} DROP CONSTRAINT {quoted_constraint}"
        )
        conn.exec_driver_sql(
            f"ALTER TABLE {qualified_table} ADD CONSTRAINT {quoted_constraint} CHECK ({widened_expression})"
        )

    try:
        with pytest.raises(
            RuntimeError,
            match="check constraint",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with migration_engine.begin() as conn:
            conn.exec_driver_sql(
                f"ALTER TABLE {qualified_table} DROP CONSTRAINT IF EXISTS {quoted_constraint}"
            )
            conn.exec_driver_sql(
                f"ALTER TABLE {qualified_table} ADD CONSTRAINT {quoted_constraint} CHECK ({restored_expression})"
            )
    database.verify_postgres_schema(runtime_engine)


def test_postgres_membership_revocation_waits_for_runtime_authorization_lock(postgres_db):
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    from sqlalchemy import text
    from app import database
    from app.models import Tenant

    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    tenant_id = str(uuid.uuid4())
    principal_id = str(uuid.uuid4())
    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="Membership revocation serialization tenant"))
        db.commit()

    with admin_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        conn.execute(text(f'''
            INSERT INTO "{schema}".human_gate_memberships
                (id, tenant_id, issuer, subject_fingerprint, fingerprint_key_id,
                 role, membership_version, active, revoked_at, created_at)
            VALUES
                (:id, :tenant_id, :issuer, :fingerprint, :key_id,
                 'execution_approver', 1, TRUE, NULL, 1795318200)
        '''), {
            "id": principal_id,
            "tenant_id": tenant_id,
            "issuer": "https://issuer.example.test/tenant",
            "fingerprint": "a" * 64,
            "key_id": "identity-k1",
        })

    lock_acquired = threading.Event()
    release_lock = threading.Event()
    update_started = threading.Event()
    application_name = "ola_hg_membership_revoke_test"

    def hold_runtime_authorization_lock():
        with database.SessionLocal() as db:
            database.set_human_gate_tenant_scope(db, tenant_id)
            database.lock_tenant_human_gate_memberships(db, tenant_id)
            active = db.execute(text(
                "SELECT active FROM human_gate_memberships WHERE id = :principal_id"
            ), {"principal_id": principal_id}).scalar_one()
            assert active is True
            lock_acquired.set()
            assert release_lock.wait(timeout=10), "test did not release runtime transaction"
            db.commit()

    def revoke_membership():
        assert lock_acquired.wait(timeout=5), "runtime did not acquire membership lock"
        with admin_engine.connect() as conn:
            conn.exec_driver_sql(f"SET application_name = '{application_name}'")
            conn.commit()
            update_started.set()
            with conn.begin():
                conn.execute(
                    text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                    {"tenant_id": tenant_id},
                )
                conn.execute(text(f'''
                    UPDATE "{schema}".human_gate_memberships
                    SET active = FALSE, revoked_at = 1795318201, membership_version = 2
                    WHERE id = :principal_id
                '''), {"principal_id": principal_id})

    with ThreadPoolExecutor(max_workers=2) as pool:
        worker_future = pool.submit(hold_runtime_authorization_lock)
        assert lock_acquired.wait(timeout=5), "runtime membership lock was not acquired"
        revoke_future = pool.submit(revoke_membership)
        assert update_started.wait(timeout=5), "revocation transaction did not start"

        # Prove PostgreSQL reached the trigger and is blocked on the advisory lock;
        # do not infer blocking from a short sleep or unscheduled Python thread.
        deadline = time.monotonic() + 5
        observed_wait = False
        while time.monotonic() < deadline:
            with admin_engine.connect() as observer:
                observed_wait = observer.execute(text("""
                    SELECT EXISTS (
                        SELECT 1
                        FROM pg_stat_activity
                        WHERE application_name = :application_name
                          AND wait_event_type = 'Lock'
                          AND wait_event = 'advisory'
                    )
                """), {"application_name": application_name}).scalar_one()
            if observed_wait:
                break
            time.sleep(0.05)
        assert observed_wait, "revocation did not block on the tenant membership advisory lock"

        release_lock.set()
        worker_future.result(timeout=5)
        revoke_future.result(timeout=5)

    with admin_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        row = conn.execute(text(f'''
            SELECT active, membership_version
            FROM "{schema}".human_gate_memberships
            WHERE id = :principal_id
        '''), {"principal_id": principal_id}).one()
    assert row.active is False
    assert row.membership_version == 2


def test_postgres_membership_updates_are_monotonic_identity_immutable_and_undeletable(postgres_db):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    _database, _runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    tenant_id = str(uuid.uuid4())
    principal_id = str(uuid.uuid4())
    issuer = "https://issuer.example.test/monotonic"
    with admin_engine.begin() as conn:
        conn.execute(
            text(f'INSERT INTO "{schema}".tenants (id, name) VALUES (:id, :name)'),
            {"id": tenant_id, "name": "membership-monotonic-test"},
        )
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        conn.execute(text(f'''
            INSERT INTO "{schema}".human_gate_memberships
                (id, tenant_id, issuer, subject_fingerprint, fingerprint_key_id,
                 role, membership_version, active, revoked_at, created_at)
            VALUES
                (:id, :tenant_id, :issuer, :fingerprint, :key_id,
                 'execution_approver', 1, TRUE, NULL, 1795318200)
        '''), {
            "id": principal_id,
            "tenant_id": tenant_id,
            "issuer": issuer,
            "fingerprint": "c" * 64,
            "key_id": "identity-monotonic-k1",
        })

    with pytest.raises(DBAPIError, match="membership_version must strictly increase"):
        with admin_engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )
            conn.execute(text(f'''
                UPDATE "{schema}".human_gate_memberships
                SET role = 'report_reviewer'
                WHERE id = :principal_id
            '''), {"principal_id": principal_id})

    with pytest.raises(DBAPIError, match="identity fields are immutable"):
        with admin_engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )
            conn.execute(text(f'''
                UPDATE "{schema}".human_gate_memberships
                SET subject_fingerprint = :fingerprint, membership_version = 2
                WHERE id = :principal_id
            '''), {"fingerprint": "d" * 64, "principal_id": principal_id})

    with pytest.raises(DBAPIError, match="DELETE is prohibited"):
        with admin_engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )
            conn.execute(text(f'''
                DELETE FROM "{schema}".human_gate_memberships
                WHERE id = :principal_id
            '''), {"principal_id": principal_id})

    with pytest.raises(DBAPIError, match="cannot be truncated"):
        with admin_engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )
            conn.exec_driver_sql(f'TRUNCATE TABLE "{schema}".human_gate_memberships')

    with admin_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        row = conn.execute(text(f'''
            SELECT role, membership_version, active, revoked_at
            FROM "{schema}".human_gate_memberships
            WHERE id = :principal_id
        '''), {"principal_id": principal_id}).one()
        assert row.role == "execution_approver"
        assert row.membership_version == 1
        assert row.active is True
        assert row.revoked_at is None

    # A legitimate revoke/reactivation must move the version forward each time.
    with admin_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        conn.execute(text(f'''
            UPDATE "{schema}".human_gate_memberships
            SET active = FALSE, revoked_at = 1795318201, membership_version = 2
            WHERE id = :principal_id
        '''), {"principal_id": principal_id})
    with admin_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('ola.human_gate_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )
        conn.execute(text(f'''
            UPDATE "{schema}".human_gate_memberships
            SET active = TRUE, revoked_at = NULL, membership_version = 3
            WHERE id = :principal_id
        '''), {"principal_id": principal_id})


def test_signed_approver_principal_is_nullable_and_not_an_api_key_foreign_key(postgres_db):
    from sqlalchemy import inspect

    _database, runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    inspector = inspect(runtime_engine)
    columns = {
        column["name"]: column
        for column in inspector.get_columns("checkout_order_controls")
    }
    principal = columns["signed_approval_principal_id"]
    assert str(principal["type"]).upper() == "VARCHAR(36)"
    assert principal["nullable"] is True
    assert all(
        "signed_approval_principal_id" not in (fk.get("constrained_columns") or [])
        for fk in inspector.get_foreign_keys("checkout_order_controls")
    )


@pytest.mark.parametrize("vantage_decision", ["ALLOW", "HUMAN_APPROVAL", "BLOCK"])
def test_signed_approval_ingress_binds_live_oidc_session_and_queues_once(postgres_db, monkeypatch, vantage_decision):
    import base64
    import hashlib
    import json
    import time
    import uuid
    from datetime import datetime, timedelta, timezone

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app import approval_identity, main, database, vantage_adapter
    from app.igor_evidence_verifier import trusted_record, verify_chain as verify_evidence_chain
    from app.api_key_hashing import api_key_fingerprint
    from app.approval_contract_v1 import oidc_subject_fingerprint, signing_input
    from app.models import (
        ApiKey, CheckoutExecutionJob, CheckoutOrder, CheckoutOrderControl,
        EvidenceRecord, HumanGateApprovalNonce, HumanGateMembership, Tenant,
    )
    from app.signed_approval_runtime import signed_envelope_sha256

    database, runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    monkeypatch.setattr(main, "SessionLocal", database.SessionLocal)
    monkeypatch.setenv("OLA_RUNTIME_COMMIT", "a" * 40)

    # Seed parent rows before children: model declarations do not define ORM relationships.
    tenant_id = str(uuid.uuid4())
    requester_id = str(uuid.uuid4())
    approver_id = str(uuid.uuid4())
    requester_key = f"requester-{uuid.uuid4()}"
    order_id = str(uuid.uuid4())
    session_id_value = f"cs_test_{uuid.uuid4().hex}"
    event_id = f"evt_test_{uuid.uuid4().hex}"
    task = "Run the signed PostgreSQL Human Gate ingress integration test."
    request_hash = hashlib.sha256(task.encode()).hexdigest()

    # Contract-level Vantage response: no external request is made by this
    # PostgreSQL test, but the real OLA adapter, Evidence writer and Human Gate
    # challenge path execute against the isolated PostgreSQL schema.
    vantage_commit = "be082d7fd5f60e5c2f72e2012d7f35d8e4f5597a"
    monkeypatch.setenv("OLA_VANTAGE_ADVISORY_ENABLED", "true")
    monkeypatch.setenv("OLA_VANTAGE_EVALUATION_URL", "https://vantage.example/v1/evaluate")
    monkeypatch.setenv("OLA_VANTAGE_API_TOKEN", "test-vantage-service-token-0123456789")
    monkeypatch.setenv("OLA_VANTAGE_EXPECTED_COMMIT", vantage_commit)
    monkeypatch.setenv("OLA_VANTAGE_ALLOWED_HOSTS", "vantage.example")
    monkeypatch.setenv("OLA_VANTAGE_ALLOWED_TENANT_ID", tenant_id)
    monkeypatch.setenv("OLA_VANTAGE_DATA_TRANSFER_APPROVED", "true")
    vantage_calls = []

    def fake_vantage_request(task_text, task_type, config, *, opener=None):
        vantage_calls.append((task_text, task_type))
        response = {
            "schema": "vantage-evaluation-response/v1",
            "request_id": str(uuid.uuid4()),
            "runtime_commit": config["expected_commit"],
            "task_sha256": hashlib.sha256(task_text.encode("utf-8")).hexdigest(),
            "task_type": task_type,
            "source_class": "anonymous_tool",
            "source_classification": "server_assigned_conservative_default",
            "agent": "Risk Agent",
            "detector_score": 0,
            "synthetic_stability_score": 73,
            "incident_score": 0,
            "decision": vantage_decision,
            "effect_authorization": "NONE",
            "audit": ["API_BOUNDARY: advisory decision only; no effect authorized"],
        }
        return vantage_adapter._validate_response(
            response,
            task_digest=hashlib.sha256(task_text.encode("utf-8")).hexdigest(),
            task_type=task_type,
            expected_commit=config["expected_commit"],
        )

    monkeypatch.setattr(vantage_adapter, "_request_vantage", fake_vantage_request)
    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="signed-approval-ingress"))
        db.commit()
        db.add(
            ApiKey(id=requester_id, tenant_id=tenant_id,
                   key_hash=api_key_fingerprint(requester_key))
        )
        db.commit()
        db.add(CheckoutOrder(
            id=order_id,
            tenant_id=tenant_id,
            idempotency_key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            request_hash=request_hash,
            task=task,
            status="PAID_PENDING_REVIEW",
            stripe_session_id=session_id_value,
            checkout_url="https://checkout.stripe.test/session",
            payment_event_id=event_id,
        ))
        db.add(CheckoutOrderControl(
            id=str(uuid.uuid4()), order_id=order_id, tenant_id=tenant_id,
            requester_id=requester_id, status="PAID_PENDING_REVIEW",
        ))
        db.commit()

    checkout = database.append_evidence_atomic(tenant_id, "stripe.checkout_created", {
        "ola_order_id": order_id,
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "checkout_session_id": session_id_value,
        "request_hash": request_hash,
    })
    payment = database.append_evidence_atomic(tenant_id, "stripe.payment_confirmed", {
        "ola_order_id": order_id,
        "stripe_event_id": event_id,
        "checkout_session_id": session_id_value,
        "offer": "ola-execution-audit",
        "product": "OLA Execution Audit",
        "amount_total": 9900,
        "currency": "eur",
        "request_hash": request_hash,
        "execution_authorized": False,
        "review_required": True,
    })
    post_payment_tip = database.append_evidence_atomic(
        tenant_id,
        "integration.post_payment_audit_marker",
        {"marker": "challenge-must-bind-current-chain-tip"},
    )
    payment_result = {
        "status": "PAID_PENDING_REVIEW",
        "event_id": event_id,
        "order_id": order_id,
        "checkout_session_id": session_id_value,
        "payment": "CONFIRMED",
        "ola_status": "NOT_STARTED",
        "ola_run_id": None,
        "payment_evidence_id": payment["id"],
        "execution_authorized": False,
        "next_gate": "HUMAN_REVIEW",
    }
    with database.SessionLocal() as db:
        order_row = db.get(CheckoutOrder, order_id)
        order_row.payment_result_json = json.dumps(payment_result)
        control_row = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id
        ))
        control_row.payment_evidence_id = payment["id"]
        db.commit()
        tip_hash = db.scalar(select(EvidenceRecord.record_hash).where(
            EvidenceRecord.tenant_id == tenant_id
        ).order_by(EvidenceRecord.seq.desc()))
    ctx = {
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "approver_id": approver_id,
        "order_id": order_id,
        "session_id": session_id_value,
        "task": task,
        "payment_evidence_id": payment["id"],
        "checkout_evidence_id": checkout["id"],
        "tip_hash": tip_hash,
    }

    issuer = "https://login.example.test/tenant"
    reviewer_subject = f"approver:{ctx['approver_id']}"
    requester_subject = f"requester:{ctx['requester_id']}"
    fingerprint_key = b"postgres-test-fingerprint-key-material-32-bytes!"
    fingerprint_key_id = "pg-identity-k1"
    fingerprint_key_b64 = base64.urlsafe_b64encode(fingerprint_key).rstrip(b"=").decode("ascii")
    monkeypatch.setenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_B64", fingerprint_key_b64)
    monkeypatch.setenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID", fingerprint_key_id)
    monkeypatch.setenv("OLA_APPROVAL_POLICY_VERSION", "human-gate-v1")
    monkeypatch.setenv("OLA_APPROVAL_POLICY_SHA256", "c" * 64)
    monkeypatch.setenv("OLA_APPROVAL_REQUIRED_ACR", "urn:example:loa:2")
    monkeypatch.setenv("OLA_APPROVAL_REQUIRED_AMR", "webauthn,mfa")

    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    signer_key_id = "pg-approval-k1"
    public_b64 = base64.urlsafe_b64encode(public_raw).rstrip(b"=").decode("ascii")
    other_private_key = Ed25519PrivateKey.generate()
    other_public_raw = other_private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    other_signer_key_id = "pg-approval-other-k1"
    other_principal_id = str(uuid.uuid4())
    other_public_b64 = base64.urlsafe_b64encode(other_public_raw).rstrip(b"=").decode("ascii")
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON",
        json.dumps({
            signer_key_id: public_b64,
            other_signer_key_id: other_public_b64,
        }),
    )
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON",
        json.dumps({
            signer_key_id: ctx["approver_id"],
            other_signer_key_id: other_principal_id,
        }),
    )

    reviewer_fp = oidc_subject_fingerprint(
        fingerprint_key, fingerprint_key_id, ctx["tenant_id"], issuer, reviewer_subject,
    )["value"]
    requester_fp = oidc_subject_fingerprint(
        fingerprint_key, fingerprint_key_id, ctx["tenant_id"], issuer, requester_subject,
    )["value"]

    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO human_gate_memberships
                (id, tenant_id, issuer, subject_fingerprint, fingerprint_key_id,
                 role, membership_version, active, revoked_at, created_at)
            VALUES (%s, %s, %s, %s, %s, 'requester', 1, TRUE, NULL, %s)
            """,
            (ctx["requester_id"], ctx["tenant_id"], issuer, requester_fp,
             fingerprint_key_id, int(time.time())),
        )
        conn.exec_driver_sql(
            """
            INSERT INTO human_gate_memberships
                (id, tenant_id, issuer, subject_fingerprint, fingerprint_key_id,
                 role, membership_version, active, revoked_at, created_at)
            VALUES (%s, %s, %s, %s, %s, 'execution_approver', 1, TRUE, NULL, %s)
            """,
            (ctx["approver_id"], ctx["tenant_id"], issuer, reviewer_fp,
             fingerprint_key_id, int(time.time())),
        )

    now = datetime.now(timezone.utc).replace(microsecond=0)
    auth_time = int(now.timestamp()) - 15
    session_id = "oidc-session-pg-intake-001"
    verified = approval_identity.VerifiedSubject(
        issuer=issuer,
        subject=reviewer_subject,
        tenant_id=ctx["tenant_id"],
        auth_time=auth_time,
        acr="urn:example:loa:2",
        amr=("webauthn", "mfa"),
        session_id=session_id,
    )
    monkeypatch.setattr(approval_identity, "verify_subject_token", lambda token: verified)

    client = TestClient(main.app)
    reason = "Independent approver reviewed the exact paid order and task digest."
    challenge_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval/challenge",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"reason": reason},
    )
    if vantage_decision == "BLOCK":
        assert challenge_response.status_code == 403, challenge_response.text
        with database.SessionLocal() as db:
            control = db.scalar(select(CheckoutOrderControl).where(
                CheckoutOrderControl.order_id == ctx["order_id"]
            ))
            jobs = db.scalars(select(CheckoutExecutionJob).where(
                CheckoutExecutionJob.order_id == ctx["order_id"]
            )).all()
            approvals = db.scalars(select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == ctx["tenant_id"],
                EvidenceRecord.record_type == "human.revenue_execution_approval",
            )).all()
            afe_rows = db.scalars(select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == ctx["tenant_id"],
                EvidenceRecord.record_type == "afe.vantage_decision",
            )).all()
            chain_rows = db.scalars(select(EvidenceRecord).where(
                EvidenceRecord.tenant_id == ctx["tenant_id"]
            ).order_by(EvidenceRecord.seq.asc())).all()
        chain = [{
            "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
            "record_type": row.record_type, "payload_json": row.payload_json,
            "prev_hash": row.prev_hash, "record_hash": row.record_hash,
        } for row in chain_rows]
        chain_ok, chain_reason = verify_evidence_chain(chain)
        assert chain_ok, chain_reason
        assert control.status == "PAID_PENDING_REVIEW"
        assert control.signed_approval_envelope_json is None
        assert control.signed_approval_principal_id is None
        assert jobs == []
        assert approvals == []
        assert len(afe_rows) == 1
        afe_record = afe_rows[0]
        assert trusted_record({
            "id": afe_record.id, "tenant_id": afe_record.tenant_id,
            "seq": afe_record.seq, "record_type": afe_record.record_type,
            "payload_json": afe_record.payload_json,
        })
        receipt = json.loads(afe_record.payload_json)
        assert receipt["assessment"]["decision"] == "BLOCK"
        assert receipt["trust"]["decision_semantically_verified"] is False
        assert receipt["trust"]["effect_authorization"] == "NONE"
        assert task not in afe_record.payload_json
        assert vantage_calls == [(task, "risk")]
        return

    assert challenge_response.status_code == 200, challenge_response.text
    challenge = challenge_response.json()
    assert challenge["status"] == "CHALLENGE_READY"
    assert challenge["afe_assessment"]["status"] == "ASSESSED"
    assert challenge["afe_assessment"]["decision"] == vantage_decision
    assert challenge["afe_assessment"]["effect_authorization"] == "NONE"
    assert challenge["afe_assessment"]["decision_semantically_verified"] is False
    assert challenge["requires_external_signature"] is True
    assert challenge["private_key_available_in_ola"] is False
    assert signer_key_id in challenge["signing"]["key_ids"]
    assert other_signer_key_id not in challenge["signing"]["key_ids"]
    payload = challenge["payload"]
    payment_record_ref = payload["evidence"]["records"][-2]
    assert payment_record_ref["id"] == ctx["payment_evidence_id"]
    assert payment_record_ref["record_type"] == "stripe.payment_confirmed"
    afe_record_ref = payload["evidence"]["records"][-1]
    assert afe_record_ref["record_type"] == "afe.vantage_decision"
    assert payload["evidence"]["tip_hash"] == afe_record_ref["record_hash"]
    assert afe_record_ref["id"] == challenge["afe_assessment"]["record_id"]
    assert afe_record_ref["record_hash"] == challenge["afe_assessment"]["record_hash"]
    with database.SessionLocal() as db:
        stored_afe = db.get(EvidenceRecord, afe_record_ref["id"])
        assert stored_afe is not None
        assert stored_afe.prev_hash == post_payment_tip["record_hash"]
        assert stored_afe.seq == post_payment_tip["seq"] + 1
    assert vantage_calls == [(task, "risk")]
    signing_bytes = base64.urlsafe_b64decode(
        challenge["signing"]["input"]
        + "=" * ((4 - len(challenge["signing"]["input"]) % 4) % 4)
    )
    assert signing_bytes == signing_input(payload)
    assert hashlib.sha256(signing_bytes).hexdigest() == challenge["signing"]["input_sha256"]
    operation_id = payload["operation_id"]

    # A challenge is read-only: it does not create an approval, job or consume nonce.
    with database.SessionLocal() as db:
        challenge_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ctx["order_id"]
        ))
        assert challenge_control.status == "PAID_PENDING_REVIEW"
        assert challenge_control.approver_id is None
        assert challenge_control.signed_approval_principal_id is None
        assert challenge_control.signed_approval_envelope_json is None
        assert db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        )) is None
        assert db.scalars(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == ctx["tenant_id"]
        )).all() == []
        assert db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all() == []

    signature = base64.urlsafe_b64encode(
        private_key.sign(signing_bytes)
    ).rstrip(b"=").decode("ascii")
    envelope = {
        "payload": payload,
        "signature": {"algorithm": "Ed25519", "key_id": signer_key_id, "value": signature},
    }
    wrong_key_signature = base64.urlsafe_b64encode(
        other_private_key.sign(signing_bytes)
    ).rstrip(b"=").decode("ascii")
    wrong_key_envelope = {
        "payload": payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": other_signer_key_id,
            "value": wrong_key_signature,
        },
    }
    wrong_key_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": wrong_key_envelope},
    )
    assert wrong_key_response.status_code == 403
    assert "not bound to the signed OIDC reviewer principal" in wrong_key_response.text

    envelope_digest = signed_envelope_sha256(envelope)

    # Altered signature must fail before touching the order.
    invalid_signature = {
        "payload": envelope["payload"],
        "signature": {
            **envelope["signature"],
            "value": "A" * 86,
        },
    }
    invalid_signature_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": invalid_signature},
    )
    assert invalid_signature_response.status_code == 401, invalid_signature_response.text

    # A currently revoked or re-roled reviewer membership cannot submit.
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE human_gate_memberships SET role = 'report_reviewer', membership_version = 2 WHERE id = %s",
            (ctx["approver_id"],),
        )
    wrong_role_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert wrong_role_response.status_code == 403, wrong_role_response.text
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE human_gate_memberships SET role = 'execution_approver', membership_version = 3 WHERE id = %s",
            (ctx["approver_id"],),
        )
    changed_version_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert changed_version_response.status_code == 403, changed_version_response.text
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE human_gate_memberships SET membership_version = 4, active = FALSE, revoked_at = %s WHERE id = %s",
            (int(time.time()), ctx["approver_id"]),
        )
    revoked_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert revoked_response.status_code == 403, revoked_response.text
    with migration_engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE human_gate_memberships SET active = TRUE, revoked_at = NULL, membership_version = 5 WHERE id = %s",
            (ctx["approver_id"],),
        )
    reactivated_old_envelope_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert reactivated_old_envelope_response.status_code == 403, reactivated_old_envelope_response.text

    # Same tenant and reviewer, but a different live OIDC sid must not bind.
    wrong_session = approval_identity.VerifiedSubject(
        issuer=issuer,
        subject=reviewer_subject,
        tenant_id=ctx["tenant_id"],
        auth_time=auth_time,
        acr=verified.acr,
        amr=verified.amr,
        session_id="different-oidc-session",
    )
    monkeypatch.setattr(approval_identity, "verify_subject_token", lambda token: wrong_session)
    wrong_session_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert wrong_session_response.status_code == 403, wrong_session_response.text

    # Stale step-up auth_time is independently rejected before any DB write.
    stale_session = approval_identity.VerifiedSubject(
        issuer=issuer,
        subject=reviewer_subject,
        tenant_id=ctx["tenant_id"],
        auth_time=auth_time - 600,
        acr=verified.acr,
        amr=verified.amr,
        session_id=session_id,
    )
    monkeypatch.setattr(approval_identity, "verify_subject_token", lambda token: stale_session)
    stale_response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert stale_response.status_code == 401, stale_response.text

    with database.SessionLocal() as db:
        unchanged_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ctx["order_id"]
        ))
        assert unchanged_control.status == "PAID_PENDING_REVIEW"
        assert unchanged_control.approver_id is None
        assert unchanged_control.signed_approval_principal_id is None
        assert db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        )) is None

    monkeypatch.setattr(approval_identity, "verify_subject_token", lambda token: verified)
    # The earlier envelope was correctly invalidated by the membership-version
    # changes above. Obtain a fresh challenge and sign the current membership
    # version rather than trying to approve with a stale envelope.
    refreshed_challenge = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval/challenge",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"reason": reason},
    )
    assert refreshed_challenge.status_code == 200, refreshed_challenge.text
    refreshed_body = refreshed_challenge.json()
    assert refreshed_body["afe_assessment"]["status"] == "REUSED"
    assert refreshed_body["afe_assessment"]["record_id"] == afe_record_ref["id"]
    assert refreshed_body["afe_assessment"]["record_hash"] == afe_record_ref["record_hash"]
    assert vantage_calls == [(task, "risk")]
    payload = refreshed_body["payload"]
    signing_bytes = signing_input(payload)
    signature = base64.urlsafe_b64encode(
        private_key.sign(signing_bytes)
    ).rstrip(b"=").decode("ascii")
    envelope = {
        "payload": payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": signer_key_id,
            "value": signature,
        },
    }
    envelope_digest = signed_envelope_sha256(envelope)
    operation_id = payload["operation_id"]

    # A challenge that expires while PostgreSQL locks are being acquired must
    # not be accepted using the stale request-entry timestamp.
    from app import signed_approval_submission as signed_submission
    issued_at = datetime.fromisoformat(payload["issued_at"].replace("Z", "+00:00"))
    expires_at = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
    simulated_clock = iter((issued_at + timedelta(seconds=1), expires_at + timedelta(seconds=1)))
    monkeypatch.setattr(signed_submission, "_utc_now", lambda: next(simulated_clock))
    expired_after_lock = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert expired_after_lock.status_code == 400, expired_after_lock.text
    monkeypatch.setattr(
        signed_submission, "_utc_now",
        lambda: datetime.now(timezone.utc),
    )
    with database.SessionLocal() as db:
        unchanged_control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ctx["order_id"]
        ))
        assert unchanged_control.status == "PAID_PENDING_REVIEW"
        assert unchanged_control.signed_approval_envelope_json is None
        assert db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        )) is None
        assert db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all() == []
        assert db.scalars(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == ctx["tenant_id"]
        )).all() == []

    response = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "APPROVED_FOR_EXECUTION"
    assert result["execution_job_id"] == operation_id
    assert result["execution_job_status"] == "QUEUED"
    assert result["production_authorized"] is False
    assert result["deployment_authorized"] is False

    with database.SessionLocal() as db:
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == ctx["order_id"]
        ))
        job = db.get(CheckoutExecutionJob, operation_id)
        approvals = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()
        nonces = db.scalars(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == ctx["tenant_id"]
        )).all()
        event_payload = json.loads(approvals[0].payload_json)
        # Keep the API-key absence assertion inside the session context: a
        # post-close Session.get() can reopen a transaction and leak a schema lock.
        assert db.get(ApiKey, ctx["approver_id"]) is None

    assert control.status == "APPROVED_FOR_EXECUTION"
    assert control.approver_id is None
    assert control.signed_approval_principal_id == ctx["approver_id"]
    assert json.loads(control.signed_approval_envelope_json) == envelope
    assert job is not None and job.status == "QUEUED" and job.attempt_count == 0
    assert job.approval_record_hash == approvals[0].record_hash
    assert approvals[0].prev_hash == afe_record_ref["record_hash"]
    assert event_payload["signed_approval_envelope_sha256"] == envelope_digest
    assert event_payload["approval_id"] == payload["approval_id"]
    assert nonces == []  # Human nonce is consumed only at the worker effect boundary.

    duplicate = client.post(
        f"/checkout-orders/{ctx['order_id']}/signed-approval",
        headers={"Authorization": "Bearer verified-oidc-token"},
        json={"envelope": envelope},
    )
    assert duplicate.status_code == 409, duplicate.text
    with database.SessionLocal() as db:
        assert db.scalar(select(CheckoutExecutionJob).where(
            CheckoutExecutionJob.order_id == ctx["order_id"]
        )).id == operation_id
        assert len(db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == ctx["tenant_id"],
            EvidenceRecord.record_type == "human.revenue_execution_approval",
        )).all()) == 1

    # Exercise the real PostgreSQL worker path. The external executor opens a
    # second session and must already observe RUNNING and the committed nonce.
    from app import paid_order_execution
    # The parametrized PostgreSQL fixture creates a fresh runtime role for
    # each decision. The module may already be imported by an earlier
    # parameter, so bind its SessionLocal to this parameter's current engine.
    monkeypatch.setattr(paid_order_execution, "SessionLocal", database.SessionLocal)

    executor_calls = []

    def observe_committed_claim(tenant_arg, requester_arg, task_arg, tools_arg, *, execution_context=None):
        assert tenant_arg == ctx["tenant_id"]
        assert requester_arg == ctx["requester_id"]
        assert task_arg == ctx["task"]
        assert tools_arg == ["safe_expression"]
        assert execution_context == {
            "order_id": ctx["order_id"],
            "execution_job_id": operation_id,
        }
        with database.SessionLocal() as observer:
            database.set_human_gate_tenant_scope(observer, ctx["tenant_id"])
            persisted_job = observer.get(CheckoutExecutionJob, operation_id)
            nonce_rows = observer.scalars(select(HumanGateApprovalNonce).where(
                HumanGateApprovalNonce.tenant_id == ctx["tenant_id"],
                HumanGateApprovalNonce.approval_id == payload["approval_id"],
                HumanGateApprovalNonce.nonce == payload["nonce"],
            )).all()
            assert persisted_job is not None
            assert persisted_job.status == "RUNNING"
            assert persisted_job.attempt_count == 1
            assert len(nonce_rows) == 1
            assert nonce_rows[0].operation_id == operation_id
            assert nonce_rows[0].envelope_sha256 == envelope_digest
        executor_calls.append(execution_context)
        return {
            "nina": {"status": "BLOCK"},
            "igor": {"status": "BLOCK"},
            "provenance": {"status": "BLOCK"},
            "replay_verification": {"status": "BLOCK"},
            "decision_report": {},
        }

    result = paid_order_execution.execute_paid_order_job(operation_id, runner=observe_committed_claim)
    assert result["status"] == "EXECUTED_BLOCKED"
    assert len(executor_calls) == 1

    # A retry returns the durable result and cannot re-enter the executor.
    def forbidden_retry(*args, **kwargs):
        raise AssertionError("completed worker claim must not execute again")

    replay = paid_order_execution.execute_paid_order_job(operation_id, runner=forbidden_retry)
    assert replay["status"] == "EXECUTED_BLOCKED"
    with database.SessionLocal() as db:
        database.set_human_gate_tenant_scope(db, ctx["tenant_id"])
        final_job = db.get(CheckoutExecutionJob, operation_id)
        final_nonces = db.scalars(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == ctx["tenant_id"],
            HumanGateApprovalNonce.approval_id == payload["approval_id"],
        )).all()
    assert final_job is not None
    assert final_job.status == "EXECUTED_BLOCKED"
    assert final_job.attempt_count == 1
    assert len(final_nonces) == 1



@pytest.mark.parametrize("function_name", [
    "ola_lock_human_gate_membership_mutation",
    "ola_reject_human_gate_truncate",
    "ola_reject_human_gate_approval_nonce_mutation",
])
def test_postgres_startup_rejects_runtime_owned_human_gate_trigger_function(postgres_db, function_name):
    database, runtime_engine, _migration_engine, admin_engine, runtime_role, schema = postgres_db
    with admin_engine.begin() as conn:
        original_owner = conn.execute(text("""
            SELECT pg_get_userbyid(p.proowner)
            FROM pg_proc AS p
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.nspname = :schema AND p.proname = :function_name
        """), {"schema": schema, "function_name": function_name}).scalar_one()
        assert original_owner != runtime_role
        quoted_runtime = admin_engine.dialect.identifier_preparer.quote(runtime_role)
        quoted_owner = admin_engine.dialect.identifier_preparer.quote(original_owner)
        quoted_schema = admin_engine.dialect.identifier_preparer.quote_schema(schema)
        conn.exec_driver_sql(f'GRANT CREATE ON SCHEMA {quoted_schema} TO {quoted_runtime}')
        conn.exec_driver_sql(
            f'ALTER FUNCTION {quoted_schema}.{function_name}() OWNER TO {quoted_runtime}'
        )
        conn.exec_driver_sql(f'REVOKE CREATE ON SCHEMA {quoted_schema} FROM {quoted_runtime}')

    try:
        with pytest.raises(
            RuntimeError,
            match="runtime role must not own or inherit ownership of Human Gate trigger functions",
        ):
            database.verify_postgres_schema(runtime_engine)
    finally:
        with admin_engine.begin() as conn:
            quoted_runtime = admin_engine.dialect.identifier_preparer.quote(runtime_role)
            quoted_owner = admin_engine.dialect.identifier_preparer.quote(original_owner)
            quoted_schema = admin_engine.dialect.identifier_preparer.quote_schema(schema)
            conn.exec_driver_sql(f'GRANT CREATE ON SCHEMA {quoted_schema} TO {quoted_owner}')
            conn.exec_driver_sql(
                f'ALTER FUNCTION {quoted_schema}.{function_name}() OWNER TO {quoted_owner}'
            )
            conn.exec_driver_sql(f'REVOKE CREATE ON SCHEMA {quoted_schema} FROM {quoted_runtime}')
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


def test_postgres_human_gate_truncate_guard_preserves_dynamic_error_message(postgres_db):
    _database, _runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db

    # Exercise the otherwise-unreachable guard branch on a disposable table.
    # This proves psycopg receives a literal PL/pgSQL format marker, not a
    # malformed driver placeholder, and PostgreSQL interpolates TG_TABLE_NAME.
    with migration_engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE human_gate_unexpected_truncate_probe (id INTEGER)")
        conn.exec_driver_sql("""
            CREATE TRIGGER human_gate_unexpected_truncate_probe_guard
            BEFORE TRUNCATE ON human_gate_unexpected_truncate_probe
            FOR EACH STATEMENT EXECUTE FUNCTION ola_reject_human_gate_truncate()
        """)

    with pytest.raises(DBAPIError, match="unexpected Human Gate truncate target: human_gate_unexpected_truncate_probe"):
        with migration_engine.begin() as conn:
            conn.exec_driver_sql("TRUNCATE TABLE human_gate_unexpected_truncate_probe")


def test_postgres_schema_fails_closed_when_signed_report_approval_contract_drifts(postgres_db):
    database, runtime_engine, _migration_engine, admin_engine, _runtime_role, schema = postgres_db
    quoted_schema = admin_engine.dialect.identifier_preparer.quote_schema(schema)

    # The signed-report columns are part of the production schema contract,
    # not optional fields that may fail later when a request first touches them.
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE {quoted_schema}.checkout_report_reviews '
            'DROP COLUMN signed_reviewer_principal_id'
        )
    with pytest.raises(RuntimeError, match="checkout_report_reviews is missing required columns"):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE {quoted_schema}.checkout_report_reviews '
            'ADD COLUMN signed_reviewer_principal_id VARCHAR(36)'
        )

    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE {quoted_schema}.checkout_report_reviews '
            'ALTER COLUMN reviewer_id SET NOT NULL'
        )
    with pytest.raises(
        RuntimeError,
        match="checkout_report_reviews.reviewer_id has an invalid type or nullability contract",
    ):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'ALTER TABLE {quoted_schema}.checkout_report_reviews '
            'ALTER COLUMN reviewer_id DROP NOT NULL'
        )

    # Database-level uniqueness must survive partial-index deletion or drift.
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DROP INDEX {quoted_schema}.uq_checkout_report_reviews_signed_operation_id'
        )
    with pytest.raises(
        RuntimeError,
        match="PostgreSQL signed report approval unique index is invalid: "
              "uq_checkout_report_reviews_signed_operation_id",
    ):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'CREATE UNIQUE INDEX uq_checkout_report_reviews_signed_operation_id '
            f'ON {quoted_schema}.checkout_report_reviews(signed_operation_id) '
            'WHERE signed_operation_id IS NOT NULL'
        )

    # A table shape alone is not proof that the signed-report migration ran.
    migration_version = "ola_signed_customer_report_approval_v1"
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'DELETE FROM {quoted_schema}.ola_schema_migrations WHERE version = %s',
            (migration_version,),
        )
    with pytest.raises(
        RuntimeError,
        match="PostgreSQL signed customer-report approval migration version is missing",
    ):
        database.verify_postgres_schema(runtime_engine)
    with admin_engine.begin() as conn:
        conn.exec_driver_sql(
            f'INSERT INTO {quoted_schema}.ola_schema_migrations(version, description) '
            'VALUES (%s, %s)',
            (
                migration_version,
                "Persist signed report-review OIDC principal, envelope, digest and one-time nonce binding",
            ),
        )

    database.verify_postgres_schema(runtime_engine)


def test_signed_customer_report_approval_releases_only_exact_oidc_reviewed_package(postgres_db, monkeypatch):
    import base64
    import hashlib
    import json
    import time
    import uuid
    from datetime import datetime, timedelta, timezone

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app import approval_identity, database, main, report_review
    from app.api_key_hashing import api_key_fingerprint
    from app.approval_contract_v1 import (
        oidc_session_fingerprint,
        oidc_subject_fingerprint,
        signing_input,
        validate_approval_semantics,
    )
    from app.hashchain import canonical_json
    from app.models import (
        ApiKey, CheckoutExecutionJob, CheckoutOrder, CheckoutOrderControl,
        CheckoutReportReview, EvidenceRecord, HumanGateApprovalNonce, HumanGateMembership, Tenant,
    )
    from app.approval_nonce_ledger import PostgresApprovalNonceLedger
    from app.signed_approval_runtime import signed_envelope_sha256
    from app.igor_evidence_verifier import verify_chain as verify_evidence_chain

    database, _runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    monkeypatch.setattr(main, "SessionLocal", database.SessionLocal)
    monkeypatch.setattr(report_review, "SessionLocal", database.SessionLocal)

    tenant_id = str(uuid.uuid4())
    requester_id = str(uuid.uuid4())
    execution_approver_id = str(uuid.uuid4())
    report_reviewer_id = str(uuid.uuid4())
    order_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    run_id = str(uuid.uuid4())
    requester_key = "requester-" + uuid.uuid4().hex
    checkout_session_id = "cs_test_" + uuid.uuid4().hex
    stripe_event_id = "evt_test_" + uuid.uuid4().hex
    task = "Verify test invoice INV-REPORT-001 and return its verified result."
    request_hash = hashlib.sha256(task.encode("utf-8")).hexdigest()
    source_commit = "a" * 40
    issuer = "https://login.example.test/tenant"
    requester_subject = "requester:" + requester_id
    execution_approver_subject = "execution-approver:" + execution_approver_id
    report_reviewer_subject = "report-reviewer:" + report_reviewer_id
    fingerprint_key = b"postgres-report-review-fingerprint-key-32-bytes!"
    fingerprint_key_id = "pg-report-review-k1"
    fingerprint_key_b64 = base64.urlsafe_b64encode(fingerprint_key).rstrip(b"=").decode("ascii")

    monkeypatch.setenv("OLA_RUNTIME_COMMIT", source_commit)
    monkeypatch.setenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_B64", fingerprint_key_b64)
    monkeypatch.setenv("OLA_APPROVAL_IDENTITY_FINGERPRINT_KEY_ID", fingerprint_key_id)
    monkeypatch.setenv("OLA_APPROVAL_POLICY_VERSION", "human-gate-v1")
    monkeypatch.setenv("OLA_APPROVAL_POLICY_SHA256", "c" * 64)
    monkeypatch.setenv("OLA_REPORT_APPROVAL_POLICY_VERSION", "customer-report-review-v1")
    monkeypatch.setenv("OLA_REPORT_APPROVAL_POLICY_SHA256", "d" * 64)
    monkeypatch.setenv("OLA_APPROVAL_REQUIRED_ACR", "urn:example:loa:2")
    monkeypatch.setenv("OLA_APPROVAL_REQUIRED_AMR", "webauthn,mfa")
    monkeypatch.setenv("OLA_VANTAGE_ADVISORY_ENABLED", "false")

    execution_private_key = Ed25519PrivateKey.generate()
    report_private_key = Ed25519PrivateKey.generate()
    execution_key_id = "pg-execution-approver-k1"
    report_key_id = "pg-report-reviewer-k1"
    execution_public = base64.urlsafe_b64encode(
        execution_private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).rstrip(b"=").decode("ascii")
    report_public = base64.urlsafe_b64encode(
        report_private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).rstrip(b"=").decode("ascii")
    monkeypatch.setenv("OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON", json.dumps({
        execution_key_id: execution_public,
        report_key_id: report_public,
    }))
    monkeypatch.setenv("OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON", json.dumps({
        execution_key_id: execution_approver_id,
        report_key_id: report_reviewer_id,
    }))

    requester_fp = oidc_subject_fingerprint(
        fingerprint_key, fingerprint_key_id, tenant_id, issuer, requester_subject,
    )["value"]
    execution_approver_fp = oidc_subject_fingerprint(
        fingerprint_key, fingerprint_key_id, tenant_id, issuer, execution_approver_subject,
    )["value"]
    report_reviewer_fp = oidc_subject_fingerprint(
        fingerprint_key, fingerprint_key_id, tenant_id, issuer, report_reviewer_subject,
    )["value"]

    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="signed-customer-report-release"))
        db.commit()
        db.add(ApiKey(
            id=requester_id,
            tenant_id=tenant_id,
            key_hash=api_key_fingerprint(requester_key),
        ))
        db.add(CheckoutOrder(
            id=order_id,
            tenant_id=tenant_id,
            idempotency_key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            request_hash=request_hash,
            task=task,
            status="PAID_PENDING_REVIEW",
            stripe_session_id=checkout_session_id,
            checkout_url="https://checkout.stripe.test/session",
            payment_event_id=stripe_event_id,
        ))
        db.add(CheckoutOrderControl(
            id=str(uuid.uuid4()),
            order_id=order_id,
            tenant_id=tenant_id,
            requester_id=requester_id,
            status="PAID_PENDING_REVIEW",
        ))
        db.commit()

    now = datetime.now(timezone.utc).replace(microsecond=0)
    auth_time = int(now.timestamp()) - 10
    auth_time_text = datetime.fromtimestamp(auth_time, tz=timezone.utc).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    execution_session_id = "execution-session-" + uuid.uuid4().hex
    report_session_id = "report-session-" + uuid.uuid4().hex

    with _migration_engine.begin() as conn:
        for principal_id, subject_fp, role in (
            (requester_id, requester_fp, "requester"),
            (execution_approver_id, execution_approver_fp, "execution_approver"),
            (report_reviewer_id, report_reviewer_fp, "report_reviewer"),
        ):
            conn.exec_driver_sql(
                """
                INSERT INTO human_gate_memberships
                    (id, tenant_id, issuer, subject_fingerprint, fingerprint_key_id,
                     role, membership_version, active, revoked_at, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, 1, TRUE, NULL, %s)
                """,
                (principal_id, tenant_id, issuer, subject_fp, fingerprint_key_id, role, int(time.time())),
            )

    checkout_record = database.append_evidence_atomic(tenant_id, "stripe.checkout_created", {
        "ola_order_id": order_id,
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "checkout_session_id": checkout_session_id,
        "request_hash": request_hash,
    })
    payment_record = database.append_evidence_atomic(tenant_id, "stripe.payment_confirmed", {
        "ola_order_id": order_id,
        "stripe_event_id": stripe_event_id,
        "checkout_session_id": checkout_session_id,
        "offer": "ola-execution-audit",
        "product": "OLA Execution Audit",
        "amount_total": 9900,
        "currency": "eur",
        "request_hash": request_hash,
        "execution_authorized": False,
        "review_required": True,
    })

    def actor(principal_id, subject_fp, role):
        return {
            "principal_id": principal_id,
            "tenant_id": tenant_id,
            "issuer": issuer,
            "subject_fingerprint": subject_fp,
            "fingerprint_key_id": fingerprint_key_id,
            "role": role,
            "membership_version": 1,
        }

    requester_actor = actor(requester_id, requester_fp, "requester")
    execution_approver_actor = actor(
        execution_approver_id, execution_approver_fp, "execution_approver",
    )
    execution_session_fingerprint = oidc_session_fingerprint(
        fingerprint_key, fingerprint_key_id, tenant_id, issuer,
        execution_approver_subject, execution_session_id,
    )["value"]
    original_payload = {
        "schema": "ola.signed-approval/v1",
        "approval_id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "operation_id": job_id,
        "request": {
            "action": "EXECUTE_PAID_ORDER",
            "resource_type": "checkout_order",
            "resource_id": order_id,
            "sha256": request_hash,
        },
        "effect": {
            "action": "QUEUE_SINGLE_EXECUTION",
            "target_id": order_id,
            "target_sha256": request_hash,
        },
        "decision": "ALLOW",
        "effect_authorized": True,
        "execution_observed": "NOT_STARTED",
        "author": requester_actor,
        "reviewer": execution_approver_actor,
        "prior_approvers": [],
        "reviewer_authentication": {
            "auth_time": auth_time_text,
            "acr": "urn:example:loa:2",
            "amr": ["webauthn", "mfa"],
            "session_fingerprint": execution_session_fingerprint,
        },
        "policy": {"version": "human-gate-v1", "sha256": "c" * 64},
        "evidence": {
            "tip_hash": payment_record["record_hash"],
            "records": [
                {
                    "id": checkout_record["id"],
                    "sequence": checkout_record["seq"],
                    "record_type": "stripe.checkout_created",
                    "record_hash": checkout_record["record_hash"],
                },
                {
                    "id": payment_record["id"],
                    "sequence": payment_record["seq"],
                    "record_type": "stripe.payment_confirmed",
                    "record_hash": payment_record["record_hash"],
                },
            ],
        },
        "runtime": {"source_commit": source_commit},
        "reason": "Execution approved for this exact paid order and task digest.",
        "nonce": str(uuid.uuid4()),
        "issued_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=300)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "closure": {"operational": "OPEN", "epistemic": "OPEN", "remedial": "OPEN"},
    }
    validate_approval_semantics(original_payload, now=now)
    original_signing_input = signing_input(original_payload)
    original_envelope = {
        "payload": original_payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": execution_key_id,
            "value": base64.urlsafe_b64encode(
                execution_private_key.sign(original_signing_input)
            ).rstrip(b"=").decode("ascii"),
        },
    }
    original_envelope_digest = signed_envelope_sha256(original_envelope)
    execution_approval_record = database.append_evidence_atomic(
        tenant_id,
        "human.revenue_execution_approval",
        {
            "event": "human.revenue_execution_approval",
            "order_id": order_id,
            "tenant_id": tenant_id,
            "requester_id": requester_id,
            "approver_id": execution_approver_id,
            "approver_role": "execution_approver",
            "reason": original_payload["reason"],
            "checkout_session_id": checkout_session_id,
            "stripe_event_id": stripe_event_id,
            "checkout_evidence_id": checkout_record["id"],
            "checkout_evidence_hash": checkout_record["record_hash"],
            "payment_evidence_id": payment_record["id"],
            "payment_evidence_hash": payment_record["record_hash"],
            "request_hash": request_hash,
            "approved_tip_hash": payment_record["record_hash"],
            "source_commit": source_commit,
            "approved_at": int(now.timestamp()),
            "decision": "APPROVED_FOR_EXECUTION",
            "execution_authorized": True,
            "deployment_authorized": False,
            "production_authorized": False,
            "signed_approval_envelope_sha256": original_envelope_digest,
            "approval_id": original_payload["approval_id"],
            "operation_id": original_payload["operation_id"],
            "nonce": original_payload["nonce"],
        },
    )

    with database.SessionLocal() as db:
        order_row = db.get(CheckoutOrder, order_id)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id
        ))
        control.status = "APPROVED_FOR_EXECUTION"
        control.payment_evidence_id = payment_record["id"]
        control.signed_approval_principal_id = execution_approver_id
        control.signed_approval_envelope_json = json.dumps(
            original_envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        control.approval_record_hash = execution_approval_record["record_hash"]
        control.approved_tip_hash = payment_record["record_hash"]
        control.approval_reason = original_payload["reason"]
        control.approved_at = int(now.timestamp())
        order_row.status = "PAID_PENDING_REVIEW"
        db.add(CheckoutExecutionJob(
            id=job_id,
            tenant_id=tenant_id,
            order_id=order_id,
            approval_record_hash=execution_approval_record["record_hash"],
            task=task,
            status="EXECUTED_REVIEW_REQUIRED",
            attempt_count=1,
            started_at=int(now.timestamp()),
            finished_at=int(now.timestamp()),
            run_id=run_id,
        ))
        db.commit()

    with database.SessionLocal() as db:
        original_nonce_id = PostgresApprovalNonceLedger().consume(
            db,
            tenant_id=tenant_id,
            approval_id=original_payload["approval_id"],
            nonce=original_payload["nonce"],
            operation_id=job_id,
            action="EXECUTE_PAID_ORDER",
            resource_type="checkout_order",
            resource_id=order_id,
            envelope_sha256=original_envelope_digest,
            consumed_at=int(now.timestamp()),
        )
        db.commit()
    assert original_nonce_id

    runtime_result = {
        "invoice_id": "INV-REPORT-001",
        "gross_total": "1210.00",
        "status": "VERIFIED",
        "exceptions": [],
    }
    runtime_record = database.append_evidence_atomic(tenant_id, "provenance.runtime", {
        "run_id": run_id,
        "commit": source_commit,
        "task": task,
        "result": runtime_result,
        "provider": "test",
        "model": "signed-report-postgres-fixture",
        "invocation_type": "local_deterministic_model",
        "llm_invocations": 0,
        "response_ids": [],
        "requester_id": requester_id,
        "order_id": order_id,
        "execution_job_id": job_id,
    })
    decision_material = {
        "task": task,
        "summary": "Invoice result verified.",
        "evidence_ids": [runtime_record["id"]],
    }
    decision_digest = hashlib.sha256(
        canonical_json(decision_material).encode("utf-8")
    ).hexdigest()
    decision_report = {**decision_material, "report_sha256": decision_digest}
    report_package = {
        "run_id": run_id,
        "nina": {"status": "VERIFIED"},
        "igor": {"status": "VERIFIED"},
        "provenance": {"status": "VERIFIED", "commit": source_commit},
        "replay_verification": {"status": "VERIFIED"},
        "decision_report": decision_report,
        "runtime_result": runtime_result,
        "runtime_result_evidence_id": runtime_record["id"],
        "status": "REVIEW",
        "customer_report_schema": "ola.customer-report-package.v1",
        "order_id": order_id,
        "execution_job_id": job_id,
    }
    report_digest = hashlib.sha256(
        canonical_json(report_package).encode("utf-8")
    ).hexdigest()
    database.append_evidence_atomic(tenant_id, "revenue.execution_completed", {
        "order_id": order_id,
        "execution_job_id": job_id,
        "run_id": run_id,
        "status": "EXECUTED_REVIEW_REQUIRED",
        "decision_report_sha256": decision_digest,
        "customer_report_sha256": report_digest,
    })
    job_result = {
        "status": "EXECUTED_REVIEW_REQUIRED",
        "run_id": run_id,
        "nina_status": "VERIFIED",
        "igor_status": "VERIFIED",
        "provenance_status": "VERIFIED",
        "replay_status": "VERIFIED",
        "decision_report_sha256": decision_digest,
        "customer_report_sha256": report_digest,
        "report": report_package,
    }
    with database.SessionLocal() as db:
        order_row = db.get(CheckoutOrder, order_id)
        job = db.get(CheckoutExecutionJob, job_id)
        order_row.status = "EXECUTED_REVIEW_REQUIRED"
        job.result_json = json.dumps(
            job_result, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        db.commit()

    report_subject = approval_identity.VerifiedSubject(
        issuer=issuer,
        subject=report_reviewer_subject,
        tenant_id=tenant_id,
        auth_time=auth_time,
        acr="urn:example:loa:2",
        amr=("webauthn", "mfa"),
        session_id=report_session_id,
    )
    monkeypatch.setattr(approval_identity, "verify_subject_token", lambda token: report_subject)
    client = TestClient(main.app)
    oidc_headers = {"Authorization": "Bearer verified-report-reviewer-token"}

    preview = client.get(
        f"/checkout-orders/{order_id}/signed-report-approval/preview",
        headers=oidc_headers,
    )
    assert preview.status_code == 200, preview.text
    preview_body = preview.json()
    assert preview_body["status"] == "REPORT_PREVIEW_READY"
    assert preview_body["report_sha256"] == report_digest
    assert preview_body["report"]["runtime_result"] == runtime_result
    assert preview_body["report"]["runtime_result_evidence_id"] == runtime_record["id"]
    assert preview_body["read_only"] is True
    assert preview_body["approval_created"] is False
    assert preview_body["customer_delivery"] == "NOT_DELIVERED"

    challenge = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval/challenge",
        headers=oidc_headers,
        json={"reason": "Independent reviewer verified the exact customer report and its source evidence."},
    )
    assert challenge.status_code == 200, challenge.text
    challenge_body = challenge.json()
    assert challenge_body["status"] == "CHALLENGE_READY"
    assert challenge_body["report_sha256"] == report_digest
    assert challenge_body["payload"]["request"]["action"] == "APPROVE_CUSTOMER_REPORT"
    assert challenge_body["payload"]["request"]["resource_type"] == "customer_report"
    assert challenge_body["payload"]["effect"]["action"] == "RELEASE_REPORT_TO_ORIGINAL_REQUESTER"
    assert challenge_body["authorization_status"] == "AWAITING_EXTERNAL_SIGNATURE"
    assert challenge_body["effect_authorized"] is False
    assert challenge_body["proposed_effect"] == "RELEASE_REPORT_TO_ORIGINAL_REQUESTER"
    assert challenge_body["payload"]["effect_authorized"] is True
    assert challenge_body["payload"]["author"]["principal_id"] == requester_id
    assert challenge_body["payload"]["prior_approvers"] == [execution_approver_actor]
    assert challenge_body["payload"]["reviewer"]["principal_id"] == report_reviewer_id
    assert challenge_body["payload"]["evidence"]["tip_hash"] == preview_body["tip_hash"]
    assert challenge_body["private_key_available_in_ola"] is False
    assert report_key_id in challenge_body["signing"]["key_ids"]
    assert execution_key_id not in challenge_body["signing"]["key_ids"]

    # A report-reviewer membership revoked after challenge issuance must
    # invalidate the signed envelope before nonce consumption or Evidence writes.
    revoked_payload = challenge_body["payload"]
    revoked_signature = base64.urlsafe_b64encode(
        report_private_key.sign(signing_input(revoked_payload))
    ).rstrip(b"=").decode("ascii")
    revoked_envelope = {
        "payload": revoked_payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": report_key_id,
            "value": revoked_signature,
        },
    }
    with _migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            UPDATE human_gate_memberships
            SET active = FALSE, revoked_at = %s, membership_version = membership_version + 1
            WHERE id = %s
            """,
            (int(time.time()), report_reviewer_id),
        )
    revoked_reviewer_response = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval",
        headers=oidc_headers,
        json={"envelope": revoked_envelope},
    )
    assert revoked_reviewer_response.status_code == 403, revoked_reviewer_response.text
    with database.SessionLocal() as db:
        database.set_human_gate_tenant_scope(db, tenant_id)
        assert db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
        )) is None
        assert db.scalar(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == tenant_id,
            HumanGateApprovalNonce.approval_id == revoked_payload["approval_id"],
        )) is None
        assert db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "human.customer_report_approval",
        )).all() == []

    # Reactivation must advance the membership version. The old challenge
    # remains stale; only a newly issued challenge may be signed.
    with _migration_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            UPDATE human_gate_memberships
            SET active = TRUE, revoked_at = NULL, membership_version = membership_version + 1
            WHERE id = %s
            """,
            (report_reviewer_id,),
        )
    refreshed_membership_challenge = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval/challenge",
        headers=oidc_headers,
        json={"reason": "Independent reviewer verified the exact customer report and its source evidence."},
    )
    assert refreshed_membership_challenge.status_code == 200, refreshed_membership_challenge.text
    challenge_body = refreshed_membership_challenge.json()
    assert challenge_body["payload"]["reviewer"]["membership_version"] == 3
    assert challenge_body["payload"]["approval_id"] != revoked_payload["approval_id"]

    # A new Evidence append invalidates this exact challenge snapshot.
    # The stale signature must be rejected before the report nonce is consumed.
    database.append_evidence_atomic(tenant_id, "audit.report_context_changed", {
        "order_id": order_id,
        "reason": "exercise stale Evidence tip rejection",
    })
    stale_report_payload = challenge_body["payload"]
    stale_signature = base64.urlsafe_b64encode(
        report_private_key.sign(signing_input(stale_report_payload))
    ).rstrip(b"=").decode("ascii")
    stale_envelope = {
        "payload": stale_report_payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": report_key_id,
            "value": stale_signature,
        },
    }
    stale_response = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval",
        headers=oidc_headers,
        json={"envelope": stale_envelope},
    )
    assert stale_response.status_code == 409, stale_response.text
    with database.SessionLocal() as db:
        database.set_human_gate_tenant_scope(db, tenant_id)
        stale_nonce = db.scalar(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == tenant_id,
            HumanGateApprovalNonce.approval_id == stale_report_payload["approval_id"],
        ))
        stale_review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
        ))
    assert stale_nonce is None
    assert stale_review is None

    # Fetch a fresh challenge over the new Evidence tip before the real approval.
    challenge = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval/challenge",
        headers=oidc_headers,
        json={"reason": "Independent reviewer verified the exact customer report and its source evidence."},
    )
    assert challenge.status_code == 200, challenge.text
    challenge_body = challenge.json()
    assert challenge_body["status"] == "CHALLENGE_READY"
    assert challenge_body["payload"]["evidence"]["tip_hash"] != stale_report_payload["evidence"]["tip_hash"]

    report_payload = challenge_body["payload"]
    report_signing_input = signing_input(report_payload)
    signature = base64.urlsafe_b64encode(
        report_private_key.sign(report_signing_input)
    ).rstrip(b"=").decode("ascii")
    report_envelope = {
        "payload": report_payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": report_key_id,
            "value": signature,
        },
    }
    # A report approval that expires while waiting for PostgreSQL locks
    # must be rejected before the nonce ledger, review row or Evidence is written.
    from app import signed_approval_submission as signed_submission
    issued_at = datetime.fromisoformat(report_payload["issued_at"].replace("Z", "+00:00"))
    expires_at = datetime.fromisoformat(report_payload["expires_at"].replace("Z", "+00:00"))
    simulated_clock = iter((issued_at + timedelta(seconds=1), expires_at + timedelta(seconds=1)))
    monkeypatch.setattr(signed_submission, "_utc_now", lambda: next(simulated_clock))
    expired_after_lock = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval",
        headers=oidc_headers,
        json={"envelope": report_envelope},
    )
    assert expired_after_lock.status_code == 400, expired_after_lock.text
    monkeypatch.setattr(
        signed_submission, "_utc_now",
        lambda: datetime.now(timezone.utc),
    )
    with database.SessionLocal() as db:
        database.set_human_gate_tenant_scope(db, tenant_id)
        assert db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id,
        )) is None
        assert db.scalar(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == tenant_id,
            HumanGateApprovalNonce.approval_id == report_payload["approval_id"],
        )) is None
        assert db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "human.customer_report_approval",
        )).all() == []

    approval_response = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval",
        headers=oidc_headers,
        json={"envelope": report_envelope},
    )
    assert approval_response.status_code == 200, approval_response.text
    approval_result = approval_response.json()
    assert approval_result["status"] == "REPORT_APPROVED"
    assert approval_result["report_sha256"] == report_digest
    assert approval_result["reviewer_principal_id"] == report_reviewer_id
    assert approval_result["customer_delivery"] == "NOT_DELIVERED"
    assert approval_result["production_authorized"] is False
    assert approval_result["deployment_authorized"] is False

    with database.SessionLocal() as db:
        database.set_human_gate_tenant_scope(db, tenant_id)
        review = db.scalar(select(CheckoutReportReview).where(
            CheckoutReportReview.order_id == order_id
        ))
        order = db.get(CheckoutOrder, order_id)
        approval_records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "human.customer_report_approval",
        )).all()
        report_nonces = db.scalars(select(HumanGateApprovalNonce).where(
            HumanGateApprovalNonce.tenant_id == tenant_id,
            HumanGateApprovalNonce.approval_id == report_payload["approval_id"],
        )).all()
        approval_payload = json.loads(approval_records[0].payload_json)
    assert review is not None
    assert review.reviewer_id is None  # OIDC membership, not an API key, is the approval identity.
    assert review.signed_reviewer_principal_id == report_reviewer_id
    assert json.loads(review.signed_approval_envelope_json) == report_envelope
    assert review.signed_approval_envelope_sha256 == signed_envelope_sha256(report_envelope)
    assert len(approval_records) == 1
    assert approval_payload["signed_approval_envelope_sha256"] == review.signed_approval_envelope_sha256
    assert approval_payload["execution_source_commit"] == source_commit
    assert len(report_nonces) == 1
    assert report_nonces[0].action == "APPROVE_CUSTOMER_REPORT"
    assert report_nonces[0].resource_id == order_id
    assert order.status == "REPORT_APPROVED"

    # Delivery is requester-only and re-verifies signature, membership,
    # consumed nonce, both signed digests and the trusted runtime result.
    wrong_user = client.get(
        f"/checkout-orders/{order_id}/report",
        headers={"Authorization": "Bearer not-the-requester"},
    )
    assert wrong_user.status_code in {401, 403}
    delivered = client.get(
        f"/checkout-orders/{order_id}/report",
        headers={"Authorization": f"Bearer {requester_key}"},
    )
    assert delivered.status_code == 200, delivered.text
    delivery_body = delivered.json()
    assert delivery_body["status"] == "REPORT_DELIVERED"
    assert delivery_body["report_sha256"] == report_digest
    assert delivery_body["report"]["runtime_result"] == runtime_result
    assert delivery_body["report"]["order_id"] == order_id
    assert delivery_body["report"]["execution_job_id"] == job_id

    replay = client.get(
        f"/checkout-orders/{order_id}/report",
        headers={"Authorization": f"Bearer {requester_key}"},
    )
    assert replay.status_code == 200, replay.text
    assert replay.json()["report_sha256"] == report_digest

    with database.SessionLocal() as db:
        database.set_human_gate_tenant_scope(db, tenant_id)
        final_review = db.get(CheckoutReportReview, review.id)
        final_order = db.get(CheckoutOrder, order_id)
        approval_events = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "human.customer_report_approval",
        )).all()
        delivery_events = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.record_type == "revenue.report_delivered",
        )).all()
        rows = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.tenant_id == tenant_id
        ).order_by(EvidenceRecord.seq.asc())).all()
    chain = [{
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "record_type": row.record_type,
        "payload_json": row.payload_json,
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
    } for row in rows]
    chain_ok, chain_reason = verify_evidence_chain(chain)
    assert chain_ok, chain_reason
    assert final_review.status == "APPROVED"
    assert final_review.delivery_evidence_id is not None
    assert final_order.status == "REPORT_DELIVERED"
    assert len(approval_events) == 1
    assert len(delivery_events) == 1
    delivery_payload = json.loads(delivery_events[0].payload_json)
    assert delivery_payload["report_sha256"] == report_digest
    assert delivery_payload["signed_approval_envelope_sha256"] == final_review.signed_approval_envelope_sha256
    assert delivery_payload["approval_id"] == report_payload["approval_id"]
    assert delivery_payload["nonce_ledger_id"] == final_review.nonce_ledger_id

    # A previously signed report grant cannot be replayed as a new approval.
    duplicate_approval = client.post(
        f"/checkout-orders/{order_id}/signed-report-approval",
        headers=oidc_headers,
        json={"envelope": report_envelope},
    )
    assert duplicate_approval.status_code == 409, duplicate_approval.text
    assert len(approval_records) == 1
    assert len(delivery_events) == 1
