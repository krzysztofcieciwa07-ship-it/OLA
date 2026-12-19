"""Real PostgreSQL tests. Set OLA_TEST_POSTGRES_URL to enable them."""
import hashlib
import json
import os
import threading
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
        database.migrate_postgres_schema(migration_engine, runtime_role=runtime_role)
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f'GRANT USAGE ON SCHEMA "{schema}" TO "{runtime_role}"')
            conn.exec_driver_sql(
                f'GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA "{schema}" TO "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'REVOKE ALL PRIVILEGES ON TABLE "{schema}".human_gate_memberships FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT ON TABLE "{schema}".human_gate_memberships TO "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'REVOKE ALL PRIVILEGES ON TABLE "{schema}".human_gate_approval_nonce_ledger FROM "{runtime_role}"'
            )
            conn.exec_driver_sql(
                f'GRANT SELECT, INSERT ON TABLE "{schema}".human_gate_approval_nonce_ledger TO "{runtime_role}"'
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
        database.verify_postgres_human_gate_schema(runtime_engine)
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

def test_postgres_migration_limits_v5_chain_mode_privileges(postgres_db):
    _database, runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    with runtime_engine.connect() as conn:
        privileges = conn.exec_driver_sql("""
            SELECT has_table_privilege(current_user, 'ola_evidence_chain_modes', 'SELECT'),
                   has_table_privilege(current_user, 'ola_evidence_chain_modes', 'INSERT'),
                   has_table_privilege(current_user, 'ola_evidence_chain_modes', 'UPDATE'),
                   has_table_privilege(current_user, 'ola_evidence_chain_modes', 'DELETE'),
                   has_table_privilege(current_user, 'ola_evidence_chain_modes', 'TRUNCATE')
        """).one()
    assert tuple(privileges) == (True, False, False, False, False)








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



def test_postgres_concurrent_revolut_refund_finalizers_serialize_payment_state(postgres_db, monkeypatch):
    import hashlib

    database, _runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    from app import revolut_merchant
    from app.models import ApiKey, CheckoutOrder, CheckoutOrderControl, RevolutEvent, Tenant

    monkeypatch.setattr(revolut_merchant, "SessionLocal", database.SessionLocal)
    tenant_id = str(uuid.uuid4())
    requester_id = str(uuid.uuid4())
    order_id = str(uuid.uuid4())
    provider_order_id = str(uuid.uuid4())
    task = "PostgreSQL concurrent Revolut refund finalization regression."
    request_hash = hashlib.sha256(task.encode("utf-8")).hexdigest()
    refund_ids = [str(uuid.uuid4()), str(uuid.uuid4())]

    def original_payment():
        return {
            "id": provider_order_id,
            "type": "payment",
            "state": "completed",
            "capture_mode": "automatic",
            "amount": 9900,
            "currency": "EUR",
            "outstanding_amount": 0,
            "refunded_amount": 0,
            "merchant_order_data": {"reference": order_id},
            "metadata": {
                "ola_order_id": order_id,
                "tenant_id": tenant_id,
                "request_hash": request_hash,
                "offer": "ola-execution-audit",
                "product": "OLA Execution Audit",
            },
        }

    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="PostgreSQL Revolut refund concurrency"))
        db.flush()
        db.add(ApiKey(
            id=requester_id,
            tenant_id=tenant_id,
            key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            role="tenant",
        ))
        db.add(CheckoutOrder(
            id=order_id,
            tenant_id=tenant_id,
            idempotency_key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            request_hash=request_hash,
            task=task,
            status="PAID_PENDING_REVIEW",
            payment_provider="revolut",
            provider_order_id=provider_order_id,
            provider_amount_minor=9900,
            provider_currency="EUR",
            payment_event_id=f"revolut:{provider_order_id}:ORDER_COMPLETED",
            payment_result_json=json.dumps({
                "status": "PAID_PENDING_REVIEW",
                "provider": "revolut",
                "provider_order_id": provider_order_id,
                "order_id": order_id,
                "payment": "CONFIRMED",
                "execution_authorized": False,
                "next_gate": "HUMAN_REVIEW",
            }),
        ))
        db.add(CheckoutOrderControl(
            id=str(uuid.uuid4()),
            order_id=order_id,
            tenant_id=tenant_id,
            requester_id=requester_id,
            status="PAID_PENDING_REVIEW",
        ))
        db.commit()

    monkeypatch.setattr(
        revolut_merchant,
        "retrieve_revolut_order",
        lambda _provider_id: original_payment(),
    )

    # Seed two pending refunds from one pre-refund order state.
    for refund_id in refund_ids:
        pending = revolut_merchant._process_revolut_refund_event(
            event_type="ORDER_COMPLETED",
            refund_order_id=refund_id,
            refund_order={
                "id": refund_id,
                "type": "refund",
                "state": "processing",
                "related_order_id": provider_order_id,
                "amount": 500,
                "currency": "EUR",
            },
        )
        assert pending["status"] == "REFUND_PENDING"

    evidence_barrier = threading.Barrier(2)
    first_lock_acquired = threading.Event()
    second_lock_attempting = threading.Event()
    lock_guard = threading.Lock()
    lock_calls = {"count": 0}
    original_append = revolut_merchant.append_evidence_atomic
    original_lock_tenant = revolut_merchant.lock_tenant_evidence_chain

    def synchronized_append(*args, **kwargs):
        if len(args) > 1 and args[1] == "revolut.refund_failed":
            evidence_barrier.wait(timeout=15)
        return original_append(*args, **kwargs)

    def observed_tenant_lock(db, tenant_id):
        with lock_guard:
            lock_calls["count"] += 1
            index = lock_calls["count"]
        if index == 1:
            original_lock_tenant(db, tenant_id)
            first_lock_acquired.set()
            assert second_lock_attempting.wait(timeout=15), "second refund finalizer never attempted the tenant lock"
            return
        if index == 2:
            assert first_lock_acquired.wait(timeout=15), "first refund finalizer did not acquire the tenant lock"
            second_lock_attempting.set()
            return original_lock_tenant(db, tenant_id)
        return original_lock_tenant(db, tenant_id)

    monkeypatch.setattr(revolut_merchant, "append_evidence_atomic", synchronized_append)
    monkeypatch.setattr(revolut_merchant, "lock_tenant_evidence_chain", observed_tenant_lock)

    def finalize(refund_id):
        return revolut_merchant._process_revolut_refund_event(
            event_type="ORDER_PAYMENT_FAILED",
            refund_order_id=refund_id,
            refund_order={
                "id": refund_id,
                "type": "refund",
                "state": "failed",
                "related_order_id": provider_order_id,
                "amount": 500,
                "currency": "EUR",
            },
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(finalize, refund_ids))

    assert lock_calls["count"] == 2
    assert all(result["refund_status"] == "FAILED" for result in results)
    with database.SessionLocal() as db:
        order = db.get(CheckoutOrder, order_id)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        events = db.scalars(select(RevolutEvent).where(
            RevolutEvent.event_key.in_([
                f"revolut:{refund_id}:REFUND_FINAL" for refund_id in refund_ids
            ])
        )).all()
        active = db.scalars(select(RevolutEvent).where(
            RevolutEvent.status.in_(("PENDING", "PROCESSING")),
            RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
        )).all()

    assert order.status == "PAID_PENDING_REVIEW"
    assert control.status == "PAID_PENDING_REVIEW"
    assert len(events) == 2
    assert all(event.status == "COMPLETED" for event in events)
    assert not any(
        json.loads(event.result_json or "{}").get("order_id") == order_id
        for event in active
    )
    assert all(
        json.loads(event.result_json or "{}").get("status") == "PAID_PENDING_REVIEW"
        and json.loads(event.result_json or "{}").get("refund_status") == "FAILED"
        for event in events
    )

    # Replaying terminal refund notifications is idempotent and cannot re-fence the order.
    for refund_id in refund_ids:
        repeated = revolut_merchant._process_revolut_refund_event(
            event_type="ORDER_PAYMENT_FAILED",
            refund_order_id=refund_id,
            refund_order={
                "id": refund_id,
                "type": "refund",
                "state": "failed",
                "related_order_id": provider_order_id,
                "amount": 500,
                "currency": "EUR",
            },
        )
        assert repeated["status"] == "PAID_PENDING_REVIEW"
    with database.SessionLocal() as db:
        order = db.get(CheckoutOrder, order_id)
    assert order.status == "PAID_PENDING_REVIEW"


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


def test_postgres_concurrent_completed_revolut_refunds_converge_after_restart(postgres_db, monkeypatch):
    """Two completed sibling refunds converge to one consistent payment state."""
    database, _runtime_engine, _migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    from app import revolut_merchant
    from app.models import ApiKey, CheckoutOrder, CheckoutOrderControl, RevolutEvent, Tenant

    monkeypatch.setattr(revolut_merchant, "SessionLocal", database.SessionLocal)

    tenant_id = str(uuid.uuid4())
    requester_id = str(uuid.uuid4())
    order_id = str(uuid.uuid4())
    provider_order_id = str(uuid.uuid4())
    refund_ids = [str(uuid.uuid4()), str(uuid.uuid4())]
    original_amount = 9900
    refund_amount = 500
    original_payment_result = {
        "status": "PAID_PENDING_REVIEW",
        "provider": "revolut",
        "provider_order_id": provider_order_id,
        "order_id": order_id,
        "payment": "CONFIRMED",
        "execution_authorized": False,
        "next_gate": "HUMAN_REVIEW",
    }
    refund_pending_payment = {
        **original_payment_result,
        "status": "REFUND_PENDING",
        "payment": "REFUND_PENDING",
        "next_gate": "REFUND_RECONCILIATION",
        "refund_pending": {"state": "COMPLETED"},
    }

    with database.SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name="PostgreSQL Revolut completed refund concurrency"))
        db.flush()
        db.add(ApiKey(
            id=requester_id,
            tenant_id=tenant_id,
            key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            role="tenant",
        ))
        db.add(CheckoutOrder(
            id=order_id,
            tenant_id=tenant_id,
            idempotency_key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            request_hash=hashlib.sha256(b"completed sibling refund concurrency").hexdigest(),
            task="PostgreSQL completed sibling refund concurrency",
            status="REFUND_PENDING",
            payment_provider="revolut",
            provider_order_id=provider_order_id,
            provider_amount_minor=original_amount,
            provider_currency="EUR",
            payment_event_id=f"revolut:{provider_order_id}:ORDER_COMPLETED",
            payment_result_json=json.dumps(refund_pending_payment),
        ))
        db.add(CheckoutOrderControl(
            id=str(uuid.uuid4()),
            order_id=order_id,
            tenant_id=tenant_id,
            requester_id=requester_id,
            status="REFUND_PENDING",
        ))
        for refund_id in refund_ids:
            event_key = f"revolut:{refund_id}:REFUND_FINAL"
            snapshot = {
                "status": "REFUND_PENDING",
                "provider": "revolut",
                "event_id": event_key,
                "refund_order_id": refund_id,
                "provider_order_id": provider_order_id,
                "order_id": order_id,
                "refund_state": "COMPLETED",
                "refund_amount_minor": refund_amount,
                "refunded_amount_minor": 2 * refund_amount,
                "previous_refunded_amount_minor": 0,
                "previous_order_status": "PAID_PENDING_REVIEW",
                "previous_control_status": "PAID_PENDING_REVIEW",
                "previous_job_status": "NOT_CREATED",
                "previous_payment_result_json": json.dumps(original_payment_result),
                "previous_payment_status": "PAID_PENDING_REVIEW",
                "previous_payment_value": "CONFIRMED",
                "previous_execution_authorized": False,
                "previous_next_gate": "HUMAN_REVIEW",
                "execution_in_progress": False,
                "first_seen_at": 1765900000,
            }
            db.add(RevolutEvent(
                id=str(uuid.uuid4()),
                event_key=event_key,
                provider_order_id=refund_id,
                event_type="ORDER_PAYMENT_REFUNDED",
                status="PROCESSING",
                result_json=json.dumps(snapshot),
            ))
        db.commit()

    def authoritative_original(order_id_from_provider):
        assert order_id_from_provider == provider_order_id
        return {
            "id": provider_order_id,
            "type": "payment",
            "state": "completed",
            "capture_mode": "automatic",
            "amount": original_amount,
            "currency": "EUR",
            "outstanding_amount": 0,
            "refunded_amount": 2 * refund_amount,
            "merchant_order_data": {"reference": order_id},
            "metadata": {
                "ola_order_id": order_id,
                "tenant_id": tenant_id,
                "request_hash": hashlib.sha256(
                    b"completed sibling refund concurrency"
                ).hexdigest(),
                "offer": "ola-execution-audit",
                "product": "OLA Execution Audit",
            },
        }

    monkeypatch.setattr(revolut_merchant, "retrieve_revolut_order", authoritative_original)

    evidence_barrier = threading.Barrier(2)
    first_lock_acquired = threading.Event()
    second_lock_attempting = threading.Event()
    lock_guard = threading.Lock()
    lock_calls = {"count": 0}
    original_append = revolut_merchant.append_evidence_atomic
    original_lock_tenant = revolut_merchant.lock_tenant_evidence_chain

    def synchronized_append(*args, **kwargs):
        if len(args) > 1 and args[1] == "revolut.refund_completed":
            evidence_barrier.wait(timeout=15)
        return original_append(*args, **kwargs)

    def observed_tenant_lock(db, locked_tenant_id):
        assert locked_tenant_id == tenant_id
        with lock_guard:
            lock_calls["count"] += 1
            index = lock_calls["count"]
        if index == 1:
            original_lock_tenant(db, locked_tenant_id)
            first_lock_acquired.set()
            assert second_lock_attempting.wait(timeout=15), (
                "second completed refund finalizer never attempted the tenant lock"
            )
            return
        if index == 2:
            assert first_lock_acquired.wait(timeout=15), (
                "first completed refund finalizer did not acquire the tenant lock"
            )
            second_lock_attempting.set()
            return original_lock_tenant(db, locked_tenant_id)
        return original_lock_tenant(db, locked_tenant_id)

    monkeypatch.setattr(revolut_merchant, "append_evidence_atomic", synchronized_append)
    monkeypatch.setattr(revolut_merchant, "lock_tenant_evidence_chain", observed_tenant_lock)

    def finalize(refund_id):
        return revolut_merchant._process_revolut_refund_event(
            event_type="ORDER_PAYMENT_REFUNDED",
            refund_order_id=refund_id,
            refund_order={
                "id": refund_id,
                "type": "refund",
                "state": "completed",
                "related_order_id": provider_order_id,
                "amount": refund_amount,
                "currency": "EUR",
            },
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(finalize, refund_ids))

    assert lock_calls["count"] == 2
    assert all(result["refund_status"] == "COMPLETED" for result in results)

    # Read-after-commit using fresh sessions proves the durable state survives
    # a worker restart and no completed inbox item remains a reconciliation fence.
    with database.SessionLocal() as db:
        order = db.get(CheckoutOrder, order_id)
        control = db.scalar(select(CheckoutOrderControl).where(
            CheckoutOrderControl.order_id == order_id,
            CheckoutOrderControl.tenant_id == tenant_id,
        ))
        events = db.scalars(select(RevolutEvent).where(
            RevolutEvent.event_key.in_([
                f"revolut:{refund_id}:REFUND_FINAL" for refund_id in refund_ids
            ])
        ).order_by(RevolutEvent.event_key.asc())).all()
        active = db.scalars(select(RevolutEvent).where(
            RevolutEvent.status.in_(("PENDING", "PROCESSING")),
            RevolutEvent.event_key.like("revolut:%:REFUND_FINAL"),
        )).all()

    assert order.status == "PARTIALLY_REFUNDED"
    assert control.status == "PARTIALLY_REFUNDED"
    assert len(events) == 2
    assert all(event.status == "COMPLETED" for event in events)
    assert all(
        json.loads(event.result_json or "{}").get("status") == "PARTIALLY_REFUNDED"
        and json.loads(event.result_json or "{}").get("refund_status") == "COMPLETED"
        for event in events
    )
    assert not any(
        json.loads(event.result_json or "{}").get("order_id") == order_id
        for event in active
    )
    persisted_payment = json.loads(order.payment_result_json or "{}")
    assert persisted_payment["status"] == "PARTIALLY_REFUNDED"
    assert persisted_payment["payment"] == "PARTIALLY_REFUNDED"
    assert persisted_payment["execution_authorized"] is False
    assert persisted_payment["next_gate"] == "MANUAL_RECONCILIATION"

    # Duplicate delivery after restart returns the stored terminal result exactly.
    for refund_id in refund_ids:
        repeated = finalize(refund_id)
        assert repeated["status"] == "PARTIALLY_REFUNDED"
        assert repeated["refund_status"] == "COMPLETED"


def test_postgres_human_gate_membership_rls_and_immutable_guards(postgres_db):
    from sqlalchemy import text
    from app.database import set_human_gate_tenant_scope
    from app.models import HumanGateMembership

    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    tenant_a = str(uuid.uuid4())
    tenant_b = str(uuid.uuid4())
    membership_id = str(uuid.uuid4())

    # Provision one membership out-of-band as the schema owner. Runtime
    # connections receive SELECT only and must rely on the transaction scope.
    with migration_engine.begin() as conn:
        conn.execute(
            text("INSERT INTO tenants (id, name) VALUES (:tenant_id, :name)"),
            {"tenant_id": tenant_a, "name": "Human Gate tenant A"},
        )
        conn.execute(
            text("""
                INSERT INTO human_gate_memberships
                    (id, tenant_id, issuer, subject_fingerprint, fingerprint_key_id,
                     role, membership_version, active, revoked_at, created_at)
                VALUES
                    (:id, :tenant_id, :issuer, :fingerprint, :key_id,
                     'execution_approver', 1, TRUE, NULL, 1)
            """),
            {
                "id": membership_id,
                "tenant_id": tenant_a,
                "issuer": "https://issuer.example.test",
                "fingerprint": "a" * 64,
                "key_id": "test-fingerprint-v1",
            },
        )

    RuntimeSession = sessionmaker(bind=runtime_engine, autocommit=False, autoflush=False)

    # No transaction-local tenant context means no membership rows are visible.
    with RuntimeSession() as db:
        assert db.scalars(select(HumanGateMembership.id)).all() == []
        db.commit()

    with RuntimeSession() as db:
        set_human_gate_tenant_scope(db, tenant_a)
        assert db.scalars(select(HumanGateMembership.id)).all() == [membership_id]
        db.commit()

    with RuntimeSession() as db:
        set_human_gate_tenant_scope(db, tenant_b)
        assert db.scalars(select(HumanGateMembership.id)).all() == []
        db.commit()

    # Even the schema owner cannot mutate immutable principal identity or
    # delete a membership; revocation is represented by a monotonic version
    # and inactive state, never by deleting the audit subject.
    with pytest.raises(DBAPIError):
        with migration_engine.begin() as conn:
            conn.execute(
                text("""
                    UPDATE human_gate_memberships
                    SET membership_version = 1
                    WHERE id = :membership_id
                """),
                {"membership_id": membership_id},
            )

    with pytest.raises(DBAPIError):
        with migration_engine.begin() as conn:
            conn.execute(
                text("DELETE FROM human_gate_memberships WHERE id = :membership_id"),
                {"membership_id": membership_id},
            )

    with pytest.raises(DBAPIError):
        with migration_engine.begin() as conn:
            conn.exec_driver_sql("TRUNCATE TABLE human_gate_memberships")


def test_postgres_human_gate_nonce_is_tenant_scoped_one_use_and_atomic(postgres_db):
    from sqlalchemy import text
    from concurrent.futures import ThreadPoolExecutor
    from app.approval_nonce_ledger import (
        ApprovalNonceReplayError,
        PostgresApprovalNonceLedger,
    )
    from app.database import set_human_gate_tenant_scope
    from app.models import HumanGateApprovalNonce

    _database, runtime_engine, migration_engine, _admin_engine, _runtime_role, _schema = postgres_db
    RuntimeSession = sessionmaker(bind=runtime_engine, autocommit=False, autoflush=False)
    ledger = PostgresApprovalNonceLedger()
    tenant_id = str(uuid.uuid4())
    other_tenant_id = str(uuid.uuid4())
    # Both tenant IDs must exist because the nonce ledger has a real FK
    # to tenants; the test uses two independent RLS scopes.
    with migration_engine.begin() as conn:
        conn.execute(
            text("INSERT INTO tenants (id, name) VALUES (:tenant_id, :name)"),
            [
                {"tenant_id": tenant_id, "name": "Human Gate nonce tenant"},
                {"tenant_id": other_tenant_id, "name": "Other Human Gate tenant"},
            ],
        )

    shared = {
        "tenant_id": tenant_id,
        "approval_id": str(uuid.uuid4()),
        "nonce": str(uuid.uuid4()),
        "operation_id": str(uuid.uuid4()),
        "action": "EXECUTE_PAID_ORDER",
        "resource_type": "checkout_order",
        "resource_id": str(uuid.uuid4()),
        "envelope_sha256": "b" * 64,
        "consumed_at": 1_798_000_000,
    }

    # Competing workers must not both consume the same approval. The unique
    # tenant/approval and tenant/nonce constraints arbitrate this in PostgreSQL.
    barrier = threading.Barrier(2)

    def consume_once():
        with RuntimeSession() as db:
            barrier.wait(timeout=10)
            try:
                row_id = ledger.consume(db, **shared)
                db.commit()
                return ("consumed", row_id)
            except ApprovalNonceReplayError:
                db.rollback()
                return ("replay", None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _index: consume_once(), range(2)))

    assert sorted(outcome for outcome, _row_id in outcomes) == ["consumed", "replay"]
    created_ids = [row_id for outcome, row_id in outcomes if outcome == "consumed"]
    assert len(created_ids) == 1 and isinstance(created_ids[0], str)

    # RLS is forced for the runtime role: no scope sees no rows; the owning
    # tenant sees its nonce; another tenant sees nothing.
    with RuntimeSession() as db:
        assert db.scalars(select(HumanGateApprovalNonce.id)).all() == []
        db.commit()

    with RuntimeSession() as db:
        set_human_gate_tenant_scope(db, tenant_id)
        rows = db.scalars(
            select(HumanGateApprovalNonce).where(
                HumanGateApprovalNonce.approval_id == shared["approval_id"]
            )
        ).all()
        assert len(rows) == 1
        assert rows[0].tenant_id == tenant_id
        assert rows[0].nonce == shared["nonce"]
        db.commit()

    with RuntimeSession() as db:
        set_human_gate_tenant_scope(db, other_tenant_id)
        assert db.scalars(select(HumanGateApprovalNonce.id)).all() == []
        db.commit()

    # A committed nonce cannot be reused, and the ledger does not commit the
    # caller's transaction itself.
    with RuntimeSession() as db:
        with pytest.raises(ApprovalNonceReplayError):
            ledger.consume(db, **shared)
        db.rollback()

    rollback_probe = {
        **shared,
        "approval_id": str(uuid.uuid4()),
        "nonce": str(uuid.uuid4()),
        "operation_id": str(uuid.uuid4()),
    }
    with RuntimeSession() as db:
        ledger.consume(db, **rollback_probe)
        db.rollback()

    with RuntimeSession() as db:
        ledger.consume(db, **rollback_probe)
        db.commit()

    # Database triggers preserve append-only semantics even for the schema
    # owner, not merely through runtime-role GRANT restrictions.
    with pytest.raises(DBAPIError):
        with migration_engine.begin() as conn:
            conn.execute(
                text("""
                    UPDATE human_gate_approval_nonce_ledger
                    SET consumed_at = consumed_at + 1
                    WHERE approval_id = :approval_id
                """),
                {"approval_id": shared["approval_id"]},
            )

    with pytest.raises(DBAPIError):
        with migration_engine.begin() as conn:
            conn.execute(
                text("DELETE FROM human_gate_approval_nonce_ledger WHERE approval_id = :approval_id"),
                {"approval_id": shared["approval_id"]},
            )

    with pytest.raises(DBAPIError):
        with migration_engine.begin() as conn:
            conn.exec_driver_sql("TRUNCATE TABLE human_gate_approval_nonce_ledger")

