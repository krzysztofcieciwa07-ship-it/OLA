import json
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from app import models  # noqa: F401
from app.database import Base, install_append_only_triggers




def _v5_payload(record_type="customer.note"):
    return json.dumps({
        "__ola_evidence_v5__": {
            "version": 5,
            "key_id": "test-v5-k1",
            "record_type": record_type,
            "producer": "ola_runtime",
        }
    })

def _insert_record(bind, tenant_id, seq, payload_json, *, record_id=None):
    bind.execute(
        text("""
            INSERT INTO evidence_records
                (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
            VALUES
                (:id, :tenant_id, :seq, :record_type, :payload_json, :prev_hash, :record_hash)
        """),
        {
            "id": record_id or str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "seq": seq,
            "record_type": "customer.note",
            "payload_json": payload_json,
            "prev_hash": "0" * 64 if seq == 0 else "1" * 64,
            "record_hash": str(seq + 1).zfill(64),
        },
    )


def test_sqlite_database_blocks_v4_after_v5_and_allows_ordered_v5_continuation():
    tenant_id = "v5-db-guard-" + str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        install_append_only_triggers(isolated_engine)
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 0, json.dumps({"__ola_evidence_v4__": {"version": 4}}))
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 1, _v5_payload())
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 2, _v5_payload())

        with pytest.raises(IntegrityError, match="downgrade blocked after V5"):
            with isolated_engine.begin() as connection:
                _insert_record(connection, tenant_id, 3, json.dumps({"__ola_evidence_v4__": {"version": 4}}))

        with pytest.raises(IntegrityError, match="sequence discontinuity blocked"):
            with isolated_engine.begin() as connection:
                _insert_record(connection, tenant_id, 5, _v5_payload())
    finally:
        isolated_engine.dispose()


def test_sqlite_guard_bootstraps_from_preexisting_v5_history():
    tenant_id = "v5-db-bootstrap-" + str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 0, _v5_payload())
        install_append_only_triggers(isolated_engine)
        with pytest.raises(IntegrityError, match="downgrade blocked after V5"):
            with isolated_engine.begin() as connection:
                _insert_record(connection, tenant_id, 1, json.dumps({"__ola_evidence_v4__": {"version": 4}}))
    finally:
        isolated_engine.dispose()



def test_sqlite_v4_record_with_v5_named_payload_field_does_not_activate_v5_mode():
    tenant_id = "v5-db-collision-" + str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        install_append_only_triggers(isolated_engine)
        v4_payload_with_collision = json.dumps({
            "__ola_evidence_v4__": {"version": 4},
            "__ola_evidence_v5__": {"version": 5},
            "application_data": "untrusted marker collision",
        })
        v4_payload = json.dumps({"__ola_evidence_v4__": {"version": 4}})
        invalid_string_v5_payload = json.dumps({"__ola_evidence_v5__": {"version": "5"}})
        v5_payload = _v5_payload()

        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 0, v4_payload_with_collision)
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 1, v4_payload)

        with isolated_engine.connect() as connection:
            mode = connection.execute(
                text("SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).one()
        assert tuple(mode) == (1, 0)

        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 2, invalid_string_v5_payload)
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 3, v4_payload)

        with isolated_engine.connect() as connection:
            mode = connection.execute(
                text("SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).one()
        assert tuple(mode) == (3, 0)

        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 4, v5_payload)
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 5, v5_payload)

        with pytest.raises(IntegrityError, match="downgrade blocked after V5"):
            with isolated_engine.begin() as connection:
                _insert_record(connection, tenant_id, 6, v4_payload)
    finally:
        isolated_engine.dispose()


def test_sqlite_startup_rejects_replaced_v5_guard_trigger():
    tenant_id = "v5-db-tampered-trigger-" + str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        install_append_only_triggers(isolated_engine)
        with isolated_engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER evidence_no_v5_downgrade")
            connection.exec_driver_sql("""
                CREATE TRIGGER evidence_no_v5_downgrade
                BEFORE INSERT ON evidence_records
                BEGIN SELECT RAISE(ABORT, 'tampered trigger'); END
            """)
        with pytest.raises(RuntimeError, match="evidence_no_v5_downgrade"):
            install_append_only_triggers(isolated_engine)
    finally:
        isolated_engine.dispose()


def test_sqlite_startup_rejects_incompatible_v5_state_table():
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        with isolated_engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TABLE ola_evidence_chain_modes (
                    tenant_id VARCHAR(36) NOT NULL PRIMARY KEY,
                    last_seq INTEGER,
                    v5_activated INTEGER
                )
            """)
        with pytest.raises(RuntimeError, match="ola_evidence_chain_modes.last_seq"):
            install_append_only_triggers(isolated_engine)
    finally:
        isolated_engine.dispose()



def test_sqlite_v1_application_field_named_v5_does_not_activate_v5_mode():
    tenant_id = "v5-db-v1-collision-" + str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        install_append_only_triggers(isolated_engine)
        v1_payload_with_marker = json.dumps({
            "legacy_application_data": True,
            "__ola_evidence_v5__": {"version": 5},
        })
        v4_payload = json.dumps({"__ola_evidence_v4__": {"version": 4}})
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 0, v1_payload_with_marker)
        with isolated_engine.begin() as connection:
            _insert_record(connection, tenant_id, 1, v4_payload)

        with isolated_engine.connect() as connection:
            state = connection.execute(
                text("SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).one()
        assert tuple(state) == (1, 0)
    finally:
        isolated_engine.dispose()



def test_sqlite_insert_or_ignore_conflict_does_not_advance_v5_mode():
    tenant_id = "v5-db-ignored-conflict-" + str(uuid.uuid4())
    duplicate_id = str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        install_append_only_triggers(isolated_engine)
        with isolated_engine.begin() as connection:
            _insert_record(
                connection,
                tenant_id,
                0,
                json.dumps({"__ola_evidence_v4__": {"version": 4}}),
                record_id=duplicate_id,
            )

        # The candidate is a complete V5 envelope but loses the primary-key
        # conflict. BEFORE INSERT must validate it; AFTER INSERT must not
        # advance the tenant state because no evidence row was accepted.
        with isolated_engine.begin() as connection:
            connection.execute(
                text("""
                    INSERT OR IGNORE INTO evidence_records
                        (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
                    VALUES
                        (:id, :tenant_id, :seq, :record_type, :payload_json, :prev_hash, :record_hash)
                """),
                {
                    "id": duplicate_id,
                    "tenant_id": tenant_id,
                    "seq": 1,
                    "record_type": "customer.note",
                    "payload_json": _v5_payload(),
                    "prev_hash": "1" * 64,
                    "record_hash": "2" * 64,
                },
            )

        with isolated_engine.connect() as connection:
            state = connection.execute(
                text("SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).one()
        assert tuple(state) == (0, 0)

        # A normal V4 retry at seq=1 must still succeed; ignored V5 did not
        # consume the sequence or permanently activate V5.
        with isolated_engine.begin() as connection:
            _insert_record(
                connection,
                tenant_id,
                1,
                json.dumps({"__ola_evidence_v4__": {"version": 4}}),
            )

        with isolated_engine.connect() as connection:
            state = connection.execute(
                text("SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).one()
        assert tuple(state) == (1, 0)
    finally:
        isolated_engine.dispose()



def test_sqlite_insert_or_replace_cannot_replace_append_only_history():
    tenant_id = "v5-db-replace-" + str(uuid.uuid4())
    duplicate_id = str(uuid.uuid4())
    isolated_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=isolated_engine)
        install_append_only_triggers(isolated_engine)
        with isolated_engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA recursive_triggers").scalar_one() == 1

        with isolated_engine.begin() as connection:
            _insert_record(
                connection,
                tenant_id,
                0,
                json.dumps({"__ola_evidence_v4__": {"version": 4}}),
                record_id=duplicate_id,
            )

        # SQLite's REPLACE algorithm deletes the conflicting row before insert.
        # With recursive_triggers disabled, SQLite suppresses DELETE triggers
        # for that implicit delete, allowing history replacement. The checkout
        # hook must make the append-only trigger fire and abort the statement.
        with pytest.raises(IntegrityError, match="append-only"):
            with isolated_engine.begin() as connection:
                connection.exec_driver_sql(
                    """
                    INSERT OR REPLACE INTO evidence_records
                        (id, tenant_id, seq, record_type, payload_json, prev_hash, record_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        duplicate_id, tenant_id, 1, "customer.note",
                        json.dumps({"__ola_evidence_v4__": {"version": 4}}),
                        "1" * 64, "2" * 64,
                    ),
                )

        with isolated_engine.connect() as connection:
            rows = connection.execute(
                text("SELECT id, seq FROM evidence_records WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).all()
            mode = connection.execute(
                text("SELECT last_seq, v5_activated FROM ola_evidence_chain_modes WHERE tenant_id = :tenant"),
                {"tenant": tenant_id},
            ).one()
        assert rows == [(duplicate_id, 0)]
        assert tuple(mode) == (0, 0)
    finally:
        isolated_engine.dispose()
