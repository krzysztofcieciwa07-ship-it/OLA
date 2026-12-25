import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select

from app.database import (
    SessionLocal, begin_write_transaction, append_evidence_atomic,
    engine, install_append_only_triggers,
)
from app.evidence_v5 import KeyringV5, seal_payload_v5, sign_record_v5
from app.evidence_writer_v5 import append_evidence_v5_locked
from app.igor_evidence_verifier import verify_chain
from app.models import EvidenceRecord

V5_KEY = b"ola-v5-writer-test-key-material-at-least-32-bytes"


def _install_guard():
    if engine.dialect.name == "sqlite":
        install_append_only_triggers(engine)


def test_v5_locked_writer_appends_after_v4_without_rewriting_history(monkeypatch):
    _install_guard()
    tenant_id = "v5-writer-mixed-chain-" + str(uuid.uuid4())
    ring = KeyringV5({"writer-v5-k1": V5_KEY}, "writer-v5-k1")
    monkeypatch.setenv(
        "OLA_EVIDENCE_V5_KEYRING_JSON",
        json.dumps({"writer-v5-k1": "b2xhLXY1LXdyaXRlci10ZXN0LWtleS1tYXRlcmlhbC1hdC1sZWFzdC0zMi1ieXRlcw=="}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V5_ACTIVE_KEY_ID", "writer-v5-k1")

    old = append_evidence_atomic(tenant_id, "customer.note", {"legacy": "v4"})
    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        new = append_evidence_v5_locked(
            db, tenant_id, "provenance.runtime", {"run_id": "mixed-v5"}, keyring=ring,
        )
        db.commit()

    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()
    records = [{
        "id": row.id,
        "tenant_id": row.tenant_id,
        "seq": row.seq,
        "prev_hash": row.prev_hash,
        "record_type": row.record_type,
        "payload_json": row.payload_json,
        "record_hash": row.record_hash,
    } for row in rows]
    assert old["seq"] == 0
    assert new["seq"] == 1
    assert new["version"] == 5
    assert rows[0].id == old["id"]
    assert rows[1].id == new["id"]
    assert json.loads(rows[0].payload_json).get("__ola_evidence_v4__") is not None
    assert json.loads(rows[1].payload_json).get("__ola_evidence_v5__") is not None
    assert verify_chain(records) == (True, "ok")


def test_v5_writer_refuses_to_extend_an_id_substituted_existing_row(monkeypatch):
    _install_guard()
    tenant_id = "v5-writer-bad-id-" + str(uuid.uuid4())
    ring = KeyringV5({"writer-v5-k1": V5_KEY}, "writer-v5-k1")
    monkeypatch.setenv(
        "OLA_EVIDENCE_V5_KEYRING_JSON",
        json.dumps({"writer-v5-k1": "b2xhLXY1LXdyaXRlci10ZXN0LWtleS1tYXRlcmlhbC1hdC1sZWFzdC0zMi1ieXRlcw=="}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V5_ACTIVE_KEY_ID", "writer-v5-k1")
    signed_id = str(uuid.uuid4())
    stored_id = str(uuid.uuid4())
    payload_json = seal_payload_v5("customer.note", {"first": True}, ring)
    signed_material = {
        "id": signed_id,
        "tenant_id": tenant_id,
        "seq": 0,
        "prev_hash": "0" * 64,
        "record_type": "customer.note",
        "payload_json": payload_json,
    }
    digest = sign_record_v5(signed_material, ring)
    with SessionLocal() as db:
        db.add(EvidenceRecord(
            id=stored_id,
            tenant_id=tenant_id,
            seq=0,
            record_type="customer.note",
            payload_json=payload_json,
            prev_hash="0" * 64,
            record_hash=digest,
        ))
        db.commit()

    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        with pytest.raises(ValueError, match="existing tenant evidence chain is invalid"):
            append_evidence_v5_locked(
                db, tenant_id, "customer.note", {"second": True}, keyring=ring,
            )
        db.rollback()


def test_v4_writer_refuses_to_append_after_v5(monkeypatch):
    _install_guard()
    tenant_id = "v5-writer-no-downgrade-" + str(uuid.uuid4())
    ring = KeyringV5({"writer-v5-k1": V5_KEY}, "writer-v5-k1")
    monkeypatch.setenv(
        "OLA_EVIDENCE_V5_KEYRING_JSON",
        json.dumps({"writer-v5-k1": "b2xhLXY1LXdyaXRlci10ZXN0LWtleS1tYXRlcmlhbC1hdC1sZWFzdC0zMi1ieXRlcw=="}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V5_ACTIVE_KEY_ID", "writer-v5-k1")

    append_evidence_atomic(tenant_id, "customer.note", {"legacy": "v4"})
    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        append_evidence_v5_locked(
            db, tenant_id, "provenance.runtime", {"run_id": "v5-only"}, keyring=ring,
        )
        db.commit()

    with pytest.raises(ValueError, match="V4 evidence writer cannot append after V5"):
        append_evidence_atomic(tenant_id, "customer.note", {"downgrade": True})



def test_v5_locked_writer_serializes_concurrent_sqlite_appends(monkeypatch):
    _install_guard()
    tenant_id = "v5-writer-concurrent-sqlite-" + str(uuid.uuid4())
    ring = KeyringV5({"writer-v5-k1": V5_KEY}, "writer-v5-k1")
    monkeypatch.setenv(
        "OLA_EVIDENCE_V5_KEYRING_JSON",
        json.dumps({"writer-v5-k1": "b2xhLXY1LXdyaXRlci10ZXN0LWtleS1tYXRlcmlhbC1hdC1sZWFzdC0zMi1ieXRlcw=="}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V5_ACTIVE_KEY_ID", "writer-v5-k1")

    def append_event(index):
        with SessionLocal() as db:
            begin_write_transaction(db, tenant_id=tenant_id)
            result = append_evidence_v5_locked(
                db, tenant_id, "provenance.runtime",
                {"writer_index": index}, keyring=ring,
            )
            db.commit()
            return result

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(append_event, range(24)))

    with SessionLocal() as db:
        rows = db.scalars(
            select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.seq.asc())
        ).all()

    assert len(results) == 24
    assert len({item["id"] for item in results}) == 24
    assert [row.seq for row in rows] == list(range(24))
    assert {row.record_type for row in rows} == {"provenance.runtime"}
    assert all(
        json.loads(row.payload_json)["__ola_evidence_v5__"]["version"] == 5
        for row in rows
    )
    records = [{
        "id": row.id, "tenant_id": row.tenant_id, "seq": row.seq,
        "prev_hash": row.prev_hash, "record_hash": row.record_hash,
        "record_type": row.record_type, "payload_json": row.payload_json,
    } for row in rows]
    assert verify_chain(records) == (True, "ok")
