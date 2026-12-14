"""Tenant-scoped pseudonymous sales pipeline with append-only evidence."""
import base64
import json
import uuid

import pytest

from fastapi.testclient import TestClient

from app.api_key_hashing import api_key_fingerprint
from app.database import SessionLocal
from app.main import app
from app.models import ApiKey, Tenant


CLIENT = TestClient(app)


def _create_opportunity(headers, body, idempotency_key=None):
    request_headers = dict(headers)
    request_headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
    return CLIENT.post(
        "/sales/opportunities",
        headers=request_headers,
        json=body,
    )


def _tenant_with_key():
    tenant_id = str(uuid.uuid4())
    raw_key = "sales-pipeline-" + uuid.uuid4().hex
    with SessionLocal() as db:
        db.add(Tenant(id=tenant_id, name=f"sales-{tenant_id}"))
        db.add(ApiKey(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            key_hash=api_key_fingerprint(raw_key),
            role="tenant",
        ))
        db.commit()
    return tenant_id, raw_key


def _valid_opportunity(**overrides):
    body = {
        "segment": "saas",
        "problem": "agent_evidence",
        "workflow": "customer_support",
        "estimated_value_cents": 49000,
    }
    body.update(overrides)
    return body


def test_create_and_progress_pseudonymous_opportunity_with_unweighted_pipeline_value():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}

    created = _create_opportunity(headers, _valid_opportunity())
    assert created.status_code == 200, created.text
    item = created.json()
    assert item["stage"] == "IDENTIFIED"
    assert item["next_action"] == "REVIEW_SCOPE_FIT"
    assert item["contact_data_stored"] is False
    assert item["offer_enabled"] is False
    assert item["estimated_value_cents"] == 49000
    assert "email" not in item and "phone" not in item and "customer_name" not in item

    qualified = CLIENT.patch(
        f"/sales/opportunities/{item['opportunity_id']}",
        headers=headers,
        json={"stage": "QUALIFIED"},
    )
    assert qualified.status_code == 200, qualified.text
    assert qualified.json()["next_action"] == "PREPARE_DISCOVERY_INTERNALLY"

    discovery_ready = CLIENT.patch(
        f"/sales/opportunities/{item['opportunity_id']}",
        headers=headers,
        json={"stage": "DISCOVERY_READY"},
    )
    assert discovery_ready.status_code == 200, discovery_ready.text
    assert discovery_ready.json()["next_action"] == "BLOCKED_PENDING_SELLER_AND_INVOICE_CLEARANCE"

    listing = CLIENT.get("/sales/opportunities", headers=headers)
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["count"] == 1
    assert body["open_count"] == 1
    assert body["pipeline_value_cents"] == 49000
    assert body["pipeline_value_status"] == "ESTIMATED"
    assert body["pipeline_estimated_count"] == 1
    assert body["pipeline_unestimated_count"] == 0
    assert body["pipeline_value_basis"] == "UNWEIGHTED_OPERATOR_ESTIMATE_NOT_REVENUE"
    assert body["verified_revenue_cents"] is None
    assert body["verified_revenue_status"] == "NOT_LINKED"
    assert body["pipeline_currency"] == "EUR"
    assert body["verified_revenue_currency"] == "EUR"
    assert body["seller_clearance"] == "NOT_VERIFIED"
    assert body["offers_enabled"] is False
    assert body["checkout_enabled"] is False
    assert body["contact_data_storage"] is False
    assert body["opportunities"][0]["stage"] == "DISCOVERY_READY"


def test_sales_pipeline_is_tenant_scoped():
    _, key_a = _tenant_with_key()
    _, key_b = _tenant_with_key()
    created = _create_opportunity({"X-API-Key": key_a}, _valid_opportunity())
    assert created.status_code == 200
    assert CLIENT.get("/sales/opportunities", headers={"X-API-Key": key_a}).json()["count"] == 1
    assert CLIENT.get("/sales/opportunities", headers={"X-API-Key": key_b}).json()["count"] == 0
    foreign_update = CLIENT.patch(
        f"/sales/opportunities/{created.json()['opportunity_id']}",
        headers={"X-API-Key": key_b}, json={"stage": "QUALIFIED"},
    )
    assert foreign_update.status_code == 404


def test_sales_pipeline_rejects_contact_data_free_text_and_unknown_fields():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    for invalid in (
        _valid_opportunity(email="person@example.com"),
        _valid_opportunity(contact_name="A Customer"),
        _valid_opportunity(notes="Customer's confidential situation"),
        _valid_opportunity(company_name="Example Ltd"),
    ):
        response = _create_opportunity(headers, invalid)
        assert response.status_code == 400
    assert CLIENT.get("/sales/opportunities", headers=headers).json()["count"] == 0


def test_sales_pipeline_blocks_offer_and_won_stages_and_invalid_transitions():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    created = _create_opportunity(headers, _valid_opportunity())
    opportunity_id = created.json()["opportunity_id"]

    for blocked_stage in ("PROPOSAL_READY", "WON", "PAID", "CLOSED_WON"):
        blocked = CLIENT.patch(
            f"/sales/opportunities/{opportunity_id}",
            headers=headers, json={"stage": blocked_stage},
        )
        assert blocked.status_code == 409

    unknown_stage = CLIENT.patch(
        f"/sales/opportunities/{opportunity_id}",
        headers=headers, json={"stage": "NOT_A_REAL_STAGE"},
    )
    assert unknown_stage.status_code == 400

    invalid_skip = CLIENT.patch(
        f"/sales/opportunities/{opportunity_id}",
        headers=headers, json={"stage": "DISCOVERY_READY"},
    )
    assert invalid_skip.status_code == 409
    assert CLIENT.get("/sales/opportunities", headers=headers).json()["opportunities"][0]["stage"] == "IDENTIFIED"


def test_public_evidence_writer_cannot_impersonate_internal_sales_pipeline():
    _, key = _tenant_with_key()
    response = CLIENT.post(
        "/evidence", headers={"X-API-Key": key},
        json={"record_type": "sales.opportunity.snapshot", "payload": {"stage": "WON"}},
    )
    assert response.status_code == 403


def test_sales_pipeline_requires_authentication_and_rejects_corrupted_chain(monkeypatch):
    assert CLIENT.get("/sales/opportunities").status_code == 401
    assert CLIENT.post("/sales/opportunities", json=_valid_opportunity()).status_code == 401

    _, key = _tenant_with_key()
    created = _create_opportunity({"X-API-Key": key}, _valid_opportunity())
    assert created.status_code == 200
    from app import main as main_module
    original = main_module.read_tenant_evidence

    def corrupt(tenant_id):
        records = original(tenant_id)
        for record in records:
            if record["record_type"] == "sales.opportunity.snapshot":
                payload = json.loads(record["payload_json"])
                payload["stage"] = "WON"
                record["payload_json"] = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return records

    monkeypatch.setattr(main_module, "read_tenant_evidence", corrupt)
    blocked = CLIENT.get("/sales/opportunities", headers={"X-API-Key": key})
    assert blocked.status_code == 409
    assert blocked.json()["detail"] == "sales evidence chain integrity check failed"

def test_v4_sealer_and_independent_verifier_reserve_sales_event_prefix():
    from app.evidence_v4 import InvalidRecordError, load_keyring, seal_payload_v4
    from app.evidence_v5 import InvalidV5RecordError, KeyringV5, seal_payload_v5
    from app.igor_evidence_verifier import is_privileged_type

    with pytest.raises(InvalidRecordError):
        seal_payload_v4(
            "sales.opportunity.snapshot",
            {"opportunity_id": str(uuid.uuid4())},
            load_keyring(),
            producer="tenant_api",
        )
    with pytest.raises(InvalidV5RecordError):
        seal_payload_v5(
            "sales.opportunity.snapshot",
            {"opportunity_id": str(uuid.uuid4())},
            KeyringV5({"sales-test": b"s" * 32}, "sales-test"),
            producer="tenant_api",
        )
    assert is_privileged_type("sales.opportunity.snapshot") is True

def test_sales_pipeline_rejects_malformed_json_types_without_server_errors():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    malformed_category = _create_opportunity(
        headers, _valid_opportunity(segment={"not": "a string"})
    )
    assert malformed_category.status_code == 400
    created = _create_opportunity(headers, _valid_opportunity())
    assert created.status_code == 200
    malformed_stage = CLIENT.patch(
        f"/sales/opportunities/{created.json()['opportunity_id']}",
        headers=headers,
        json={"stage": {"value": "WON"}},
    )
    assert malformed_stage.status_code == 400

def test_sales_pipeline_appends_to_existing_v5_chain_without_downgrade(monkeypatch):
    tenant_id, key = _tenant_with_key()
    key_bytes = b"v" * 32
    encoded = base64.b64encode(key_bytes).decode("ascii")
    monkeypatch.setenv(
        "OLA_EVIDENCE_V5_KEYRING_JSON",
        json.dumps({"sales-v5-test": encoded}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V5_ACTIVE_KEY_ID", "sales-v5-test")

    from app.database import begin_write_transaction
    from app.evidence_v5 import KeyringV5
    from app.evidence_writer_v5 import append_evidence_v5_locked
    from app.igor_evidence_verifier import evidence_version
    from app.main import read_tenant_evidence

    ring = KeyringV5({"sales-v5-test": key_bytes}, "sales-v5-test")
    with SessionLocal() as db:
        begin_write_transaction(db, tenant_id=tenant_id)
        append_evidence_v5_locked(
            db, tenant_id, "provenance.runtime",
            {"source": "sales-pipeline-v5-test"},
            keyring=ring,
        )
        db.commit()

    created = _create_opportunity(
        {"X-API-Key": key}, _valid_opportunity(estimated_value_cents=25000)
    )
    assert created.status_code == 200, created.text

    records = read_tenant_evidence(tenant_id)
    assert len(records) == 2
    assert evidence_version(records[0]) == 5
    assert evidence_version(records[1]) == 5

    listing = CLIENT.get("/sales/opportunities", headers={"X-API-Key": key})
    assert listing.status_code == 200, listing.text
    assert listing.json()["count"] == 1
    assert listing.json()["pipeline_value_cents"] == 25000

def test_concurrent_sales_updates_are_serialized_and_preserve_both_changes():
    from concurrent.futures import ThreadPoolExecutor
    import threading

    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    created = _create_opportunity(headers, _valid_opportunity())
    assert created.status_code == 200
    opportunity_id = created.json()["opportunity_id"]
    barrier = threading.Barrier(2)

    def advance_stage():
        barrier.wait(timeout=5)
        return CLIENT.patch(
            f"/sales/opportunities/{opportunity_id}",
            headers=headers,
            json={"stage": "QUALIFIED"},
        )

    def update_estimate():
        barrier.wait(timeout=5)
        return CLIENT.patch(
            f"/sales/opportunities/{opportunity_id}",
            headers=headers,
            json={"estimated_value_cents": 73500},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        stage_future = pool.submit(advance_stage)
        estimate_future = pool.submit(update_estimate)
        stage_result = stage_future.result(timeout=15)
        estimate_result = estimate_future.result(timeout=15)

    assert stage_result.status_code == 200, stage_result.text
    assert estimate_result.status_code == 200, estimate_result.text
    listing = CLIENT.get("/sales/opportunities", headers=headers)
    assert listing.status_code == 200
    current = listing.json()["opportunities"][0]
    assert current["stage"] == "QUALIFIED"
    assert current["estimated_value_cents"] == 73500

def test_sales_snapshot_parser_rejects_wrong_types_extra_fields_and_invalid_timestamps():
    from app.evidence_v4 import load_keyring, seal_payload_v4
    from app.main import _sales_snapshot_from_record

    base = {
        "opportunity_id": str(uuid.uuid4()),
        "segment": "saas",
        "problem": "agent_evidence",
        "workflow": "customer_support",
        "estimated_value_cents": 49000,
        "stage": "IDENTIFIED",
        "created_at": 100,
        "updated_at": 100,
    }

    def parse(payload):
        return _sales_snapshot_from_record({
            "payload_json": seal_payload_v4(
                "sales.opportunity.snapshot", payload, load_keyring()
            )
        })

    assert parse(base)["stage"] == "IDENTIFIED"
    assert parse({**base, "segment": {"value": "saas"}}) is None
    assert parse({**base, "problem": ["agent_evidence"]}) is None
    assert parse({**base, "workflow": 42}) is None
    assert parse({**base, "estimated_value_cents": True}) is None
    assert parse({**base, "created_at": True}) is None
    assert parse({**base, "created_at": 253402300800}) is None
    assert parse({**base, "updated_at": 99}) is None
    assert parse({**base, "updated_at": 253402300800}) is None
    assert parse({**base, "opportunity_id": "not-a-uuid"}) is None
    assert parse({**base, "customer_email": "private@example.com"}) is None


def test_sales_pipeline_both_terminal_stages_cannot_be_edited():
    for terminal_stage in ("DISCOVERY_READY", "NOT_A_FIT"):
        _, key = _tenant_with_key()
        headers = {"X-API-Key": key}
        created = _create_opportunity(headers, _valid_opportunity())
        assert created.status_code == 200
        opportunity_id = created.json()["opportunity_id"]
        if terminal_stage == "DISCOVERY_READY":
            qualified = CLIENT.patch(
                f"/sales/opportunities/{opportunity_id}",
                headers=headers,
                json={"stage": "QUALIFIED"},
            )
            assert qualified.status_code == 200
        terminal = CLIENT.patch(
            f"/sales/opportunities/{opportunity_id}",
            headers=headers,
            json={"stage": terminal_stage},
        )
        assert terminal.status_code == 200
        terminal_edit = CLIENT.patch(
            f"/sales/opportunities/{opportunity_id}",
            headers=headers,
            json={"estimated_value_cents": 80000},
        )
        assert terminal_edit.status_code == 409
        assert "terminal stage" in terminal_edit.json()["detail"]


def test_sales_pipeline_rejects_no_op_update_without_appending_evidence():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    created = _create_opportunity(headers, _valid_opportunity())
    assert created.status_code == 200
    opportunity_id = created.json()["opportunity_id"]
    before = CLIENT.get("/evidence/verify", headers=headers).json()["record_count"]

    no_op = CLIENT.patch(
        f"/sales/opportunities/{opportunity_id}",
        headers=headers,
        json={"stage": "IDENTIFIED"},
    )
    assert no_op.status_code == 409
    assert no_op.json()["detail"] == "sales opportunity update contains no changes"
    after = CLIENT.get("/evidence/verify", headers=headers).json()["record_count"]
    assert after == before


def test_sales_pipeline_rejects_illegal_history_even_when_each_record_is_signed():
    tenant_id, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    created = _create_opportunity(headers, _valid_opportunity())
    assert created.status_code == 200
    item = created.json()

    from app.main import append_sales_snapshot

    # A trusted but invalid lifecycle jump is still not a valid CRM history.
    append_sales_snapshot(tenant_id, {
        "opportunity_id": item["opportunity_id"],
        "segment": item["segment"],
        "problem": item["problem"],
        "workflow": item["workflow"],
        "estimated_value_cents": item["estimated_value_cents"],
        "stage": "DISCOVERY_READY",
        "created_at": item["created_at"],
        "updated_at": item["updated_at"] + 1,
    })
    blocked = CLIENT.get("/sales/opportunities", headers=headers)
    assert blocked.status_code == 409
    assert blocked.json()["detail"] == "sales opportunity lifecycle transition is invalid"

def test_create_sales_opportunity_is_idempotent_for_retries_and_conflicts_on_reuse():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    idem = str(uuid.uuid4())
    body = _valid_opportunity()

    first = _create_opportunity(headers, body, idem)
    second = _create_opportunity(headers, body, idem)
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert first.json()["opportunity_id"] == second.json()["opportunity_id"]
    assert first.json()["evidence_id"] == second.json()["evidence_id"]
    assert first.json()["deduplicated"] is False
    assert second.json()["deduplicated"] is True
    assert CLIENT.get("/evidence/verify", headers=headers).json()["record_count"] == 1

    conflicting = _create_opportunity(
        headers, _valid_opportunity(estimated_value_cents=75000), idem
    )
    assert conflicting.status_code == 409
    assert "Idempotency-Key" in conflicting.json()["detail"]
    assert CLIENT.get("/sales/opportunities", headers=headers).json()["count"] == 1


def test_sales_create_requires_canonical_idempotency_key():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    missing = CLIENT.post(
        "/sales/opportunities", headers=headers, json=_valid_opportunity()
    )
    assert missing.status_code == 400
    malformed = CLIENT.post(
        "/sales/opportunities",
        headers={**headers, "Idempotency-Key": "not-a-uuid"},
        json=_valid_opportunity(),
    )
    assert malformed.status_code == 400
    uppercase = str(uuid.uuid4()).upper()
    noncanonical = CLIENT.post(
        "/sales/opportunities",
        headers={**headers, "Idempotency-Key": uppercase},
        json=_valid_opportunity(),
    )
    assert noncanonical.status_code == 400


def test_concurrent_retries_with_same_idempotency_key_create_one_opportunity():
    from concurrent.futures import ThreadPoolExecutor
    import threading

    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    idem = str(uuid.uuid4())
    body = _valid_opportunity()
    barrier = threading.Barrier(2)

    def send():
        barrier.wait(timeout=5)
        return _create_opportunity(headers, body, idem)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_future = pool.submit(send)
        second_future = pool.submit(send)
        responses = [first_future.result(timeout=15), second_future.result(timeout=15)]

    assert [response.status_code for response in responses] == [200, 200]
    assert len({response.json()["opportunity_id"] for response in responses}) == 1
    assert CLIENT.get("/sales/opportunities", headers=headers).json()["count"] == 1
    assert CLIENT.get("/evidence/verify", headers=headers).json()["record_count"] == 1

def test_sales_history_rejects_signed_mutations_after_terminal_stage():
    tenant_id, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    created = _create_opportunity(headers, _valid_opportunity())
    assert created.status_code == 200
    item = created.json()

    qualified = CLIENT.patch(
        f"/sales/opportunities/{item['opportunity_id']}",
        headers=headers,
        json={"stage": "QUALIFIED"},
    )
    assert qualified.status_code == 200
    ready = CLIENT.patch(
        f"/sales/opportunities/{item['opportunity_id']}",
        headers=headers,
        json={"stage": "DISCOVERY_READY"},
    )
    assert ready.status_code == 200

    from app.main import append_sales_snapshot

    append_sales_snapshot(tenant_id, {
        "opportunity_id": item["opportunity_id"],
        "segment": item["segment"],
        "problem": item["problem"],
        "workflow": item["workflow"],
        "estimated_value_cents": 85000,
        "stage": "DISCOVERY_READY",
        "created_at": item["created_at"],
        "updated_at": ready.json()["updated_at"] + 1,
    })
    blocked = CLIENT.get("/sales/opportunities", headers=headers)
    assert blocked.status_code == 409
    assert blocked.json()["detail"] == "sales opportunity has already reached a terminal stage"

def test_pipeline_without_any_estimates_is_not_reported_as_zero_value():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    created = _create_opportunity(
        headers,
        _valid_opportunity(estimated_value_cents=None),
    )
    assert created.status_code == 200
    listing = CLIENT.get("/sales/opportunities", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["pipeline_value_cents"] is None
    assert body["pipeline_value_status"] == "NOT_ESTIMATED"
    assert body["pipeline_estimated_count"] == 0
    assert body["pipeline_unestimated_count"] == 1

def test_partially_estimated_pipeline_sums_only_entered_estimates():
    _, key = _tenant_with_key()
    headers = {"X-API-Key": key}
    first = _create_opportunity(
        headers, _valid_opportunity(estimated_value_cents=49000)
    )
    second = _create_opportunity(
        headers, _valid_opportunity(estimated_value_cents=None)
    )
    assert first.status_code == 200
    assert second.status_code == 200
    summary = CLIENT.get("/sales/opportunities", headers=headers).json()
    assert summary["open_count"] == 2
    assert summary["pipeline_value_status"] == "ESTIMATED"
    assert summary["pipeline_value_cents"] == 49000
    assert summary["pipeline_estimated_count"] == 1
    assert summary["pipeline_unestimated_count"] == 1
