import json
import uuid

import pytest

from app.evidence_v4 import (
    Keyring as KeyringV4,
    KEYRING_ENV as V4_KEYRING_ENV,
    ACTIVE_KEY_ENV as V4_ACTIVE_KEY_ENV,
    seal_payload_v4,
    sign_record,
    verify_mixed_chain,
)
from app.evidence_v5 import (
    META_KEY,
    KEYRING_ENV,
    ACTIVE_KEY_ENV,
    KeyringV5,
    InvalidV5RecordError,
    MissingV5KeyError,
    UnknownV5KeyError,
    InvalidV5KeyringError,
    canonical_json_v5,
    load_keyring_v5,
    seal_payload_v5,
    sign_record_v5,
    verify_record_v5,
)
from app import igor_evidence_verifier as independent

V5_KEY = b"ola-v5-test-key-material-at-least-32-bytes"
V4_KEY = b"ola-v4-test-key-material-at-least-32-bytes"


def _ring():
    return KeyringV5({"v5-test-k1": V5_KEY}, "v5-test-k1")


def _record(*, record_id=None, tenant="tenant-a", seq=0, previous="0" * 64):
    ring = _ring()
    record_type = "provenance.runtime"
    row = {
        "id": record_id or str(uuid.uuid4()),
        "tenant_id": tenant,
        "seq": seq,
        "prev_hash": previous,
        "record_type": record_type,
        "payload_json": seal_payload_v5(
            record_type, {"run_id": "v5-run-1", "result": 391}, ring,
        ),
    }
    row["record_hash"] = sign_record_v5(row, ring)
    return row


def _igor_env():
    import base64
    return {
        V4_KEYRING_ENV: json.dumps({"v4-test-k1": base64.b64encode(V4_KEY).decode("ascii")}),
        V4_ACTIVE_KEY_ENV: "v4-test-k1",
        "OLA_EVIDENCE_V5_KEYRING_JSON": json.dumps({
            "v5-test-k1": base64.b64encode(V5_KEY).decode("ascii"),
        }),
        "OLA_EVIDENCE_V5_ACTIVE_KEY_ID": "v5-test-k1",
    }


def _v4_record(*, seq=0, previous="0" * 64):
    ring = KeyringV4({"v4-test-k1": V4_KEY}, "v4-test-k1")
    record_type = "customer.note"
    row = {
        "tenant_id": "tenant-a",
        "seq": seq,
        "prev_hash": previous,
        "record_type": record_type,
        "payload_json": seal_payload_v4(record_type, {"legacy": f"v4-{seq}"}, ring),
    }
    row["record_hash"] = sign_record(row, ring)
    # V4 historically does not authenticate the ID, so it is supplied after signing.
    row["id"] = str(uuid.uuid4())
    return row


def test_v5_signature_binds_canonical_record_id():
    row = _record()
    assert verify_record_v5(row, _ring()) is True
    changed = dict(row)
    changed["id"] = str(uuid.uuid4())
    assert verify_record_v5(changed, _ring()) is False


def test_v5_id_is_required_and_must_be_canonical_uuid():
    row = _record()
    missing = dict(row)
    del missing["id"]
    with pytest.raises(InvalidV5RecordError, match="missing V5 authenticated field"):
        verify_record_v5(missing, _ring())
    malformed = dict(row, id="not-a-uuid")
    with pytest.raises(InvalidV5RecordError, match="canonical UUID"):
        verify_record_v5(malformed, _ring())
    uppercase = dict(row, id=row["id"].upper())
    with pytest.raises(InvalidV5RecordError, match="lowercase canonical UUID"):
        verify_record_v5(uppercase, _ring())


@pytest.mark.parametrize(("field", "value"), [
    ("tenant_id", "tenant-b"),
    ("seq", 1),
    ("prev_hash", "1" * 64),
])
def test_v5_binds_tenant_sequence_and_predecessor(field, value):
    row = _record()
    changed = dict(row, **{field: value})
    assert verify_record_v5(changed, _ring()) is False


def test_v5_rejects_record_type_substitution():
    row = _record()
    with pytest.raises(InvalidV5RecordError, match="record type metadata mismatch"):
        verify_record_v5(dict(row, record_type="provenance.changed"), _ring())


def test_v5_metadata_and_payload_are_canonical_and_domain_separated():
    row = _record()
    payload = json.loads(row["payload_json"])
    assert payload[META_KEY] == {
        "version": 5,
        "key_id": "v5-test-k1",
        "record_type": "provenance.runtime",
        "producer": "ola_runtime",
    }
    assert canonical_json_v5(payload) == row["payload_json"]
    payload["result"] = 392
    changed = dict(row, payload_json=canonical_json_v5(payload))
    assert verify_record_v5(changed, _ring()) is False


def test_v5_unknown_key_id_and_wrong_key_substitution_fail_closed():
    row = _record()
    payload = json.loads(row["payload_json"])
    payload[META_KEY]["key_id"] = "not-in-keyring"
    changed = dict(row, payload_json=canonical_json_v5(payload))
    with pytest.raises(UnknownV5KeyError):
        verify_record_v5(changed, _ring())

    dual = KeyringV5({"v5-test-k1": V5_KEY, "v5-test-k2": b"z" * 32}, "v5-test-k1")
    other = dict(row)
    other_payload = json.loads(other["payload_json"])
    other_payload[META_KEY]["key_id"] = "v5-test-k2"
    other["payload_json"] = canonical_json_v5(other_payload)
    assert verify_record_v5(other, dual) is False


def test_v5_rotation_keeps_old_key_for_read_and_active_key_for_new_writes():
    old = KeyringV5({"v5-old": b"o" * 32}, "v5-old")
    rotated = KeyringV5({"v5-old": b"o" * 32, "v5-new": b"n" * 32}, "v5-new")
    record_type = "customer.note"
    old_row = {
        "id": str(uuid.uuid4()), "tenant_id": "tenant-a", "seq": 0,
        "prev_hash": "0" * 64, "record_type": record_type,
        "payload_json": seal_payload_v5(record_type, {"v": 1}, old, producer="tenant_api"),
    }
    old_row["record_hash"] = sign_record_v5(old_row, old)
    new_row = {
        "id": str(uuid.uuid4()), "tenant_id": "tenant-a", "seq": 1,
        "prev_hash": old_row["record_hash"], "record_type": record_type,
        "payload_json": seal_payload_v5(record_type, {"v": 2}, rotated, producer="tenant_api"),
    }
    new_row["record_hash"] = sign_record_v5(new_row, rotated)
    assert verify_record_v5(old_row, rotated) is True
    assert verify_record_v5(new_row, rotated) is True
    assert json.loads(new_row["payload_json"])[META_KEY]["key_id"] == "v5-new"


def test_v5_keyring_loader_is_separate_and_fails_closed():
    import base64
    key = base64.b64encode(V5_KEY).decode("ascii")
    loaded = load_keyring_v5({
        KEYRING_ENV: json.dumps({"v5-test-k1": key}),
        ACTIVE_KEY_ENV: "v5-test-k1",
    })
    assert loaded.keys["v5-test-k1"] == V5_KEY
    with pytest.raises(MissingV5KeyError):
        load_keyring_v5({})
    with pytest.raises(UnknownV5KeyError):
        load_keyring_v5({KEYRING_ENV: json.dumps({"v5-test-k1": key}), ACTIVE_KEY_ENV: "missing"})
    with pytest.raises(InvalidV5KeyringError):
        load_keyring_v5({
            KEYRING_ENV: '{"v5-test-k1":"' + key + '","v5-test-k1":"' + key + '"}',
            ACTIVE_KEY_ENV: "v5-test-k1",
        })


def test_v5_rejects_reserved_cross_version_metadata():
    with pytest.raises(InvalidV5RecordError, match="reserved evidence metadata"):
        seal_payload_v5("customer.note", {"__ola_evidence_v4__": {}}, _ring())
    with pytest.raises(InvalidV5RecordError, match="reserved evidence metadata"):
        seal_payload_v5("customer.note", {META_KEY: {}}, _ring())


def test_independent_igor_verifier_accepts_v5_and_rejects_id_substitution():
    row = _record()
    assert independent.verify_chain([row], _igor_env()) == (True, "ok")
    changed = dict(row, id=str(uuid.uuid4()))
    valid, _ = independent.verify_chain([changed], _igor_env())
    assert valid is False


def test_independent_igor_verifies_v4_to_v5_transition_without_rewriting_v4():
    legacy = _v4_record()
    current = _record(seq=1, previous=legacy["record_hash"])
    valid, reason = independent.verify_chain([legacy, current], _igor_env())
    assert valid, reason


def test_independent_igor_rejects_duplicate_v5_ids_in_one_chain():
    first = _record()
    second = _record(record_id=first["id"], seq=1, previous=first["record_hash"])
    valid, reason = independent.verify_chain([first, second], _igor_env())
    assert valid is False
    assert "duplicate" in reason.lower()


def test_independent_igor_requires_id_for_v5_but_not_for_historical_v4():
    row = _record()
    missing = dict(row)
    del missing["id"]
    valid, reason = independent.verify_chain([missing], _igor_env())
    assert valid is False
    assert "id" in reason.lower() or "record" in reason.lower()

    historical = _v4_record()
    del historical["id"]
    assert independent.verify_chain([historical], _igor_env()) == (True, "ok")


def test_v5_trusted_record_policy_does_not_promote_customer_records():
    privileged = _record()
    assert independent.trusted_record(privileged) is True
    customer = _record()
    customer["record_type"] = "customer.note"
    payload = json.loads(customer["payload_json"])
    payload[META_KEY]["record_type"] = "customer.note"
    customer["payload_json"] = canonical_json_v5(payload)
    customer["record_hash"] = sign_record_v5(customer, _ring())
    assert independent.trusted_record(customer) is False


def test_v5_mixed_chain_verifier_dispatches_v4_to_v5_with_separate_keyring():
    legacy = _v4_record()
    current = _record(seq=1, previous=legacy["record_hash"])
    ok, reason = verify_mixed_chain(
        [legacy, current],
        KeyringV4({"v4-test-k1": V4_KEY}, "v4-test-k1"),
        legacy_verifier=lambda segment, **_anchor: independent.verify_chain(segment, _igor_env()),
        v5_keyring=_ring(),
    )
    assert ok, reason


def test_igor_rejects_v4_downgrade_after_v5():
    first = _v4_record()
    current = _record(seq=1, previous=first["record_hash"])
    last = _v4_record(seq=2, previous=current["record_hash"])
    ok, reason = independent.verify_chain([first, current, last], _igor_env())
    assert ok is False
    assert "downgrade" in reason.lower()


def test_mixed_chain_rejects_v4_downgrade_after_v5():
    first = _v4_record()
    current = _record(seq=1, previous=first["record_hash"])
    last = _v4_record(seq=2, previous=current["record_hash"])
    ok, reason = verify_mixed_chain(
        [first, current, last],
        KeyringV4({"v4-test-k1": V4_KEY}, "v4-test-k1"),
        v5_keyring=_ring(),
    )
    assert ok is False
    assert "downgrade" in reason.lower()



def test_v4_sealer_rejects_reserved_v5_metadata():
    ring = KeyringV4({"v4-test-k1": V4_KEY}, "v4-test-k1")
    with pytest.raises(ValueError, match="reserved evidence metadata"):
        seal_payload_v4("customer.note", {META_KEY: {}}, ring)
