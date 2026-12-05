import base64
import json
import uuid

import pytest

from app import signed_approval_runtime as runtime


def _encoded_public_key(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def test_key_principal_registry_requires_exact_public_key_ids(monkeypatch):
    public_keys = {"reviewer-k1": b"\x01" * 32, "reviewer-k2": b"\x02" * 32}
    first = str(uuid.uuid4())
    second = str(uuid.uuid4())
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON",
        json.dumps({"reviewer-k1": first, "reviewer-k2": second}),
    )

    assert runtime._trusted_key_principals(public_keys) == {
        "reviewer-k1": first,
        "reviewer-k2": second,
    }


@pytest.mark.parametrize("mapping", [
    {},
    {"reviewer-k1": str(uuid.uuid4())},
    {"reviewer-k1": str(uuid.uuid4()), "reviewer-k2": str(uuid.uuid4()), "extra": str(uuid.uuid4())},
])
def test_key_principal_registry_rejects_missing_or_extra_ids(monkeypatch, mapping):
    monkeypatch.setenv("OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON", json.dumps(mapping))
    with pytest.raises(runtime.SignedApprovalRuntimeRejected, match="exactly match"):
        runtime._trusted_key_principals({"reviewer-k1": b"\x01" * 32, "reviewer-k2": b"\x02" * 32})


@pytest.mark.parametrize("principal", [
    "not-a-uuid",
    "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
])
def test_key_principal_registry_requires_canonical_lowercase_uuid(monkeypatch, principal):
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON",
        json.dumps({"reviewer-k1": principal}),
    )
    with pytest.raises(runtime.SignedApprovalRuntimeRejected, match="canonical"):
        runtime._trusted_key_principals({"reviewer-k1": b"\x01" * 32})


def test_key_principal_registry_rejects_duplicate_json_key_ids(monkeypatch):
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_KEY_PRINCIPALS_JSON",
        '{"reviewer-k1":"00000000-0000-4000-8000-000000000001",'
        '"reviewer-k1":"00000000-0000-4000-8000-000000000002"}',
    )
    with pytest.raises(runtime.SignedApprovalRuntimeRejected, match="registry is invalid"):
        runtime._trusted_key_principals({"reviewer-k1": b"\x01" * 32})


def test_trusted_public_key_registry_rejects_duplicate_json_key_ids(monkeypatch):
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON",
        '{"reviewer-k1":"' + _encoded_public_key(b"\x01" * 32) + '",'
        '"reviewer-k1":"' + _encoded_public_key(b"\x02" * 32) + '"}',
    )
    with pytest.raises(runtime.SignedApprovalRuntimeRejected, match="trust store is invalid"):
        runtime._trusted_public_keys()


def test_trusted_public_key_registry_rejects_public_key_aliases(monkeypatch):
    encoded = _encoded_public_key(b"\x01" * 32)
    monkeypatch.setenv(
        "OLA_APPROVAL_ED25519_TRUSTED_KEYS_JSON",
        json.dumps({"reviewer-k1": encoded, "reviewer-alias-k1": encoded}),
    )
    with pytest.raises(runtime.SignedApprovalRuntimeRejected, match="must not be aliased"):
        runtime._trusted_public_keys()
