import pytest

from app.tenant_context import (
    sign_tenant_context,
    verify_tenant_context,
)


SECRET = b"test-only-tenant-context-secret-32-bytes-minimum"
BASE = {
    "tenant_id": "tenant-a",
    "transaction_id": 918273,
    "session_user": "ola_runtime",
    "key_id": "tenant-context-v1",
}


def test_tenant_context_signature_is_stable_and_verifies():
    signature = sign_tenant_context(**BASE, secret=SECRET)
    assert len(signature) == 64
    assert verify_tenant_context(**BASE, secret=SECRET, signature=signature)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("tenant_id", "tenant-b"),
        ("transaction_id", 918274),
        ("session_user", "ola_migrator"),
        ("key_id", "tenant-context-v2"),
    ],
)
def test_tenant_context_signature_cannot_be_replayed_across_boundaries(field, replacement):
    signature = sign_tenant_context(**BASE, secret=SECRET)
    changed = {**BASE, field: replacement}
    assert not verify_tenant_context(**changed, secret=SECRET, signature=signature)


def test_tenant_context_rejects_wrong_secret_and_modified_signature():
    signature = sign_tenant_context(**BASE, secret=SECRET)
    assert not verify_tenant_context(**BASE, secret=b"x" * 40, signature=signature)
    assert not verify_tenant_context(**BASE, secret=SECRET, signature="0" * 64)


@pytest.mark.parametrize(
    "values",
    [
        {**BASE, "tenant_id": ""},
        {**BASE, "transaction_id": 0},
        {**BASE, "transaction_id": True},
        {**BASE, "session_user": ""},
        {**BASE, "key_id": ""},
    ],
)
def test_tenant_context_rejects_invalid_identity_material(values):
    with pytest.raises(ValueError):
        sign_tenant_context(**values, secret=SECRET)


def test_tenant_context_requires_a_32_byte_secret():
    with pytest.raises(ValueError):
        sign_tenant_context(**BASE, secret=b"too-short")
